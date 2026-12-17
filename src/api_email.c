/* api_email.c — XRPC: email confirmation and update, password reset. */
#include <ctype.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include "pds.h"

#define EMAIL_TOKEN_TTL (15 * 60)

/* New single-use token for did+purpose, replacing any older one: "ABCDE-FGHIJ". */
static int new_email_token(const char *did, const char *purpose, char tok[12]) {
	unsigned char rnd[7];
	char b[16], when[24];
	RAND_bytes(rnd, sizeof rnd);
	b32(rnd, sizeof rnd, b); /* 50 of its bits are used */
	snprintf(tok, 12, "%.5s-%.5s", b, b + 5);
	for (char *p = tok; *p; p++) *p = (char)toupper((unsigned char)*p);
	snprintf(when, sizeof when, "%ld", (long)time(NULL));
	return exec1(q("INSERT OR REPLACE INTO email_token(did,purpose,token,requested_at) VALUES(?,?,?,CAST(? AS INTEGER))",
	               4, did, purpose, tok, when));
}

/* 0 and the token is consumed; otherwise queues InvalidToken/ExpiredToken into *e.
 * An empty did is looked up by the token and filled in. */
static int use_email_token(struct MHD_Connection *c, char did[64], const char *purpose, const char *tok, res *e) {
	char want[12] = "", got[12] = "";
	long at = 0;
	for (size_t i = 0; tok && tok[i] && i < sizeof got - 1; i++) got[i] = (char)toupper((unsigned char)tok[i]);
	sqlite3_stmt *s = *did ? q("SELECT token, requested_at, did FROM email_token WHERE did=? AND purpose=?", 2, did, purpose)
	                       : q("SELECT token, requested_at, did FROM email_token WHERE token=? AND purpose=?", 2, got, purpose);
	if (sqlite3_step(s) == SQLITE_ROW) {
		snprintf(want, sizeof want, "%s", sqlite3_column_text(s, 0)), at = (long)sqlite3_column_int64(s, 1);
		snprintf(did, 64, "%s", sqlite3_column_text(s, 2));
	}
	sqlite3_finalize(s);
	if (!*want || !tok || strlen(tok) != 11 || CRYPTO_memcmp(want, got, 11))
		return *e = err(c, 400, "InvalidToken", "token is invalid"), -1;
	if (time(NULL) - at > EMAIL_TOKEN_TTL) return *e = err(c, 400, "ExpiredToken", "token has expired"), -1;
	exec1(q("DELETE FROM email_token WHERE did=? AND purpose=?", 2, did, purpose));
	return 0;
}

/* Mails a fresh token: 0 sent, -1 failed, -2 over 5 mails per account per hour
 * (so we can't be used to spam someone). */
static int send_token(const account *a, const char *purpose, const char *subject, const char *what) {
	char tok[12], text[512];
	if (rate_limited("email", a->did, 5, 3600)) return -2;
	if (new_email_token(a->did, purpose, tok)) return -1;
	snprintf(text, sizeof text, "Your code to %s on %s is:\r\n\r\n    %s\r\n\r\nIt expires in 15 minutes. "
	         "If you didn't ask for this, ignore this mail.", what, hostname, tok);
	return send_mail(a->email, subject, text);
}

/* Replies ok, or the error send_token hit. */
static res mail_token(struct MHD_Connection *c, const account *a, const char *purpose, const char *subject,
                      const char *what, cJSON *ok) {
	int rc = send_token(a, purpose, subject, what);
	if (!rc) return reply(c, 200, ok);
	cJSON_Delete(ok);
	return rc == -2 ? too_many(c) : err(c, 500, "InternalServerError", "could not send email");
}

res request_email_confirmation(struct MHD_Connection *c, cJSON *b) {
	(void)b;
	account a;
	res e;
	if (auth_account(c, &a, &e)) return e;
	if (!*a.email) return err(c, 400, "InvalidRequest", "account has no email address");
	return mail_token(c, &a, "confirm_email", "Confirm your email", "confirm this email address", cJSON_CreateObject());
}

res confirm_email(struct MHD_Connection *c, cJSON *b) {
	account a;
	res e;
	char now[32];
	if (auth_account(c, &a, &e)) return e;
	const char *email = str(b, "email");
	if (!email || !*a.email || strcasecmp(email, a.email)) return err(c, 400, "InvalidEmail", "email does not match");
	if (use_email_token(c, a.did, "confirm_email", str(b, "token"), &e)) return e;
	now_iso(now);
	return exec1(q("UPDATE account SET email_confirmed_at=? WHERE did=?", 2, now, a.did))
	           ? err(c, 500, "InternalServerError", "update failed")
	           : send_body(c, 200, "application/json", strdup("{}"));
}

/* A confirmed address can only be changed with a token mailed to it. */
res request_email_update(struct MHD_Connection *c, cJSON *b) {
	(void)b;
	account a;
	res e;
	if (auth_account(c, &a, &e)) return e;
	cJSON *o = cJSON_CreateObject();
	cJSON_AddBoolToObject(o, "tokenRequired", a.email_confirmed);
	if (!a.email_confirmed) return reply(c, 200, o);
	return mail_token(c, &a, "update_email", "Change your email", "change your email address", o);
}

res update_email(struct MHD_Connection *c, cJSON *b) {
	account a, other;
	res e;
	if (auth_account(c, &a, &e)) return e;
	const char *email = str(b, "email");
	if (!email || !valid_email(email)) return err(c, 400, "InvalidRequest", "invalid email");
	if (!find_account(email, 1, &other) && strcmp(other.did, a.did))
		return err(c, 400, "InvalidRequest", "email already taken");
	if (a.email_confirmed) {
		if (!str(b, "token")) return err(c, 400, "TokenRequired", "confirmation token required");
		if (use_email_token(c, a.did, "update_email", str(b, "token"), &e)) return e;
	}
	if (!strcasecmp(email, a.email)) return send_body(c, 200, "application/json", strdup("{}"));
	return exec1(q("UPDATE account SET email=?, email_confirmed_at=NULL WHERE did=?", 2, email, a.did))
	           ? err(c, 500, "InternalServerError", "update failed")
	           : send_body(c, 200, "application/json", strdup("{}"));
}

/* Always answers {} so it can't be used to find out which emails have accounts. */
res request_password_reset(struct MHD_Connection *c, cJSON *b) {
	account a;
	char ip[64];
	client_ip(c, ip);
	if (rate_limited("reset-ip", ip, 10, 3600)) return too_many(c);
	const char *email = str(b, "email");
	if (email && valid_email(email) && !find_account(email, 1, &a) && !strcasecmp(email, a.email) && !a.takedown)
		send_token(&a, "reset_password", "Reset your password", "reset your password");
	return send_body(c, 200, "application/json", strdup("{}"));
}

/* Unauthenticated: the token alone picks the account, so guesses are capped per IP. */
res reset_password(struct MHD_Connection *c, cJSON *b) {
	char ip[64], did[64] = "";
	res e;
	client_ip(c, ip);
	if (rate_limited("reset-try-ip", ip, 20, 300)) return too_many(c);
	const char *pw = str(b, "password");
	if (!pw || !*pw) return err(c, 400, "InvalidRequest", "password is required");
	if (use_email_token(c, did, "reset_password", str(b, "token"), &e)) return e;
	return set_password(did, pw) ? err(c, 500, "InternalServerError", "update failed")
	                             : send_body(c, 200, "application/json", strdup("{}"));
}
