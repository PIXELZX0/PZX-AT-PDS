/* auth.c — passwords, session tokens (HS256 JWT), admin auth. */
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include "pds.h"

#define ACCESS_TTL (2 * 3600)
#define REFRESH_TTL (60 * 24 * 3600)
#define REFRESH_GRACE (2 * 3600) /* how long a replaced refresh token still works */

/* What our tokens say: the account, the session (a row in the session table)
 * and, in refresh tokens, which of the session's refresh tokens this is. */
typedef struct { char did[64], sid[33], jti[33]; } claims;

static void make_jwt(const claims *t, const char *scope, const char *typ, long ttl, char out[1024]) {
	char hdr[64], payload[600], h64[128], p64[804];
	unsigned char sig[32];
	unsigned int siglen;
	long now = (long)time(NULL);
	snprintf(hdr, sizeof hdr, "{\"alg\":\"HS256\",\"typ\":\"%s\"}", typ);
	snprintf(payload, sizeof payload, "{\"scope\":\"%s\",\"sub\":\"%s\",\"aud\":\"%s\",\"sid\":\"%s\",\"jti\":\"%s\",\"iat\":%ld,\"exp\":%ld}",
	         scope, t->did, service_did, t->sid, t->jti, now, now + ttl);
	b64url((unsigned char *)hdr, strlen(hdr), h64);
	b64url((unsigned char *)payload, strlen(payload), p64);
	int n = snprintf(out, 1024, "%s.%s", h64, p64);
	HMAC(EVP_sha256(), jwt_secret, sizeof jwt_secret, (unsigned char *)out, n, sig, &siglen);
	out[n++] = '.';
	b64url(sig, siglen, out + n);
}

/* Checks token signature, expiry and scope, not whether its session still exists. */
static int verify_jwt(const char *tok, const char *scope, claims *t) {
	const char *d1 = strchr(tok, '.'), *d2 = d1 ? strchr(d1 + 1, '.') : NULL;
	if (!d2 || strlen(d2 + 1) != 43) return -1;
	unsigned char sig[32], payload[3100];
	unsigned int siglen;
	char want[64];
	HMAC(EVP_sha256(), jwt_secret, sizeof jwt_secret, (const unsigned char *)tok, d2 - tok, sig, &siglen);
	b64url(sig, siglen, want);
	if (CRYPTO_memcmp(want, d2 + 1, 43)) return -1;
	int n = b64url_dec(d1 + 1, d2 - d1 - 1, payload);
	if (n < 0) return -1;
	cJSON *p = cJSON_ParseWithLength((char *)payload, n);
	cJSON *sc = cJSON_GetObjectItemCaseSensitive(p, "scope"), *sub = cJSON_GetObjectItemCaseSensitive(p, "sub"),
	      *exp = cJSON_GetObjectItemCaseSensitive(p, "exp");
	const char *sid = str(p, "sid"), *jti = str(p, "jti");
	int ok = cJSON_IsString(sc) && !strcmp(sc->valuestring, scope) && cJSON_IsString(sub) &&
	         strlen(sub->valuestring) < 64 && cJSON_IsNumber(exp) && exp->valuedouble > (double)time(NULL) &&
	         sid && strlen(sid) == 32 && jti && strlen(jti) <= 32;
	if (ok) strcpy(t->did, sub->valuestring), strcpy(t->sid, sid), strcpy(t->jti, jti);
	cJSON_Delete(p);
	return ok ? 0 : -1;
}

void hash_pw(const char *pw, const char *salt, char out[65]) {
	unsigned char h[32];
	PKCS5_PBKDF2_HMAC(pw, (int)strlen(pw), (const unsigned char *)salt, (int)strlen(salt), 100000, EVP_sha256(),
	                  sizeof h, h);
	hex(h, sizeof h, out);
}

/* Also ends every session of the account. */
int set_password(const char *did, const char *pw) {
	unsigned char salt[16];
	char salt_hex[33], hash[65];
	RAND_bytes(salt, sizeof salt);
	hex(salt, sizeof salt, salt_hex);
	hash_pw(pw, salt_hex, hash);
	sqlite3_exec(db, "BEGIN", NULL, NULL, NULL);
	int rc = exec1(q("UPDATE account SET salt=?, hash=? WHERE did=?", 3, salt_hex, hash, did)) ||
	         exec1(q("DELETE FROM session WHERE did=?", 1, did));
	sqlite3_exec(db, rc ? "ROLLBACK" : "COMMIT", NULL, NULL, NULL);
	return rc ? -1 : 0;
}

static int bearer(struct MHD_Connection *c, const char *scope, claims *t) {
	const char *h = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "Authorization");
	return !h || strncmp(h, "Bearer ", 7) || verify_jwt(h + 7, scope, t) ? -1 : 0;
}

/* Valid bearer token of a session that hasn't been ended, for an account that
 * still exists and isn't taken down. */
int auth(struct MHD_Connection *c, const char *scope, char did[64]) {
	claims t;
	if (bearer(c, scope, &t)) return -1;
	pthread_mutex_lock(&big);
	sqlite3_stmt *s = q("SELECT 1 FROM session s JOIN account a ON a.did=s.did WHERE s.id=? AND s.did=? AND a.takedown IS NULL",
	                    2, t.sid, t.did);
	int ok = sqlite3_step(s) == SQLITE_ROW;
	sqlite3_finalize(s);
	pthread_mutex_unlock(&big);
	if (ok) strcpy(did, t.did);
	return ok ? 0 : -1;
}

/* ---------- sessions ---------- */

/* One row per login. Access and refresh tokens both name the row, so deleting
 * it ends them at once. Each refresh replaces the refresh token; the one before
 * it keeps working for REFRESH_GRACE, in case the reply got lost or two tabs
 * refreshed together, and is answered with the current one. */

static void random_id(char out[33]) {
	unsigned char rnd[16];
	RAND_bytes(rnd, sizeof rnd);
	hex(rnd, sizeof rnd, out);
}

static res send_session(struct MHD_Connection *c, const account *a, const claims *refresh) {
	char at[1024], rt[1024];
	claims access = *refresh;
	*access.jti = 0;
	make_jwt(&access, "com.atproto.access", "at+jwt", ACCESS_TTL, at);
	make_jwt(refresh, "com.atproto.refresh", "refresh+jwt", REFRESH_TTL, rt);
	cJSON *o = cJSON_CreateObject();
	cJSON_AddStringToObject(o, "accessJwt", at);
	cJSON_AddStringToObject(o, "refreshJwt", rt);
	cJSON_AddStringToObject(o, "handle", a->handle);
	cJSON_AddStringToObject(o, "did", a->did);
	if (*a->email) cJSON_AddStringToObject(o, "email", a->email);
	cJSON_AddBoolToObject(o, "emailConfirmed", a->email_confirmed);
	cJSON_AddItemToObject(o, "didDoc", did_doc(a));
	cJSON_AddBoolToObject(o, "active", 1);
	return reply(c, 200, o);
}

/* Starts a session and replies with its tokens. */
res session_start(struct MHD_Connection *c, const account *a) {
	claims t;
	char now[24], exp[24];
	snprintf(t.did, sizeof t.did, "%s", a->did);
	random_id(t.sid), random_id(t.jti);
	snprintf(now, sizeof now, "%ld", (long)time(NULL));
	snprintf(exp, sizeof exp, "%ld", (long)time(NULL) + REFRESH_TTL);
	exec1(q("DELETE FROM session WHERE expires_at<CAST(? AS INTEGER)", 1, now));
	if (exec1(q("INSERT INTO session(id,did,jti,expires_at) VALUES(?,?,?,CAST(? AS INTEGER))", 4, t.sid, t.did, t.jti, exp)))
		return err(c, 500, "InternalServerError", "could not create session");
	return send_session(c, a, &t);
}

/* Trades the request's refresh token for new tokens. */
res session_refresh(struct MHD_Connection *c) {
	claims t;
	account a;
	char cur[33] = "", prev[33] = "", until[24], exp[24];
	long now = (long)time(NULL), prev_until = 0;
	if (bearer(c, "com.atproto.refresh", &t) || find_account(t.did, 0, &a) || a.takedown)
		return err(c, 401, "ExpiredToken", "invalid or expired refresh token");
	sqlite3_stmt *s = q("SELECT jti, ifnull(prev_jti,''), prev_until FROM session WHERE id=? AND did=?", 2, t.sid, t.did);
	if (sqlite3_step(s) == SQLITE_ROW) {
		snprintf(cur, sizeof cur, "%s", sqlite3_column_text(s, 0));
		snprintf(prev, sizeof prev, "%s", sqlite3_column_text(s, 1));
		prev_until = (long)sqlite3_column_int64(s, 2);
	}
	sqlite3_finalize(s);
	if (*cur && !strcmp(t.jti, cur)) {
		strcpy(prev, cur), prev_until = now + REFRESH_GRACE;
		random_id(t.jti);
	} else if (*prev && !strcmp(t.jti, prev) && now < prev_until) {
		strcpy(t.jti, cur);
	} else {
		return err(c, 401, "ExpiredToken", "refresh token has been revoked");
	}
	snprintf(until, sizeof until, "%ld", prev_until);
	snprintf(exp, sizeof exp, "%ld", now + REFRESH_TTL);
	if (exec1(q("UPDATE session SET jti=?, prev_jti=?, prev_until=CAST(? AS INTEGER), expires_at=CAST(? AS INTEGER) WHERE id=?",
	            5, t.jti, prev, until, exp, t.sid)))
		return err(c, 500, "InternalServerError", "could not refresh session");
	return send_session(c, &a, &t);
}

/* Ends the session the request's refresh token belongs to; -1 without a valid one. */
int session_end(struct MHD_Connection *c) {
	claims t;
	if (bearer(c, "com.atproto.refresh", &t)) return -1;
	return exec1(q("DELETE FROM session WHERE id=? AND did=?", 2, t.sid, t.did));
}

/* With PDS_REQUIRE_EMAIL_CONFIRMED, repo writes and blob uploads need a confirmed email. */
res not_confirmed(struct MHD_Connection *c) {
	return err(c, 403, "EmailNotConfirmed", "confirm your email address first");
}

/* Admin calls use HTTP Basic auth as user "admin" with PDS_ADMIN_PASSWORD. */
/* 0 if admin; otherwise queues an error into *e. After 20 failures from an
 * IP in 5 minutes, that IP is refused before the password is even compared. */
int admin(struct MHD_Connection *c, res *e) {
	const char *h = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "Authorization");
	size_t n = strlen(admin_basic);
	char ip[64];
	client_ip(c, ip);
	int *fails = rl_slot("admin-fail", ip, 300);
	if (*fails >= 20) return *e = too_many(c), -1;
	if (n && h && strlen(h) == n && !CRYPTO_memcmp(h, admin_basic, n)) return 0;
	++*fails;
	return *e = err(c, 401, "AuthenticationRequired", "admin auth required"), -1;
}

/* Authenticated account, or queues an error into *e. */
int auth_account(struct MHD_Connection *c, account *a, res *e) {
	char did[64];
	if (auth(c, "com.atproto.access", did) || find_account(did, 0, a))
		return *e = err(c, 401, "AuthenticationRequired", "invalid or expired token"), -1;
	return 0;
}
