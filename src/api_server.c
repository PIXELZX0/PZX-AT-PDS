/* api_server.c — XRPC: server info, signup, sessions, preferences. */
#include <ctype.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include "pds.h"

/* app.bsky.actor preferences live on the PDS, not the AppView. */
res get_prefs(struct MHD_Connection *c, cJSON *b) {
	(void)b;
	char did[64];
	if (auth(c, "com.atproto.access", did)) return err(c, 401, "AuthenticationRequired", "invalid or expired token");
	sqlite3_stmt *s = q("SELECT prefs FROM pref WHERE did=?", 1, did);
	cJSON *o = cJSON_CreateObject(),
	      *p = sqlite3_step(s) == SQLITE_ROW ? cJSON_Parse((const char *)sqlite3_column_text(s, 0)) : NULL;
	sqlite3_finalize(s);
	cJSON_AddItemToObject(o, "preferences", p ? p : cJSON_CreateArray());
	return reply(c, 200, o);
}

res put_prefs(struct MHD_Connection *c, cJSON *b) {
	char did[64];
	if (auth(c, "com.atproto.access", did)) return err(c, 401, "AuthenticationRequired", "invalid or expired token");
	cJSON *p = cJSON_GetObjectItemCaseSensitive(b, "preferences");
	if (!cJSON_IsArray(p)) return err(c, 400, "InvalidRequest", "preferences must be an array");
	char *json = cJSON_PrintUnformatted(p);
	int rc = exec1(q("INSERT OR REPLACE INTO pref(did, prefs) VALUES(?,?)", 2, did, json));
	free(json);
	return rc ? err(c, 500, "InternalServerError", "write failed") : send_body(c, 200, "application/json", strdup("{}"));
}

res health(struct MHD_Connection *c, cJSON *b) {
	(void)b;
	cJSON *o = cJSON_CreateObject();
	cJSON_AddStringToObject(o, "version", PDS_VERSION);
	return reply(c, 200, o);
}

res describe_server(struct MHD_Connection *c, cJSON *b) {
	(void)b;
	char dom[300];
	snprintf(dom, sizeof dom, ".%s", hostname);
	const char *doms[] = {dom};
	cJSON *o = cJSON_CreateObject();
	cJSON_AddStringToObject(o, "did", service_did);
	cJSON_AddItemToObject(o, "availableUserDomains", cJSON_CreateStringArray(doms, 1));
	cJSON_AddBoolToObject(o, "inviteCodeRequired", invite_required);
	return reply(c, 200, o);
}

res create_account(struct MHD_Connection *c, cJSON *b) {
	char ip[64];
	client_ip(c, ip);
	if (rate_limited("signup-ip", ip, 10, 3600)) return too_many(c);
	const char *h = str(b, "handle"), *pw = str(b, "password"), *email = str(b, "email");
	if (!h || !pw || !*pw) return err(c, 400, "InvalidRequest", "handle and password are required");
	char handle[256];
	if (strlen(h) >= sizeof handle) return err(c, 400, "InvalidHandle", "handle too long");
	for (size_t i = 0; (handle[i] = (char)tolower((unsigned char)h[i])); i++);
	if (!valid_handle(handle)) return err(c, 400, "InvalidHandle", "handle must be <name>.<hostname>");
	if (email && !valid_email(email)) return err(c, 400, "InvalidRequest", "invalid email");
	account a;
	if (!find_account(handle, 0, &a)) return err(c, 400, "HandleNotAvailable", "handle already taken");
	if (email && !find_account(email, 1, &a)) return err(c, 400, "InvalidRequest", "email already taken");
	const char *code = str(b, "inviteCode");
	if (invite_required) {
		sqlite3_stmt *s = q("SELECT 1 FROM invite WHERE code=? AND uses_left>0", 1, code);
		int ok = code && sqlite3_step(s) == SQLITE_ROW;
		sqlite3_finalize(s);
		if (!ok) return err(c, 400, "InvalidInviteCode", "invite code is missing, unknown or used up");
	}

	unsigned char salt[16];
	RAND_bytes(salt, sizeof salt);
	snprintf(a.handle, sizeof a.handle, "%s", handle);
	snprintf(a.email, sizeof a.email, "%s", email ? email : "");
	hex(salt, sizeof salt, a.salt);
	hash_pw(pw, a.salt, a.hash);
	char *pem = new_key_pem();
	EVP_PKEY *k = pem ? load_key(pem) : NULL;
	char *op = k && !pub_multikey(k, a.pubkey) ? plc_op(k, a.pubkey, a.handle, NULL, a.did) : NULL;
	char plc[600];
	EVP_PKEY_free(k);
	snprintf(plc, sizeof plc, "%s/%s", plc_url ? plc_url : "", a.did);
	buf blocks = {0};
	char now[32];
	now_iso(now);
	sqlite3_exec(db, "BEGIN", NULL, NULL, NULL);
	int rc = !op ||
	         (invite_required && exec1(q("UPDATE invite SET uses_left=uses_left-1 WHERE code=?", 1, code))) ||
	         exec1(q("INSERT INTO account(did,handle,email,salt,hash,key,pubkey,plc_op,created_at) "
	                 "VALUES(?,?,?,?,?,?,?,?,?)",
	                 9, a.did, a.handle, email, a.salt, a.hash, pem, a.pubkey, op, now)) ||
	         new_commit(a.did, &blocks, a.head, a.rev) || /* empty repo */
	         identity_event(a.did, a.handle) || account_event(a.did, NULL) ||
	         commit_event(a.did, NULL, NULL, a.head, a.rev, &blocks, NULL, 0) || (plc_url && post_json(plc, op));
	sqlite3_exec(db, rc ? "ROLLBACK" : "COMMIT", NULL, NULL, NULL);
	free(pem), free(op), free(blocks.p);
	broadcast();
	if (rc) return err(c, 500, "InternalServerError", "could not create account");
	dns_queue(a.handle);
	request_crawl();
	return session_start(c, &a);
}

res create_session(struct MHD_Connection *c, cJSON *b) {
	const char *id = str(b, "identifier"), *pw = str(b, "password");
	account a;
	char h[65], ip[64];
	client_ip(c, ip);
	/* per IP stops spraying, per identifier stops guessing one account's password */
	if (rate_limited("login-ip", ip, 30, 300) | rate_limited("login-id", id ? id : "", 10, 300)) return too_many(c);
	if (!id || !pw || find_account(id, 1, &a)) {
		hash_pw("x", "timing", h); /* keep unknown-user path as slow as a real check */
		return err(c, 401, "AuthenticationRequired", "Invalid identifier or password");
	}
	hash_pw(pw, a.salt, h);
	if (CRYPTO_memcmp(h, a.hash, 64)) return err(c, 401, "AuthenticationRequired", "Invalid identifier or password");
	if (a.takedown) return err(c, 401, "AccountTakedown", "account has been taken down");
	return session_start(c, &a);
}

res get_session(struct MHD_Connection *c, cJSON *b) {
	(void)b;
	char did[64];
	account a;
	if (auth(c, "com.atproto.access", did) || find_account(did, 0, &a))
		return err(c, 401, "AuthenticationRequired", "invalid or expired token");
	cJSON *o = cJSON_CreateObject();
	cJSON_AddStringToObject(o, "handle", a.handle);
	cJSON_AddStringToObject(o, "did", a.did);
	if (*a.email) cJSON_AddStringToObject(o, "email", a.email);
	cJSON_AddBoolToObject(o, "emailConfirmed", a.email_confirmed);
	cJSON_AddItemToObject(o, "didDoc", did_doc(&a));
	cJSON_AddBoolToObject(o, "active", 1);
	return reply(c, 200, o);
}

res refresh_session(struct MHD_Connection *c, cJSON *b) {
	(void)b;
	return session_refresh(c);
}

res delete_session(struct MHD_Connection *c, cJSON *b) {
	(void)b;
	return session_end(c) ? err(c, 401, "AuthenticationRequired", "refresh token required")
	                      : send_body(c, 200, "application/json", strdup("{}"));
}
