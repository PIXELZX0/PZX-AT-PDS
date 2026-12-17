/* api_admin.c — XRPC: admin routes and invite codes. */
#include <math.h>
#include <openssl/rand.h>
#include "pds.h"

res admin_sync_dns(struct MHD_Connection *c, cJSON *b) {
	(void)b;
	res e;
	if (admin(c, &e)) return e;
	if (!dns_provider) return err(c, 400, "DnsNotConfigured", "set PDS_DNS_PROVIDER to publish handle TXT records");
	sqlite3_stmt *s = q("SELECT handle FROM account", 0);
	int n = 0;
	while (sqlite3_step(s) == SQLITE_ROW) {
		const char *h = (const char *)sqlite3_column_text(s, 0);
		if (dns_managed(h)) dns_queue(h), n++;
	}
	sqlite3_finalize(s);
	cJSON *o = cJSON_CreateObject();
	cJSON_AddStringToObject(o, "provider", dns_provider);
	cJSON_AddNumberToObject(o, "queued", n);
	return reply(c, 200, o);
}

res admin_get_account_info(struct MHD_Connection *c, cJSON *b) {
	(void)b;
	res e;
	account a;
	if (admin(c, &e)) return e;
	const char *d = ARG("did");
	if (!d || strncmp(d, "did:", 4) || find_account(d, 0, &a))
		return err(c, 400, "AccountNotFound", "account not found");
	sqlite3_stmt *s = q("SELECT ifnull(created_at, '1970-01-01T00:00:00.000Z') FROM account WHERE did=?", 1, a.did);
	sqlite3_step(s);
	cJSON *o = cJSON_CreateObject();
	cJSON_AddStringToObject(o, "did", a.did);
	cJSON_AddStringToObject(o, "handle", a.handle);
	if (*a.email) cJSON_AddStringToObject(o, "email", a.email);
	cJSON_AddStringToObject(o, "indexedAt", (const char *)sqlite3_column_text(s, 0));
	sqlite3_finalize(s);
	return reply(c, 200, o);
}

/* ponytail: removes the account and its data here but leaves its PLC entry
 * and old firehose events in place, as the reference PDS does. */
res admin_delete_account(struct MHD_Connection *c, cJSON *b) {
	res e;
	account a;
	if (admin(c, &e)) return e;
	const char *d = str(b, "did");
	if (!d || strncmp(d, "did:", 4) || find_account(d, 0, &a))
		return err(c, 400, "AccountNotFound", "account not found");
	sqlite3_exec(db, "BEGIN", NULL, NULL, NULL);
	int rc = exec1(q("DELETE FROM record WHERE did=?", 1, a.did)) || exec1(q("DELETE FROM blob WHERE did=?", 1, a.did)) ||
	         exec1(q("DELETE FROM pref WHERE did=?", 1, a.did)) || exec1(q("DELETE FROM email_token WHERE did=?", 1, a.did)) ||
	         exec1(q("DELETE FROM session WHERE did=?", 1, a.did)) || exec1(q("DELETE FROM account WHERE did=?", 1, a.did)) ||
	         account_event(a.did, "deleted");
	sqlite3_exec(db, rc ? "ROLLBACK" : "COMMIT", NULL, NULL, NULL);
	broadcast();
	if (!rc) dns_queue(a.handle);
	return rc ? err(c, 500, "InternalServerError", "delete failed") : send_body(c, 200, "application/json", strdup("{}"));
}

/* Repo takedowns only: logins, tokens and public reads stop working. */
res admin_update_subject_status(struct MHD_Connection *c, cJSON *b) {
	res e;
	account a;
	if (admin(c, &e)) return e;
	cJSON *subj = cJSON_GetObjectItemCaseSensitive(b, "subject"), *td = cJSON_GetObjectItemCaseSensitive(b, "takedown");
	const char *type = str(subj, "$type"), *d = str(subj, "did");
	if (!type || strcmp(type, "com.atproto.admin.defs#repoRef") || !d)
		return err(c, 400, "InvalidRequest", "only repoRef subjects are supported");
	if (find_account(d, 0, &a) || strcmp(a.did, d)) return err(c, 400, "AccountNotFound", "account not found");
	if (td) {
		int on = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(td, "applied"));
		const char *ref = str(td, "ref");
		sqlite3_exec(db, "BEGIN", NULL, NULL, NULL);
		int rc = exec1(q("UPDATE account SET takedown=? WHERE did=?", 2, on ? (ref ? ref : "takendown") : NULL, a.did)) ||
		         account_event(a.did, on ? "takendown" : NULL);
		sqlite3_exec(db, rc ? "ROLLBACK" : "COMMIT", NULL, NULL, NULL);
		broadcast();
		if (rc) return err(c, 500, "InternalServerError", "update failed");
	}
	cJSON *o = cJSON_CreateObject();
	cJSON_AddItemToObject(o, "subject", cJSON_Duplicate(subj, 1));
	if (td) cJSON_AddItemToObject(o, "takedown", cJSON_Duplicate(td, 1));
	return reply(c, 200, o);
}

res admin_update_password(struct MHD_Connection *c, cJSON *b) {
	res e;
	account a;
	if (admin(c, &e)) return e;
	const char *d = str(b, "did"), *pw = str(b, "password");
	if (!pw || !*pw) return err(c, 400, "InvalidRequest", "password is required");
	if (!d || strncmp(d, "did:", 4) || find_account(d, 0, &a))
		return err(c, 400, "AccountNotFound", "account not found");
	return set_password(a.did, pw)
	           ? err(c, 500, "InternalServerError", "update failed")
	           : send_body(c, 200, "application/json", strdup("{}"));
}

res create_invite_code(struct MHD_Connection *c, cJSON *b) {
	res e;
	if (admin(c, &e)) return e;
	cJSON *uc = cJSON_GetObjectItemCaseSensitive(b, "useCount");
	const char *for_acct = str(b, "forAccount");
	if (!cJSON_IsNumber(uc) || uc->valuedouble < 1 || uc->valuedouble > 100000 || uc->valuedouble != floor(uc->valuedouble))
		return err(c, 400, "InvalidRequest", "useCount must be a positive integer");
	unsigned char rnd[10];
	char code[300], tail[20], uses[16];
	RAND_bytes(rnd, sizeof rnd);
	b32(rnd, sizeof rnd, tail); /* 16 chars, 80 bits */
	snprintf(code, sizeof code, "%s-%.5s-%.5s-%.6s", hostname, tail, tail + 5, tail + 10);
	for (char *p = code; *p; p++) *p = *p == '.' ? '-' : *p;
	snprintf(uses, sizeof uses, "%d", (int)uc->valuedouble);
	char now[32];
	now_iso(now);
	if (exec1(q("INSERT INTO invite(code, uses_left, for_account, created_at) VALUES(?, CAST(? AS INTEGER), ?, ?)", 4,
	            code, uses, for_acct ? for_acct : "admin", now)))
		return err(c, 500, "InternalServerError", "could not create invite code");
	cJSON *o = cJSON_CreateObject();
	cJSON_AddStringToObject(o, "code", code);
	return reply(c, 200, o);
}

/* Newest first. ponytail: no cursor, capped at 500; page if invites pile up. */
res admin_get_invite_codes(struct MHD_Connection *c, cJSON *b) {
	(void)b;
	res e;
	if (admin(c, &e)) return e;
	sqlite3_stmt *s = q("SELECT code, uses_left, for_account, ifnull(created_at, '1970-01-01T00:00:00.000Z')"
	                    " FROM invite ORDER BY rowid DESC LIMIT 500", 0);
	cJSON *o = cJSON_CreateObject(), *arr = cJSON_AddArrayToObject(o, "codes");
	while (sqlite3_step(s) == SQLITE_ROW) {
		cJSON *r = cJSON_CreateObject();
		cJSON_AddStringToObject(r, "code", (const char *)sqlite3_column_text(s, 0));
		cJSON_AddNumberToObject(r, "available", sqlite3_column_int(s, 1));
		cJSON_AddBoolToObject(r, "disabled", 0);
		cJSON_AddStringToObject(r, "forAccount", (const char *)sqlite3_column_text(s, 2));
		cJSON_AddStringToObject(r, "createdBy", "admin");
		cJSON_AddStringToObject(r, "createdAt", (const char *)sqlite3_column_text(s, 3));
		cJSON_AddArrayToObject(r, "uses");
		cJSON_AddItemToArray(arr, r);
	}
	sqlite3_finalize(s);
	return reply(c, 200, o);
}

/* ponytail: disabling just uses the code up; no separate disabled flag. */
res admin_disable_invite_codes(struct MHD_Connection *c, cJSON *b) {
	res e;
	if (admin(c, &e)) return e;
	cJSON *codes = cJSON_GetObjectItemCaseSensitive(b, "codes"), *it;
	if (!cJSON_IsArray(codes)) return err(c, 400, "InvalidRequest", "codes must be an array");
	cJSON_ArrayForEach(it, codes) if (cJSON_IsString(it)) exec1(q("UPDATE invite SET uses_left=0 WHERE code=?", 1, it->valuestring));
	return send_body(c, 200, "application/json", strdup("{}"));
}

/* Newest first, 50 a page. q matches part of a handle, email or DID; status is
 * "active" or "takendown". */
res admin_list_accounts(struct MHD_Connection *c, cJSON *b) {
	(void)b;
	res e;
	if (admin(c, &e)) return e;
	const char *lim = ARG("limit"), *status = ARG("status");
	int limit = lim ? atoi(lim) : 50, n = 0;
	if (limit < 1 || limit > 100) return err(c, 400, "InvalidRequest", "limit must be 1-100");
	if (status && strcmp(status, "active") && strcmp(status, "takendown"))
		return err(c, 400, "InvalidRequest", "status must be active or takendown");
	char limstr[8], cursor[24] = "";
	snprintf(limstr, sizeof limstr, "%d", limit);
	sqlite3_stmt *s =
	    q("SELECT a.rowid, a.did, a.handle, ifnull(a.email,''), a.email_confirmed_at IS NOT NULL,"
	      " ifnull(a.created_at,'1970-01-01T00:00:00.000Z'), a.takedown IS NULL,"
	      " (SELECT count(*) FROM record WHERE did=a.did), (SELECT count(*) FROM blob WHERE did=a.did),"
	      " (SELECT ifnull(sum(size),0) FROM blob WHERE did=a.did),"
	      " (SELECT count(*) FROM session WHERE did=a.did AND expires_at>CAST(strftime('%s','now') AS INTEGER))"
	      " FROM account a WHERE (?1 IS NULL OR a.rowid<CAST(?1 AS INTEGER))"
	      " AND (?2 IS NULL OR instr(a.handle,lower(?2)) OR instr(lower(ifnull(a.email,'')),lower(?2)) OR instr(a.did,?2))"
	      " AND (?3 IS NULL OR (a.takedown IS NULL)=(?3='active'))"
	      " ORDER BY a.rowid DESC LIMIT CAST(?4 AS INTEGER)",
	      4, ARG("cursor"), ARG("q"), status, limstr);
	cJSON *o = cJSON_CreateObject(), *arr = cJSON_AddArrayToObject(o, "accounts");
	for (; sqlite3_step(s) == SQLITE_ROW; n++) {
		cJSON *r = cJSON_CreateObject();
		snprintf(cursor, sizeof cursor, "%lld", (long long)sqlite3_column_int64(s, 0));
		cJSON_AddStringToObject(r, "did", (const char *)sqlite3_column_text(s, 1));
		cJSON_AddStringToObject(r, "handle", (const char *)sqlite3_column_text(s, 2));
		if (*sqlite3_column_text(s, 3)) cJSON_AddStringToObject(r, "email", (const char *)sqlite3_column_text(s, 3));
		cJSON_AddBoolToObject(r, "emailConfirmed", sqlite3_column_int(s, 4));
		cJSON_AddStringToObject(r, "createdAt", (const char *)sqlite3_column_text(s, 5));
		cJSON_AddBoolToObject(r, "active", sqlite3_column_int(s, 6));
		cJSON_AddNumberToObject(r, "records", sqlite3_column_double(s, 7));
		cJSON_AddNumberToObject(r, "blobs", sqlite3_column_double(s, 8));
		cJSON_AddNumberToObject(r, "blobBytes", sqlite3_column_double(s, 9));
		cJSON_AddNumberToObject(r, "sessions", sqlite3_column_double(s, 10));
		cJSON_AddItemToArray(arr, r);
	}
	sqlite3_finalize(s);
	if (n == limit) cJSON_AddStringToObject(o, "cursor", cursor);
	return reply(c, 200, o);
}

static void add_setting(cJSON *o, const char *k, const char *v) {
	if (v) cJSON_AddStringToObject(o, k, v);
	else cJSON_AddNullToObject(o, k);
}

/* Totals and settings for the admin panel. Secrets, and the SMTP URL that holds
 * one, are only reported as set or not. */
res admin_get_server_info(struct MHD_Connection *c, cJSON *b) {
	(void)b;
	res e;
	if (admin(c, &e)) return e;
	static const char *names[] = {"accounts", "takendown", "records", "blobs", "blobBytes", "sessions", "openInvites", "events"};
	sqlite3_stmt *s = q("SELECT (SELECT count(*) FROM account), (SELECT count(*) FROM account WHERE takedown IS NOT NULL),"
	                    " (SELECT count(*) FROM record), (SELECT count(*) FROM blob), (SELECT ifnull(sum(size),0) FROM blob),"
	                    " (SELECT count(*) FROM session WHERE expires_at>CAST(strftime('%s','now') AS INTEGER)),"
	                    " (SELECT count(*) FROM invite WHERE uses_left>0), (SELECT count(*) FROM event),"
	                    " (SELECT page_count*page_size FROM pragma_page_count, pragma_page_size)", 0);
	sqlite3_step(s);
	cJSON *o = cJSON_CreateObject(), *n = cJSON_AddObjectToObject(o, "counts"), *t = cJSON_AddObjectToObject(o, "settings");
	for (int i = 0; i < 8; i++) cJSON_AddNumberToObject(n, names[i], sqlite3_column_double(s, i));
	cJSON_AddNumberToObject(o, "dbBytes", sqlite3_column_double(s, 8));
	sqlite3_finalize(s);
	cJSON_AddStringToObject(o, "did", service_did);
	cJSON_AddStringToObject(o, "version", PDS_VERSION);
	cJSON_AddBoolToObject(t, "inviteRequired", invite_required);
	cJSON_AddBoolToObject(t, "emailConfirmationRequired", require_email_confirmed);
	cJSON_AddBoolToObject(t, "trustProxy", trust_proxy);
	cJSON_AddBoolToObject(t, "jwtSecret", *env("PDS_JWT_SECRET", "") != 0);
	cJSON_AddBoolToObject(t, "smtp", smtp_url != NULL);
	add_setting(t, "mailFrom", mail_from);
	add_setting(t, "dnsProvider", dns_provider);
	add_setting(t, "plc", plc_url);
	add_setting(t, "crawlers", crawlers);
	add_setting(t, "appview", appview_url);
	return reply(c, 200, o);
}
