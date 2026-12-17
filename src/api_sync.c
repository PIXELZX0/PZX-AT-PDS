/* api_sync.c — XRPC: repo export and status (com.atproto.sync.*). */
#include "pds.h"

res get_latest_commit(struct MHD_Connection *c, cJSON *b) {
	(void)b;
	account a;
	res e;
	if (find_repo(c, ARG("did"), 1, &a, &e)) return e;
	cJSON *o = cJSON_CreateObject();
	cJSON_AddStringToObject(o, "cid", a.head);
	cJSON_AddStringToObject(o, "rev", a.rev);
	return reply(c, 200, o);
}

res get_repo_status(struct MHD_Connection *c, cJSON *b) {
	(void)b;
	account a;
	const char *d = ARG("did");
	if (!d || strncmp(d, "did:", 4) || find_account(d, 0, &a)) return err(c, 400, "RepoNotFound", "could not find repo");
	cJSON *o = cJSON_CreateObject();
	cJSON_AddStringToObject(o, "did", a.did);
	cJSON_AddBoolToObject(o, "active", !a.takedown);
	if (a.takedown) cJSON_AddStringToObject(o, "status", "takendown");
	cJSON_AddStringToObject(o, "rev", a.rev);
	return reply(c, 200, o);
}

res list_repos(struct MHD_Connection *c, cJSON *b) {
	(void)b;
	const char *lim = ARG("limit");
	int limit = lim ? atoi(lim) : 500;
	if (limit < 1 || limit > 1000) return err(c, 400, "InvalidRequest", "limit must be 1-1000");
	char limstr[8], last[64] = "";
	snprintf(limstr, sizeof limstr, "%d", limit);
	sqlite3_stmt *s = q("SELECT did,head,rev,takedown IS NOT NULL FROM account WHERE ?1 IS NULL OR did>?1 ORDER BY did "
	                    "LIMIT CAST(?2 AS INTEGER)",
	                    2, ARG("cursor"), limstr);
	cJSON *o = cJSON_CreateObject(), *arr = cJSON_AddArrayToObject(o, "repos");
	int n = 0;
	for (; sqlite3_step(s) == SQLITE_ROW; n++) {
		cJSON *r = cJSON_CreateObject();
		snprintf(last, sizeof last, "%s", sqlite3_column_text(s, 0));
		cJSON_AddStringToObject(r, "did", last);
		cJSON_AddStringToObject(r, "head", (const char *)sqlite3_column_text(s, 1));
		cJSON_AddStringToObject(r, "rev", (const char *)sqlite3_column_text(s, 2));
		cJSON_AddBoolToObject(r, "active", !sqlite3_column_int(s, 3));
		if (sqlite3_column_int(s, 3)) cJSON_AddStringToObject(r, "status", "takendown");
		cJSON_AddItemToArray(arr, r);
	}
	sqlite3_finalize(s);
	if (n == limit) cJSON_AddStringToObject(o, "cursor", last);
	return reply(c, 200, o);
}

/* Whole repo as CAR v1: commit, MST nodes, records.
 * ponytail: always a full export; the `since` diff param is ignored. */
res get_repo(struct MHD_Connection *c, cJSON *b) {
	(void)b;
	account a;
	res e;
	if (find_repo(c, ARG("did"), 1, &a, &e)) return e;
	buf car = {0}, blk = {0};
	unsigned char cid[36];
	sqlite3_stmt *s = q("SELECT head_block FROM account WHERE did=?", 1, a.did);
	if (sqlite3_step(s) == SQLITE_ROW) put(&blk, sqlite3_column_blob(s, 0), (size_t)sqlite3_column_bytes(s, 0));
	sqlite3_finalize(s);
	cid_of(&blk, cid);
	car_header(&car, cid);
	emit(&car, &blk, cid);
	mst_root(a.did, &car, NULL, cid);
	s = q("SELECT value FROM record WHERE did=?", 1, a.did);
	while (sqlite3_step(s) == SQLITE_ROW) {
		cJSON *v = cJSON_Parse((const char *)sqlite3_column_text(s, 0));
		blk.n = 0;
		cbor(&blk, v); /* validated on write, so this succeeds */
		cJSON_Delete(v);
		emit(&car, &blk, cid);
	}
	sqlite3_finalize(s);
	free(blk.p);
	return send_raw(c, 200, "application/vnd.ipld.car", car.p, car.n);
}
