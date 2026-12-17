/* api_blob.c — XRPC: blob upload and download. */
#include <openssl/sha.h>
#include "pds.h"

res get_blob(struct MHD_Connection *c, cJSON *b) {
	(void)b;
	account a;
	res e;
	if (find_repo(c, ARG("did"), 1, &a, &e)) return e;
	sqlite3_stmt *s = q("SELECT mime, data FROM blob WHERE did=? AND cid=?", 2, a.did, ARG("cid"));
	res r;
	if (sqlite3_step(s) == SQLITE_ROW) {
		size_t n = (size_t)sqlite3_column_bytes(s, 1);
		void *data = malloc(n ? n : 1);
		memcpy(data, sqlite3_column_blob(s, 1), n);
		r = send_raw(c, 200, (const char *)sqlite3_column_text(s, 0), data, n);
	} else {
		r = err(c, 400, "BlobNotFound", "blob not found");
	}
	sqlite3_finalize(s);
	return r;
}

res list_blobs(struct MHD_Connection *c, cJSON *b) {
	(void)b;
	account a;
	res e;
	if (find_repo(c, ARG("did"), 1, &a, &e)) return e;
	const char *lim = ARG("limit");
	int limit = lim ? atoi(lim) : 500;
	if (limit < 1 || limit > 1000) return err(c, 400, "InvalidRequest", "limit must be 1-1000");
	char limstr[8], last[64] = "";
	snprintf(limstr, sizeof limstr, "%d", limit);
	sqlite3_stmt *s = q("SELECT cid FROM blob WHERE did=?1 AND (?2 IS NULL OR cid>?2) ORDER BY cid "
	                    "LIMIT CAST(?3 AS INTEGER)",
	                    3, a.did, ARG("cursor"), limstr);
	cJSON *o = cJSON_CreateObject(), *arr = cJSON_AddArrayToObject(o, "cids");
	int n = 0;
	for (; sqlite3_step(s) == SQLITE_ROW; n++) {
		snprintf(last, sizeof last, "%s", sqlite3_column_text(s, 0));
		cJSON_AddItemToArray(arr, cJSON_CreateString(last));
	}
	sqlite3_finalize(s);
	if (n == limit) cJSON_AddStringToObject(o, "cursor", last);
	return reply(c, 200, o);
}

/* Raw body (not JSON); the blob's CID is a raw-codec CIDv1.
 * ponytail: blobs are kept forever, even if no record ever references them,
 * and records aren't checked to reference blobs that exist. Add a GC sweep
 * of unreferenced blobs if storage matters. */
res upload_blob(struct MHD_Connection *c, const body *bd) {
	char did[64], cs[64], size[24];
	account a;
	if (auth(c, "com.atproto.access", did) || find_account(did, 0, &a))
		return err(c, 401, "AuthenticationRequired", "invalid or expired token");
	if (require_email_confirmed && !a.email_confirmed) return not_confirmed(c);
	if (bd->too_big) return err(c, 413, "BlobTooLarge", "blob exceeds 5MB");
	const char *mime = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "Content-Type");
	if (!mime || !*mime || strlen(mime) > 128 || strpbrk(mime, "\r\n")) mime = "application/octet-stream";
	unsigned char cid[36] = {0x01, 0x55, 0x12, 0x20}; /* v1, raw, sha2-256 */
	SHA256(bd->n ? (unsigned char *)bd->p : (unsigned char *)"", bd->n, cid + 4);
	cid_str(cid, cs);
	snprintf(size, sizeof size, "%zu", bd->n);
	sqlite3_stmt *s = q("INSERT OR IGNORE INTO blob(did,cid,mime,size,data) VALUES(?1,?2,?3,CAST(?4 AS INTEGER),?5)",
	                    4, did, cs, mime, size);
	sqlite3_bind_blob(s, 5, bd->n ? bd->p : "", (int)bd->n, SQLITE_TRANSIENT);
	if (exec1(s)) return err(c, 500, "InternalServerError", "could not store blob");
	cJSON *o = cJSON_CreateObject(), *blob = cJSON_AddObjectToObject(o, "blob");
	cJSON_AddStringToObject(blob, "$type", "blob");
	cJSON_AddStringToObject(cJSON_AddObjectToObject(blob, "ref"), "$link", cs);
	cJSON_AddStringToObject(blob, "mimeType", mime);
	cJSON_AddNumberToObject(blob, "size", (double)bd->n);
	return reply(c, 200, o);
}
