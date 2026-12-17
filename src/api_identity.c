/* api_identity.c — XRPC: handles; /.well-known documents and /tls-check. */
#include <ctype.h>
#include <openssl/evp.h>
#include "pds.h"

res resolve_handle(struct MHD_Connection *c, cJSON *b) {
	(void)b;
	account a;
	const char *h = ARG("handle");
	if (!h || strncmp(h, "did:", 4) == 0) return err(c, 400, "InvalidRequest", "handle is required");
	if (find_account(h, 0, &a)) return proxy(c, "GET", "com.atproto.identity.resolveHandle", NULL);
	cJSON *o = cJSON_CreateObject();
	cJSON_AddStringToObject(o, "did", a.did);
	return reply(c, 200, o);
}

res update_handle(struct MHD_Connection *c, cJSON *b) {
	char did[64], handle[256], prev[64], plc[600];
	account a, other;
	if (auth(c, "com.atproto.access", did) || find_account(did, 0, &a))
		return err(c, 401, "AuthenticationRequired", "invalid or expired token");
	const char *h = str(b, "handle");
	if (!h || strlen(h) >= sizeof handle) return err(c, 400, "InvalidHandle", "handle is required");
	for (size_t i = 0; (handle[i] = (char)tolower((unsigned char)h[i])); i++);
	if (!valid_handle(handle) && !(valid_domain(handle) && domain_points_to(handle, did)))
		return err(c, 400, "InvalidHandle", "handle must be <name>.<hostname> or a domain serving your DID");
	if (!find_account(handle, 0, &other) && strcmp(other.did, did))
		return err(c, 400, "HandleNotAvailable", "handle already taken");

	sqlite3_stmt *s = q("SELECT key, plc_op FROM account WHERE did=?", 1, did);
	sqlite3_step(s);
	EVP_PKEY *k = load_key((const char *)sqlite3_column_text(s, 0));
	cJSON *last = cJSON_Parse((const char *)sqlite3_column_text(s, 1));
	sqlite3_finalize(s);
	buf lb = {0};
	unsigned char lc[36];
	char *op = NULL;
	if (k && last && !cbor(&lb, last)) {
		cid_of(&lb, lc);
		cid_str(lc, prev);
		op = plc_op(k, a.pubkey, handle, prev, a.did);
	}
	EVP_PKEY_free(k), cJSON_Delete(last), free(lb.p);
	snprintf(plc, sizeof plc, "%s/%s", plc_url ? plc_url : "", did);
	sqlite3_exec(db, "BEGIN", NULL, NULL, NULL);
	int rc = !op || exec1(q("UPDATE account SET handle=?, plc_op=? WHERE did=?", 3, handle, op, did)) ||
	         identity_event(did, handle) || (plc_url && post_json(plc, op));
	sqlite3_exec(db, rc ? "ROLLBACK" : "COMMIT", NULL, NULL, NULL);
	free(op);
	broadcast();
	if (!rc) dns_queue(a.handle), dns_queue(handle); /* drop the old record, publish the new */
	return rc ? err(c, 500, "InternalServerError", "could not update handle")
	          : send_body(c, 200, "application/json", strdup("{}"));
}

/* Caddy on_demand_tls "ask" hook: only issue certificates for this host and
 * for handles of accounts that live here. */
res tls_check(struct MHD_Connection *c) {
	const char *d = ARG("domain");
	char dom[256];
	account a;
	snprintf(dom, sizeof dom, "%s", d ? d : "");
	for (char *p = dom; *p; p++) *p = (char)tolower((unsigned char)*p);
	int ok = *dom && (!strcmp(dom, hostname) || (strncmp(dom, "did:", 4) && !find_account(dom, 0, &a)));
	return send_body(c, ok ? 200 : 404, "text/plain", strdup(ok ? "ok" : "unknown domain"));
}

/* The PDS's own did:web document. */
res service_did_doc(struct MHD_Connection *c) {
	cJSON *d = cJSON_CreateObject(), *svc = cJSON_CreateObject(), *arr = cJSON_CreateArray();
	cJSON_AddItemToObject(d, "@context", cJSON_CreateStringArray((const char *[]){"https://www.w3.org/ns/did/v1"}, 1));
	cJSON_AddStringToObject(d, "id", service_did);
	cJSON_AddStringToObject(svc, "id", "#atproto_pds");
	cJSON_AddStringToObject(svc, "type", "AtprotoPersonalDataServer");
	cJSON_AddStringToObject(svc, "serviceEndpoint", endpoint);
	cJSON_AddItemToArray(arr, svc);
	cJSON_AddItemToObject(d, "service", arr);
	return reply(c, 200, d);
}

/* Handle → DID over HTTPS: GET /.well-known/atproto-did with Host: <handle>. */
res well_known_did(struct MHD_Connection *c) {
	const char *host = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "Host");
	char h[256];
	account a;
	snprintf(h, sizeof h, "%s", host ? host : "");
	h[strcspn(h, ":")] = 0;
	if (find_account(h, 0, &a) || strncmp(h, "did:", 4) == 0)
		return send_body(c, 404, "text/plain", strdup("not found"));
	return send_body(c, 200, "text/plain", strdup(a.did));
}
