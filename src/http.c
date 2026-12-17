/* http.c — HTTP replies. */
#include "pds.h"

/* Takes ownership of body (malloc'd). */
res send_raw(struct MHD_Connection *c, unsigned st, const char *type, void *body, size_t n) {
	struct MHD_Response *r = MHD_create_response_from_buffer(n, body, MHD_RESPMEM_MUST_FREE);
	MHD_add_response_header(r, "Content-Type", type);
	MHD_add_response_header(r, "Access-Control-Allow-Origin", "*");
	MHD_add_response_header(r, "Access-Control-Allow-Headers", "*");
	MHD_add_response_header(r, "Access-Control-Allow-Methods", "GET, POST, OPTIONS");
	/* blobs are user-supplied bytes: never let a browser run them as a page */
	MHD_add_response_header(r, "X-Content-Type-Options", "nosniff");
	MHD_add_response_header(r, "Content-Security-Policy", "default-src 'none'; sandbox");
	res ret = MHD_queue_response(c, st, r);
	MHD_destroy_response(r);
	return ret;
}

res send_body(struct MHD_Connection *c, unsigned st, const char *type, char *body) {
	return send_raw(c, st, type, body, strlen(body));
}

res reply(struct MHD_Connection *c, unsigned st, cJSON *o) {
	char *s = cJSON_PrintUnformatted(o);
	cJSON_Delete(o);
	return send_body(c, st, "application/json", s);
}

res err(struct MHD_Connection *c, unsigned st, const char *name, const char *msg) {
	cJSON *o = cJSON_CreateObject();
	cJSON_AddStringToObject(o, "error", name);
	cJSON_AddStringToObject(o, "message", msg);
	return reply(c, st, o);
}
