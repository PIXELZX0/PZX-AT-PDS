/* admin_web.c — serves the web admin panel, the static files in admin/. */
#include "pds.h"

/* path is what follows /admin: "" or "/" is index.html, "/name" is name.html,
 * and name.css and name.js are served as they are. Only [a-z-] names, so nothing
 * outside PDS_ADMIN_DIR can be reached. The pages hold no data themselves; they
 * call the admin XRPC routes. Read per request, so edits show live. */
res admin_web(struct MHD_Connection *c, const char *path) {
	char file[1024];
	const char *name = *path == '/' ? path + 1 : path, *type = NULL, *ext = "";
	if (!*name) name = "index";
	size_t n = strspn(name, "abcdefghijklmnopqrstuvwxyz-");
	if (n && !name[n]) type = "text/html; charset=utf-8", ext = ".html";
	else if (n && !strcmp(name + n, ".css")) type = "text/css; charset=utf-8";
	else if (n && !strcmp(name + n, ".js")) type = "text/javascript; charset=utf-8";
	FILE *f = NULL;
	if (type && snprintf(file, sizeof file, "%s/%s%s", env("PDS_ADMIN_DIR", "admin"), name, ext) < (int)sizeof file)
		f = fopen(file, "rb");
	if (!f) return send_body(c, 404, "text/plain", strdup("not found"));
	buf b = {0};
	char chunk[8192];
	for (size_t r; (r = fread(chunk, 1, sizeof chunk, f));) put(&b, chunk, r);
	fclose(f);
	struct MHD_Response *r = MHD_create_response_from_buffer(b.n, b.p ? (void *)b.p : malloc(1), MHD_RESPMEM_MUST_FREE);
	MHD_add_response_header(r, "Content-Type", type);
	MHD_add_response_header(r, "X-Content-Type-Options", "nosniff");
	MHD_add_response_header(r, "Referrer-Policy", "no-referrer");
	MHD_add_response_header(r, "Cache-Control", "no-store");
	MHD_add_response_header(r, "Content-Security-Policy",
	                        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
	                        "frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
	res ret = MHD_queue_response(c, 200, r);
	MHD_destroy_response(r);
	return ret;
}
