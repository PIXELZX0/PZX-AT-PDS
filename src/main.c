/* main.c — routes, HTTP server, startup. */
#include <signal.h>
#include <unistd.h>
#include "pds.h"

#define MAX_BODY (5 << 20) /* also the blob size limit */

static const struct {
	const char *path;
	int post;
	res (*fn)(struct MHD_Connection *, cJSON *);
} routes[] = {
    {"/xrpc/_health", 0, health},
    {"/xrpc/com.atproto.server.describeServer", 0, describe_server},
    {"/xrpc/com.atproto.server.createAccount", 1, create_account},
    {"/xrpc/com.atproto.server.createInviteCode", 1, create_invite_code},
    {"/xrpc/com.atproto.admin.getAccountInfo", 0, admin_get_account_info},
    {"/xrpc/com.atproto.admin.deleteAccount", 1, admin_delete_account},
    {"/xrpc/com.atproto.admin.updateSubjectStatus", 1, admin_update_subject_status},
    {"/xrpc/com.atproto.admin.updateAccountPassword", 1, admin_update_password},
    {"/xrpc/com.atproto.admin.getInviteCodes", 0, admin_get_invite_codes},
    {"/xrpc/com.atproto.admin.disableInviteCodes", 1, admin_disable_invite_codes},
    {"/xrpc/com.pzx.admin.syncDns", 1, admin_sync_dns},
    {"/xrpc/com.pzx.admin.listAccounts", 0, admin_list_accounts},
    {"/xrpc/com.pzx.admin.getServerInfo", 0, admin_get_server_info},
    {"/xrpc/com.atproto.server.createSession", 1, create_session},
    {"/xrpc/com.atproto.server.getSession", 0, get_session},
    {"/xrpc/com.atproto.server.refreshSession", 1, refresh_session},
    {"/xrpc/com.atproto.server.deleteSession", 1, delete_session},
    {"/xrpc/com.atproto.server.requestEmailConfirmation", 1, request_email_confirmation},
    {"/xrpc/com.atproto.server.confirmEmail", 1, confirm_email},
    {"/xrpc/com.atproto.server.requestEmailUpdate", 1, request_email_update},
    {"/xrpc/com.atproto.server.updateEmail", 1, update_email},
    {"/xrpc/com.atproto.server.requestPasswordReset", 1, request_password_reset},
    {"/xrpc/com.atproto.server.resetPassword", 1, reset_password},
    {"/xrpc/com.atproto.identity.resolveHandle", 0, resolve_handle},
    {"/xrpc/com.atproto.identity.updateHandle", 1, update_handle},
    {"/xrpc/com.atproto.repo.describeRepo", 0, describe_repo},
    {"/xrpc/com.atproto.repo.getRecord", 0, get_record},
    {"/xrpc/com.atproto.repo.listRecords", 0, list_records},
    {"/xrpc/com.atproto.repo.createRecord", 1, create_record},
    {"/xrpc/com.atproto.repo.putRecord", 1, put_record},
    {"/xrpc/com.atproto.repo.deleteRecord", 1, delete_record},
    {"/xrpc/com.atproto.repo.applyWrites", 1, apply_writes},
    {"/xrpc/com.atproto.sync.getRepo", 0, get_repo},
    {"/xrpc/com.atproto.sync.getLatestCommit", 0, get_latest_commit},
    {"/xrpc/com.atproto.sync.getRepoStatus", 0, get_repo_status},
    {"/xrpc/com.atproto.sync.listRepos", 0, list_repos},
    {"/xrpc/com.atproto.sync.subscribeRepos", 0, subscribe_repos},
    {"/xrpc/com.atproto.sync.getBlob", 0, get_blob},
    {"/xrpc/com.atproto.server.getServiceAuth", 0, get_service_auth},
    {"/xrpc/app.bsky.actor.getPreferences", 0, get_prefs},
    {"/xrpc/app.bsky.actor.putPreferences", 1, put_prefs},
    {"/xrpc/com.atproto.sync.listBlobs", 0, list_blobs},
};

static res dispatch(struct MHD_Connection *c, const char *url, const char *method, body *bd);

static res handler(void *cls, struct MHD_Connection *c, const char *url, const char *method, const char *ver,
                   const char *up, size_t *upsz, void **ctx) {
	(void)cls, (void)ver;
	body *bd = *ctx;
	if (!bd) {
		*ctx = calloc(1, sizeof *bd);
		return MHD_YES;
	}
	if (*upsz) {
		if (bd->n + *upsz > MAX_BODY) bd->too_big = 1;
		else {
			bd->p = realloc(bd->p, bd->n + *upsz + 1);
			memcpy(bd->p + bd->n, up, *upsz);
			bd->n += *upsz;
		}
		*upsz = 0;
		return MHD_YES;
	}
	if (!strcmp(method, "OPTIONS")) return send_body(c, 204, "text/plain", strdup(""));
	if (bd->too_big && strcmp(url, "/xrpc/com.atproto.repo.uploadBlob"))
		return err(c, 413, "PayloadTooLarge", "request body too large");
	const char *nsid = !strncmp(url, "/xrpc/", 6) ? url + 6 : "";
	int known = !strncmp(url, "/.well-known/", 13) || !strcmp(url, "/tls-check") ||
	            !strcmp(nsid, "com.atproto.repo.uploadBlob");
	for (size_t i = 0; i < sizeof routes / sizeof *routes; i++) known |= !strcmp(url, routes[i].path);
	if (!known && valid_nsid(nsid) &&
	    (!strncmp(nsid, "app.bsky.", 9) || MHD_lookup_connection_value(c, MHD_HEADER_KIND, "atproto-proxy")))
		return proxy(c, method, nsid, bd);
	pthread_mutex_lock(&big);
	res r = dispatch(c, url, method, bd);
	pthread_mutex_unlock(&big);
	return r;
}

static res dispatch(struct MHD_Connection *c, const char *url, const char *method, body *bd) {
	if (!strcmp(url, "/admin") || !strncmp(url, "/admin/", 7)) return admin_web(c, url + 6);
	if (!strcmp(url, "/.well-known/atproto-did")) return well_known_did(c);
	if (!strcmp(url, "/.well-known/did.json")) return service_did_doc(c);
	if (!strcmp(url, "/tls-check")) return tls_check(c);
	if (!strcmp(url, "/xrpc/com.atproto.repo.uploadBlob"))
		return strcmp(method, "POST") ? err(c, 405, "InvalidRequest", "wrong HTTP method") : upload_blob(c, bd);
	for (size_t i = 0; i < sizeof routes / sizeof *routes; i++) {
		if (strcmp(url, routes[i].path)) continue;
		if (strcmp(method, routes[i].post ? "POST" : "GET"))
			return err(c, 405, "InvalidRequest", "wrong HTTP method");
		cJSON *json = NULL;
		if (routes[i].post && bd->n) {
			json = cJSON_ParseWithLength(bd->p, bd->n);
			if (!cJSON_IsObject(json)) {
				cJSON_Delete(json);
				return err(c, 400, "InvalidRequest", "body must be a JSON object");
			}
		}
		res r = routes[i].fn(c, json);
		cJSON_Delete(json);
		return r;
	}
	return err(c, strncmp(url, "/xrpc/", 6) ? 404 : 501, "MethodNotImplemented", "method not implemented");
}

static void done(void *cls, struct MHD_Connection *c, void **ctx, enum MHD_RequestTerminationCode t) {
	(void)cls, (void)c, (void)t;
	body *bd = *ctx;
	if (bd) free(bd->p), free(bd);
	*ctx = NULL;
}

int main(void) {
	signal(SIGPIPE, SIG_IGN); /* a subscriber hanging up mid-write must not kill us */
	if (config_init()) return 1;
	curl_global_init(CURL_GLOBAL_DEFAULT);
	if (dns_init() || db_open()) return 1;
	limits_init();
	firehose_init();

	struct MHD_Daemon *d = MHD_start_daemon(MHD_USE_THREAD_PER_CONNECTION | MHD_USE_INTERNAL_POLLING_THREAD |
	                                            MHD_USE_ERROR_LOG | MHD_ALLOW_UPGRADE,
	                                        (uint16_t)port, NULL, NULL, handler, NULL, MHD_OPTION_NOTIFY_COMPLETED,
	                                        done, NULL,
	                                        MHD_OPTION_END);
	if (!d) {
		fprintf(stderr, "cannot listen on port %d\n", port);
		return 1;
	}
	fprintf(stderr, "PDS %s listening on :%d (plc: %s, crawlers: %s, dns: %s)\n", hostname, port,
	        plc_url ? plc_url : "off", crawlers ? crawlers : "off", dns_provider ? dns_provider : "off");
	request_crawl();
	for (;;) pause();
}
