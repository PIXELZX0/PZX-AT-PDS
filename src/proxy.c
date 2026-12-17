/* proxy.c — service auth and proxying to other services. */
#include <openssl/rand.h>
#include "pds.h"

/* ES256K JWT signed with the user's repo key, proving the user to `aud`. */
static int service_jwt(const char *did, const char *aud, const char *lxm, long ttl, char out[2048]) {
	sqlite3_stmt *s = q("SELECT key FROM account WHERE did=?", 1, did);
	EVP_PKEY *k = sqlite3_step(s) == SQLITE_ROW ? load_key((const char *)sqlite3_column_text(s, 0)) : NULL;
	sqlite3_finalize(s);
	if (!k) return -1;
	unsigned char rnd[16], sig[64];
	char jti[33];
	long now = (long)time(NULL);
	RAND_bytes(rnd, sizeof rnd);
	hex(rnd, sizeof rnd, jti);
	cJSON *p = cJSON_CreateObject();
	cJSON_AddNumberToObject(p, "iat", (double)now);
	cJSON_AddStringToObject(p, "iss", did);
	cJSON_AddStringToObject(p, "aud", aud);
	cJSON_AddNumberToObject(p, "exp", (double)(now + ttl));
	if (lxm) cJSON_AddStringToObject(p, "lxm", lxm);
	cJSON_AddStringToObject(p, "jti", jti);
	char *pj = cJSON_PrintUnformatted(p);
	cJSON_Delete(p);
	const char *hj = "{\"typ\":\"JWT\",\"alg\":\"ES256K\"}";
	int rc = strlen(pj) > 1000 ? -1 : 0;
	if (!rc) {
		b64url((const unsigned char *)hj, strlen(hj), out);
		size_t n = strlen(out);
		out[n++] = '.';
		b64url((const unsigned char *)pj, strlen(pj), out + n);
		buf m = {(unsigned char *)out, strlen(out), 0};
		rc = sign(k, &m, sig);
		n = strlen(out);
		out[n++] = '.';
		b64url(sig, sizeof sig, out + n);
	}
	free(pj);
	EVP_PKEY_free(k);
	return rc;
}

static struct { char ref[256], url[512]; } svc_cache[16];
static int nsvc;

/* "did:web:host#id" → that service's endpoint from host's did.json.
 * ponytail: did:web only, cached in memory forever. */
static int resolve_service(const char *ref, char aud[256], char url[512]) {
	const char *frag = strchr(ref, '#');
	if (!frag || strncmp(ref, "did:web:", 8) || strlen(ref) >= 256) return -1;
	snprintf(aud, 256, "%.*s", (int)(frag - ref), ref);
	for (int i = 0; i < nsvc; i++)
		if (!strcmp(svc_cache[i].ref, ref)) return snprintf(url, 512, "%s", svc_cache[i].url), 0;
	char host[256], doc[300], *pc;
	snprintf(host, sizeof host, "%s", aud + 8);
	if ((pc = strstr(host, "%3A")) || (pc = strstr(host, "%3a"))) *pc = ':', memmove(pc + 1, pc + 3, strlen(pc + 3) + 1);
	if (strpbrk(host, "/%?#@")) return -1;
	int dev = !strcmp(host, "localhost") || !strncmp(host, "localhost:", 10);
	snprintf(doc, sizeof doc, "%s://%s/.well-known/did.json", dev ? "http" : "https", host);
	buf r = {0};
	long code = http(doc, NULL, NULL, 0, &r, NULL);
	put(&r, "", 1);
	cJSON *d = code == 200 ? cJSON_Parse((char *)r.p) : NULL, *svc;
	free(r.p);
	int rc = -1;
	size_t al = strlen(aud);
	cJSON_ArrayForEach(svc, cJSON_GetObjectItemCaseSensitive(d, "service")) {
		const char *id = str(svc, "id"), *ep = str(svc, "serviceEndpoint");
		if (id && ep && (!strcmp(id, frag) || (!strncmp(id, aud, al) && !strcmp(id + al, frag)))) {
			snprintf(url, 512, "%s", ep);
			rc = 0;
			break;
		}
	}
	cJSON_Delete(d);
	if (!rc && nsvc < 16) {
		snprintf(svc_cache[nsvc].ref, sizeof svc_cache[nsvc].ref, "%s", ref);
		snprintf(svc_cache[nsvc++].url, sizeof svc_cache[0].url, "%s", url);
	}
	return rc;
}

static enum MHD_Result add_arg(void *cls, enum MHD_ValueKind kind, const char *k, const char *v) {
	(void)kind;
	buf *b = cls;
	char *ek = curl_easy_escape(NULL, k, 0), *ev = v ? curl_easy_escape(NULL, v, 0) : NULL;
	put(b, memchr(b->p, '?', b->n) ? "&" : "?", 1);
	put(b, ek, strlen(ek));
	if (ev) put(b, "=", 1), put(b, ev, strlen(ev));
	curl_free(ek), curl_free(ev);
	return MHD_YES;
}

/* Forwards an XRPC call to the AppView, or to the service named by the
 * atproto-proxy header, authenticated as the user with a service JWT.
 * Runs without the global lock except for key/cache access. */
res proxy(struct MHD_Connection *c, const char *method, const char *nsid, const body *bd) {
	const char *target = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "atproto-proxy"),
	           *authz = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "Authorization");
	char did[64], aud[256], base[512], tok[2048], line[2200], ctype[128];
	/* resolving arbitrary did:web hosts is only for signed-in users */
	if ((authz || target) && auth(c, "com.atproto.access", did))
		return err(c, 401, "AuthenticationRequired", "invalid or expired token");
	pthread_mutex_lock(&big);
	int rc = target ? resolve_service(target, aud, base)
	                : (snprintf(aud, sizeof aud, "%s", appview_did), snprintf(base, sizeof base, "%s", appview_url), 0);
	if (!rc && authz && service_jwt(did, aud, nsid, 60, tok)) rc = -2;
	pthread_mutex_unlock(&big);
	if (rc == -1) return err(c, 400, "InvalidRequest", "could not resolve atproto-proxy service");
	if (rc) return err(c, 500, "InternalServerError", "could not sign service token");

	buf u = {0}, out = {0};
	put(&u, base, strlen(base)), put(&u, "/xrpc/", 6), put(&u, nsid, strlen(nsid));
	MHD_get_connection_values(c, MHD_GET_ARGUMENT_KIND, add_arg, &u);
	put(&u, "", 1);
	struct curl_slist *h = NULL;
	if (authz) snprintf(line, sizeof line, "Authorization: Bearer %s", tok), h = curl_slist_append(h, line);
	const char *fwd[] = {"Content-Type", "Accept-Language", "atproto-accept-labelers"};
	for (int i = 0; i < 3; i++) {
		const char *v = MHD_lookup_connection_value(c, MHD_HEADER_KIND, fwd[i]);
		if (v && strlen(v) < 1000) snprintf(line, sizeof line, "%s: %s", fwd[i], v), h = curl_slist_append(h, line);
	}
	int post = !strcmp(method, "POST");
	long code = http((char *)u.p, h, post ? (bd && bd->n ? bd->p : "") : NULL, post && bd ? bd->n : 0, &out, ctype);
	curl_slist_free_all(h);
	free(u.p);
	if (!code) {
		free(out.p);
		return err(c, 502, "UpstreamFailure", "upstream service unreachable");
	}
	return send_raw(c, (unsigned)code, ctype, out.p ? out.p : malloc(1), out.n);
}

res get_service_auth(struct MHD_Connection *c, cJSON *b) {
	(void)b;
	char did[64], tok[2048];
	const char *aud = ARG("aud"), *lxm = ARG("lxm"), *exp = ARG("exp");
	if (auth(c, "com.atproto.access", did)) return err(c, 401, "AuthenticationRequired", "invalid or expired token");
	if (!aud || strncmp(aud, "did:", 4) || strlen(aud) > 256 || (lxm && strlen(lxm) > 256))
		return err(c, 400, "InvalidRequest", "aud must be a DID");
	long ttl = exp ? atol(exp) - (long)time(NULL) : 60;
	if (ttl <= 0 || ttl > 3600) return err(c, 400, "BadExpiration", "exp must be within the next hour");
	if (service_jwt(did, aud, lxm, ttl, tok)) return err(c, 500, "InternalServerError", "could not sign token");
	cJSON *o = cJSON_CreateObject();
	cJSON_AddStringToObject(o, "token", tok);
	return reply(c, 200, o);
}
