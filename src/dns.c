/* dns.c — publishes _atproto.<handle> TXT "did=<did>". */
#include "pds.h"

/* With PDS_DNS_PROVIDER set, each handle of the form <name>.<hostname> gets a
 * TXT record _atproto.<handle> = "did=<did>", so it also resolves over DNS and
 * not only via /.well-known/atproto-did. Providers:
 *   cloudflare  PDS_CLOUDFLARE_API_TOKEN (permission Zone > DNS > Edit), and
 *               PDS_CLOUDFLARE_ZONE_ID, else the zone is found from the hostname
 *   webhook     PDS_DNS_WEBHOOK_URL gets a JSON POST per change (bearer
 *               PDS_DNS_WEBHOOK_TOKEN if set); bridge it to any other DNS host
 * Jobs run on one background thread and only name a handle: the worker makes
 * DNS match whatever the database says at that moment, so jobs are idempotent
 * and their order doesn't matter. Only TXT values starting with "did=" are
 * touched. Failures are logged; com.pzx.admin.syncDns (pdsadmin dns-sync)
 * re-queues every account. */
const char *dns_provider; /* NULL: off */
static const char *cf_api, *cf_token, *dns_webhook, *dns_webhook_token;
static char cf_zone[64];

typedef struct dns_job {
	struct dns_job *next;
	char handle[256];
} dns_job;

static dns_job *dns_head, **dns_tail = &dns_head;
static pthread_mutex_t dns_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t dns_cv = PTHREAD_COND_INITIALIZER;

int dns_managed(const char *handle) {
	return dns_provider && valid_handle(handle);
}

void dns_queue(const char *handle) {
	dns_job *j;
	if (!dns_managed(handle) || !(j = calloc(1, sizeof *j))) return;
	snprintf(j->handle, sizeof j->handle, "%s", handle);
	pthread_mutex_lock(&dns_mu);
	*dns_tail = j, dns_tail = &j->next;
	pthread_cond_signal(&dns_cv);
	pthread_mutex_unlock(&dns_mu);
}

/* TXT values come back quoted ("did=...") from most APIs; strip that. */
void txt_unquote(const char *in, char *out, size_t n) {
	size_t l = strlen(in);
	if (l >= 2 && in[0] == '"' && in[l - 1] == '"') in++, l -= 2;
	snprintf(out, n, "%.*s", (int)l, in);
}

/* One Cloudflare v4 API call. Returns the parsed reply when it says
 * success:true (caller frees), else logs and returns NULL. */
static cJSON *cf_call(const char *method, const char *path, const cJSON *body) {
	char url[1024], authz[600];
	snprintf(url, sizeof url, "%s%s", cf_api, path);
	snprintf(authz, sizeof authz, "Authorization: Bearer %s", cf_token);
	struct curl_slist *h = curl_slist_append(NULL, authz);
	h = curl_slist_append(h, "Content-Type: application/json");
	char *js = body ? cJSON_PrintUnformatted(body) : NULL;
	buf r = {0};
	long code = http_req(method, url, h, js, js ? strlen(js) : 0, &r, NULL);
	put(&r, "", 1);
	cJSON *o = cJSON_Parse((char *)r.p);
	if (code / 100 != 2 || !cJSON_IsTrue(cJSON_GetObjectItem(o, "success"))) {
		cJSON *e = cJSON_GetArrayItem(cJSON_GetObjectItem(o, "errors"), 0);
		fprintf(stderr, "cloudflare %s %s failed (HTTP %ld): %s\n", method, path, code,
		        str(e, "message") ? str(e, "message") : "no details");
		cJSON_Delete(o), o = NULL;
	}
	curl_slist_free_all(h), free(js), free(r.p);
	return o;
}

/* Zone holding the hostname: PDS_CLOUDFLARE_ZONE_ID, else the first of
 * hostname, its parent, ... (stopping above the TLD) that Cloudflare knows. */
static int cf_zone_id(void) {
	char path[400];
	for (const char *d = hostname; !*cf_zone && d; d = strchr(d, '.') ? strchr(d, '.') + 1 : NULL) {
		if (d != hostname && !strchr(d, '.')) break;
		char *e = curl_easy_escape(NULL, d, 0);
		snprintf(path, sizeof path, "/zones?name=%s", e);
		curl_free(e);
		cJSON *o = cf_call("GET", path, NULL);
		const char *id = str(cJSON_GetArrayItem(cJSON_GetObjectItem(o, "result"), 0), "id");
		if (id) snprintf(cf_zone, sizeof cf_zone, "%s", id);
		cJSON_Delete(o);
	}
	if (!*cf_zone) fprintf(stderr, "cloudflare: no zone found for %s; set PDS_CLOUDFLARE_ZONE_ID\n", hostname);
	return *cf_zone ? 0 : -1;
}

static cJSON *cf_txt(const char *name, const char *value) {
	char quoted[300];
	snprintf(quoted, sizeof quoted, "\"%s\"", value);
	cJSON *b = cJSON_CreateObject();
	cJSON_AddStringToObject(b, "type", "TXT");
	cJSON_AddStringToObject(b, "name", name);
	cJSON_AddStringToObject(b, "content", quoted);
	cJSON_AddNumberToObject(b, "ttl", 1); /* automatic */
	cJSON_AddStringToObject(b, "comment", "atproto handle, managed by the PDS");
	return b;
}

/* Leaves exactly one did= TXT at name holding want, or none if want is NULL. */
static int cf_sync(const char *name, const char *want) {
	char path[800], v[300];
	if (cf_zone_id()) return -1;
	char *e = curl_easy_escape(NULL, name, 0);
	snprintf(path, sizeof path, "/zones/%s/dns_records?type=TXT&name.exact=%s&per_page=100", cf_zone, e);
	curl_free(e);
	cJSON *list = cf_call("GET", path, NULL), *r, *o;
	if (!list) return -1;
	int have = 0, rc = 0;
	cJSON_ArrayForEach(r, cJSON_GetObjectItem(list, "result")) {
		const char *id = str(r, "id"), *n = str(r, "name"), *ct = str(r, "content");
		if (!id || !n || !ct || strcasecmp(n, name) || strlen(id) > 64) continue;
		txt_unquote(ct, v, sizeof v);
		if (strncmp(v, "did=", 4)) continue; /* not ours */
		if (want && !have && !strcmp(v, want)) {
			have = 1;
			continue;
		}
		snprintf(path, sizeof path, "/zones/%s/dns_records/%s", cf_zone, id);
		cJSON *b = want && !have ? cf_txt(name, want) : NULL;
		o = cf_call(b ? "PUT" : "DELETE", path, b);
		rc |= o ? 0 : -1, have |= b && o;
		cJSON_Delete(o), cJSON_Delete(b);
	}
	cJSON_Delete(list);
	if (want && !have) {
		cJSON *b = cf_txt(name, want);
		snprintf(path, sizeof path, "/zones/%s/dns_records", cf_zone);
		o = cf_call("POST", path, b);
		rc |= o ? 0 : -1;
		cJSON_Delete(o), cJSON_Delete(b);
	}
	return rc;
}

/* {"action":"upsert"|"delete","type":"TXT","name","content","handle","did"} */
static int webhook_sync(const char *name, const char *handle, const char *did) {
	char authz[600], content[300];
	cJSON *b = cJSON_CreateObject();
	cJSON_AddStringToObject(b, "action", did ? "upsert" : "delete");
	cJSON_AddStringToObject(b, "type", "TXT");
	cJSON_AddStringToObject(b, "name", name);
	cJSON_AddStringToObject(b, "handle", handle);
	if (did) {
		snprintf(content, sizeof content, "did=%s", did);
		cJSON_AddStringToObject(b, "content", content);
		cJSON_AddStringToObject(b, "did", did);
	}
	char *js = cJSON_PrintUnformatted(b);
	struct curl_slist *h = curl_slist_append(NULL, "Content-Type: application/json");
	if (dns_webhook_token) {
		snprintf(authz, sizeof authz, "Authorization: Bearer %s", dns_webhook_token);
		h = curl_slist_append(h, authz);
	}
	long code = http(dns_webhook, h, js, strlen(js), NULL, NULL);
	if (code / 100 != 2) fprintf(stderr, "dns webhook for %s failed (HTTP %ld)\n", name, code);
	curl_slist_free_all(h), free(js), cJSON_Delete(b);
	return code / 100 == 2 ? 0 : -1;
}

static void *dns_worker(void *arg) {
	(void)arg;
	for (;;) {
		pthread_mutex_lock(&dns_mu);
		while (!dns_head) pthread_cond_wait(&dns_cv, &dns_mu);
		dns_job *j = dns_head;
		if (!(dns_head = j->next)) dns_tail = &dns_head;
		pthread_mutex_unlock(&dns_mu);

		account a;
		char name[300], want[80];
		pthread_mutex_lock(&big);
		int live = !find_account(j->handle, 0, &a) && !strcmp(a.handle, j->handle);
		pthread_mutex_unlock(&big);
		snprintf(name, sizeof name, "_atproto.%s", j->handle);
		snprintf(want, sizeof want, "did=%s", live ? a.did : "");
		int rc = !strcmp(dns_provider, "cloudflare") ? cf_sync(name, live ? want : NULL)
		                                             : webhook_sync(name, j->handle, live ? a.did : NULL);
		fprintf(stderr, "dns: %s %s%s\n", name, rc ? "FAILED " : "", live ? want : "(removed)");
		free(j);
	}
	return NULL;
}

/* Reads PDS_DNS_* settings and starts the worker; -1 on bad config. */
int dns_init(void) {
	const char *p = getenv("PDS_DNS_PROVIDER");
	if (!p || !*p || !strcmp(p, "none")) return 0;
	if (!strcmp(p, "cloudflare")) {
		cf_token = getenv("PDS_CLOUDFLARE_API_TOKEN");
		const char *z = getenv("PDS_CLOUDFLARE_ZONE_ID"), *api = getenv("PDS_CLOUDFLARE_API_URL");
		cf_api = api && *api ? api : "https://api.cloudflare.com/client/v4";
		if (z) snprintf(cf_zone, sizeof cf_zone, "%s", z);
		if (!cf_token || !*cf_token) {
			fprintf(stderr, "PDS_DNS_PROVIDER=cloudflare needs PDS_CLOUDFLARE_API_TOKEN\n");
			return -1;
		}
	} else if (!strcmp(p, "webhook")) {
		dns_webhook = getenv("PDS_DNS_WEBHOOK_URL");
		dns_webhook_token = getenv("PDS_DNS_WEBHOOK_TOKEN");
		if (dns_webhook_token && !*dns_webhook_token) dns_webhook_token = NULL;
		if (!dns_webhook || !*dns_webhook) {
			fprintf(stderr, "PDS_DNS_PROVIDER=webhook needs PDS_DNS_WEBHOOK_URL\n");
			return -1;
		}
	} else {
		fprintf(stderr, "PDS_DNS_PROVIDER must be cloudflare, webhook or none (got %s)\n", p);
		return -1;
	}
	pthread_t t;
	if (pthread_create(&t, NULL, dns_worker, NULL)) return -1;
	pthread_detach(t);
	dns_provider = p;
	return 0;
}
