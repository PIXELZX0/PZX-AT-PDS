/* net.c — outbound HTTP, relay crawl requests. */
#include "pds.h"

static size_t collect(char *p, size_t size, size_t n, void *u) {
	if (u) put(u, p, size * n);
	return size * n;
}

/* method NULL: POST when body is non-NULL, else GET. Returns the HTTP status,
 * 0 if unreachable. */
long http_req(const char *method, const char *url, struct curl_slist *hdrs, const void *body, size_t n,
                     buf *out, char ctype[128]) {
	CURL *c = curl_easy_init();
	long code = 0;
	char *ct = NULL;
	if (!c) return 0;
	curl_easy_setopt(c, CURLOPT_URL, url);
	if (method) curl_easy_setopt(c, CURLOPT_CUSTOMREQUEST, method);
	curl_easy_setopt(c, CURLOPT_HTTPHEADER, hdrs);
	curl_easy_setopt(c, CURLOPT_TIMEOUT, 30L);
	curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, collect);
	curl_easy_setopt(c, CURLOPT_WRITEDATA, out);
	if (body) {
		curl_easy_setopt(c, CURLOPT_POSTFIELDS, body);
		curl_easy_setopt(c, CURLOPT_POSTFIELDSIZE, (long)n);
	}
	if (curl_easy_perform(c) == CURLE_OK) {
		curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &code);
		curl_easy_getinfo(c, CURLINFO_CONTENT_TYPE, &ct);
		if (ctype) snprintf(ctype, 128, "%s", ct ? ct : "application/octet-stream");
	}
	curl_easy_cleanup(c);
	return code;
}

long http(const char *url, struct curl_slist *hdrs, const void *body, size_t n, buf *out, char ctype[128]) {
	return http_req(NULL, url, hdrs, body, n, out, ctype);
}

/* ponytail: synchronous, holding the global lock (30s timeout). Fine for
 * account creation and startup; queue it if outbound calls become frequent. */
int post_json(const char *url, const char *body) {
	struct curl_slist *h = curl_slist_append(NULL, "Content-Type: application/json");
	long code = http(url, h, body, strlen(body), NULL, NULL);
	curl_slist_free_all(h);
	if (code / 100 == 2) return 0;
	fprintf(stderr, "POST %s failed (HTTP %ld)\n", url, code);
	return -1;
}

/* Asks each relay in PDS_CRAWLERS (comma-separated) to crawl us; they then
 * subscribe to our firehose. */
void request_crawl(void) {
	char url[512], body[300], *list, *save;
	if (!crawlers) return;
	snprintf(body, sizeof body, "{\"hostname\":\"%s\"}", hostname);
	list = strdup(crawlers);
	for (char *h = strtok_r(list, ",", &save); h; h = strtok_r(NULL, ",", &save)) {
		snprintf(url, sizeof url, "%s/xrpc/com.atproto.sync.requestCrawl", h + strspn(h, " "));
		post_json(url, body);
	}
	free(list);
}
