/* identity.c — PLC operations, DID documents, proof of custom domains. */
#include <ctype.h>
#include <openssl/sha.h>
#include "pds.h"

/* Signed PLC op as JSON. With prev NULL it is the genesis op and the DID is
 * derived from its hash; otherwise it updates the DID whose last op is prev.
 * ponytail: the account key doubles as the only PLC rotation key, so losing the
 * database loses the DID. Add a separate recovery key later. */
char *plc_op(EVP_PKEY *k, const char *pubkey, const char *handle, const char *prev, char did[64]) {
	char key[80], aka[300], sig64[100], h32[64];
	unsigned char sig[64], h[32];
	snprintf(key, sizeof key, "did:key:%s", pubkey);
	snprintf(aka, sizeof aka, "at://%s", handle);
	cJSON *op = cJSON_CreateObject(), *vm = cJSON_CreateObject(), *svcs = cJSON_CreateObject(),
	      *pds = cJSON_CreateObject();
	cJSON_AddStringToObject(op, "type", "plc_operation");
	cJSON_AddItemToObject(op, "rotationKeys", cJSON_CreateStringArray((const char *[]){key}, 1));
	cJSON_AddStringToObject(vm, "atproto", key);
	cJSON_AddItemToObject(op, "verificationMethods", vm);
	cJSON_AddItemToObject(op, "alsoKnownAs", cJSON_CreateStringArray((const char *[]){aka}, 1));
	cJSON_AddStringToObject(pds, "type", "AtprotoPersonalDataServer");
	cJSON_AddStringToObject(pds, "endpoint", endpoint);
	cJSON_AddItemToObject(svcs, "atproto_pds", pds);
	cJSON_AddItemToObject(op, "services", svcs);
	if (prev) cJSON_AddStringToObject(op, "prev", prev);
	else cJSON_AddNullToObject(op, "prev");
	buf b = {0};
	char *json = NULL;
	if (!cbor(&b, op) && !sign(k, &b, sig)) {
		b64url(sig, sizeof sig, sig64);
		cJSON_AddStringToObject(op, "sig", sig64);
		if (!prev) {
			b.n = 0;
			cbor(&b, op);
			SHA256(b.p, b.n, h);
			b32(h, sizeof h, h32);
			snprintf(did, 64, "did:plc:%.24s", h32);
		}
		json = cJSON_PrintUnformatted(op);
	}
	free(b.p);
	cJSON_Delete(op);
	return json;
}

cJSON *did_doc(const account *a) {
	char aka[300], vmid[80];
	snprintf(aka, sizeof aka, "at://%s", a->handle);
	snprintf(vmid, sizeof vmid, "%s#atproto", a->did);
	const char *ctx[] = {"https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1",
	                     "https://w3id.org/security/suites/secp256k1-2019/v1"};
	cJSON *d = cJSON_CreateObject(), *svc = cJSON_CreateObject(), *arr = cJSON_CreateArray(),
	      *vm = cJSON_CreateObject();
	cJSON_AddItemToObject(d, "@context", cJSON_CreateStringArray(ctx, 3));
	cJSON_AddStringToObject(d, "id", a->did);
	cJSON_AddItemToObject(d, "alsoKnownAs", cJSON_CreateStringArray((const char *[]){aka}, 1));
	cJSON_AddStringToObject(vm, "id", vmid);
	cJSON_AddStringToObject(vm, "type", "Multikey");
	cJSON_AddStringToObject(vm, "controller", a->did);
	cJSON_AddStringToObject(vm, "publicKeyMultibase", a->pubkey);
	cJSON_AddItemToObject(d, "verificationMethod", cJSON_CreateArray());
	cJSON_AddItemToArray(cJSON_GetObjectItem(d, "verificationMethod"), vm);
	cJSON_AddStringToObject(svc, "id", "#atproto_pds");
	cJSON_AddStringToObject(svc, "type", "AtprotoPersonalDataServer");
	cJSON_AddStringToObject(svc, "serviceEndpoint", endpoint);
	cJSON_AddItemToArray(arr, svc);
	cJSON_AddItemToObject(d, "service", arr);
	return d;
}

/* DNS method: exactly one TXT _atproto.<handle> = "did=<did>". Looked up over
 * DNS-over-HTTPS (JSON API at PDS_DOH_URL, default Cloudflare's 1.1.1.1), so
 * no resolver library is needed. */
static int dns_points_to(const char *handle, const char *did) {
	char url[600], v[300];
	const char *doh = env("PDS_DOH_URL", "https://cloudflare-dns.com/dns-query");
	snprintf(url, sizeof url, "%s?name=_atproto.%s&type=TXT", doh, handle);
	struct curl_slist *h = curl_slist_append(NULL, "Accept: application/dns-json");
	buf r = {0};
	long code = http(url, h, NULL, 0, &r, NULL);
	curl_slist_free_all(h);
	put(&r, "", 1);
	cJSON *o = code == 200 ? cJSON_Parse((char *)r.p) : NULL, *a;
	free(r.p);
	int dids = 0, match = 0;
	cJSON *st = cJSON_GetObjectItem(o, "Status");
	if (cJSON_IsNumber(st) && st->valueint == 0) {
		cJSON_ArrayForEach(a, cJSON_GetObjectItem(o, "Answer")) {
			cJSON *t = cJSON_GetObjectItem(a, "type");
			const char *d = str(a, "data");
			if (!cJSON_IsNumber(t) || t->valueint != 16 || !d) continue;
			txt_unquote(d, v, sizeof v);
			if (strncmp(v, "did=", 4)) continue;
			dids++, match |= !strcmp(v + 4, did);
		}
	}
	cJSON_Delete(o);
	return dids == 1 && match;
}

/* Custom-domain handles must point at our DID: a DNS TXT record (above) or
 * https://<handle>/.well-known/atproto-did. */
int domain_points_to(const char *handle, const char *did) {
	char url[300];
	buf r = {0};
	if (dns_points_to(handle, did)) return 1;
	snprintf(url, sizeof url, "https://%s/.well-known/atproto-did", handle);
	long code = http(url, NULL, NULL, 0, &r, NULL);
	while (r.n && isspace(r.p[r.n - 1])) r.n--;
	int ok = code == 200 && r.n == strlen(did) && !memcmp(r.p, did, r.n);
	free(r.p);
	return ok;
}
