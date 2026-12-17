/* util.c — encodings (base32, base64url, hex), TIDs, timestamps. */
#include <openssl/evp.h>
#include <openssl/rand.h>
#include "pds.h"

void b32(const unsigned char *in, size_t n, char *out) {
	static const char a[] = "abcdefghijklmnopqrstuvwxyz234567";
	uint32_t acc = 0;
	int bits = 0;
	for (size_t i = 0; i < n; i++) {
		acc = (acc << 8) | in[i];
		bits += 8;
		while (bits >= 5) *out++ = a[(acc >> (bits -= 5)) & 31];
	}
	if (bits) *out++ = a[(acc << (5 - bits)) & 31];
	*out = 0;
}

int b32dec(const char *s, unsigned char *out, size_t max) {
	static const char a[] = "abcdefghijklmnopqrstuvwxyz234567";
	uint32_t acc = 0;
	int bits = 0;
	size_t n = 0;
	for (const char *p; *s; s++) {
		if (!(p = strchr(a, *s))) return -1;
		acc = (acc << 5) | (uint32_t)(p - a);
		if ((bits += 5) >= 8) {
			if (n == max) return -1;
			out[n++] = (unsigned char)(acc >> (bits -= 8));
		}
	}
	return (int)n;
}

void hex(const unsigned char *in, size_t n, char *out) {
	for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", in[i]);
}

void b64url(const unsigned char *in, size_t n, char *out) {
	int len = EVP_EncodeBlock((unsigned char *)out, in, (int)n);
	while (len && out[len - 1] == '=') len--;
	out[len] = 0;
	for (char *p = out; *p; p++) *p = *p == '+' ? '-' : *p == '/' ? '_' : *p;
}

/* Returns decoded length or -1. out must hold n bytes. */
int b64url_dec(const char *in, size_t n, unsigned char *out) {
	if (n % 4 == 1 || n > 4096) return -1;
	char tmp[4100];
	size_t pad = (4 - n % 4) % 4;
	for (size_t i = 0; i < n; i++) tmp[i] = in[i] == '-' ? '+' : in[i] == '_' ? '/' : in[i];
	memset(tmp + n, '=', pad);
	int len = EVP_DecodeBlock(out, (unsigned char *)tmp, (int)(n + pad));
	return len < 0 ? -1 : len - (int)pad;
}

/* Timestamp identifier: sortable base32 record key. */
void tid(char out[14]) {
	static const char a[] = "234567abcdefghijklmnopqrstuvwxyz";
	static uint64_t last, clk = UINT64_MAX;
	if (clk == UINT64_MAX) {
		RAND_bytes((unsigned char *)&clk, sizeof clk);
		clk &= 1023;
	}
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	uint64_t us = (uint64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
	if (us <= last) us = last + 1;
	last = us;
	uint64_t v = ((us << 10) | clk) & INT64_MAX;
	for (int i = 12; i >= 0; i--, v >>= 5) out[i] = a[v & 31];
	out[13] = 0;
}

void now_iso(char out[32]) {
	struct timespec ts;
	struct tm tm;
	clock_gettime(CLOCK_REALTIME, &ts);
	gmtime_r(&ts.tv_sec, &tm);
	size_t n = strftime(out, 32, "%Y-%m-%dT%H:%M:%S", &tm);
	snprintf(out + n, 32 - n, ".%03ldZ", ts.tv_nsec / 1000000);
}

const char *str(const cJSON *o, const char *k) {
	cJSON *v = cJSON_GetObjectItemCaseSensitive(o, k);
	return cJSON_IsString(v) ? v->valuestring : NULL;
}
