/* cbor.c — DAG-CBOR, CIDs and CAR framing. */
#include <math.h>
#include <openssl/sha.h>
#include "pds.h"

void put(buf *b, const void *d, size_t n) {
	if (b->n + n > b->cap) b->p = realloc(b->p, b->cap = (b->n + n) * 2);
	memcpy(b->p + b->n, d, n);
	b->n += n;
}

void head(buf *b, int major, uint64_t v) {
	unsigned char h[9];
	int extra = v < 24 ? 0 : v <= 0xff ? 1 : v <= 0xffff ? 2 : v <= 0xffffffff ? 4 : 8;
	h[0] = (unsigned char)(major << 5 | (extra == 0 ? v : extra == 1 ? 24 : extra == 2 ? 25 : extra == 4 ? 26 : 27));
	for (int i = 0; i < extra; i++) h[1 + i] = (unsigned char)(v >> (8 * (extra - 1 - i)));
	put(b, h, 1 + extra);
}

void text(buf *b, const char *s) {
	size_t n = strlen(s);
	head(b, 3, n);
	put(b, s, n);
}

/* A CID here is always 36 raw bytes: v1, codec, sha2-256, 32-byte digest. */
void cid_put(buf *b, const unsigned char c[36]) {
	put(b, "\xd8\x2a", 2); /* tag 42 */
	head(b, 2, 37);
	put(b, "\0", 1); /* multibase identity prefix */
	put(b, c, 36);
}

void cid_of(const buf *blk, unsigned char c[36]) {
	memcpy(c, "\x01\x71\x12\x20", 4); /* v1, dag-cbor, sha2-256, 32 bytes */
	SHA256(blk->p, blk->n, c + 4);
}

void cid_str(const unsigned char c[36], char out[64]) {
	out[0] = 'b';
	b32(c, 36, out + 1);
}

int cid_parse(const char *s, unsigned char c[36]) {
	return s && s[0] == 'b' && b32dec(s + 1, c, 36) == 36 && c[0] == 1 && c[2] == 0x12 && c[3] == 0x20 ? 0 : -1;
}

static int keycmp(const void *x, const void *y) {
	const char *a = (*(cJSON *const *)x)->string, *b = (*(cJSON *const *)y)->string;
	size_t la = strlen(a), lb = strlen(b);
	return la != lb ? (la < lb ? -1 : 1) : strcmp(a, b);
}

/* JSON → DAG-CBOR per the atproto data model ({"$link"} = CID, {"$bytes"} = bytes). */
int cbor(buf *b, const cJSON *j) {
	if (cJSON_IsString(j)) {
		text(b, j->valuestring);
	} else if (cJSON_IsNumber(j)) {
		double d = j->valuedouble;
		if (d != floor(d) || fabs(d) > 9007199254740991.0) return -1; /* atproto: no floats */
		long long v = (long long)d;
		if (v >= 0) head(b, 0, (uint64_t)v);
		else head(b, 1, (uint64_t)(-1 - v));
	} else if (cJSON_IsBool(j)) {
		put(b, cJSON_IsTrue(j) ? "\xf5" : "\xf4", 1);
	} else if (cJSON_IsNull(j)) {
		put(b, "\xf6", 1);
	} else if (cJSON_IsArray(j)) {
		head(b, 4, (uint64_t)cJSON_GetArraySize(j));
		for (cJSON *e = j->child; e; e = e->next)
			if (cbor(b, e)) return -1;
	} else if (cJSON_IsObject(j)) {
		int n = cJSON_GetArraySize(j), i = 0;
		cJSON *only = n == 1 ? j->child : NULL;
		if (only && !strcmp(only->string, "$link")) {
			unsigned char c[36];
			if (!cJSON_IsString(only) || cid_parse(only->valuestring, c)) return -1;
			cid_put(b, c);
			return 0;
		}
		if (only && !strcmp(only->string, "$bytes")) {
			if (!cJSON_IsString(only)) return -1;
			size_t sl = strlen(only->valuestring);
			unsigned char *raw = malloc(sl + 1);
			int rl = b64url_dec(only->valuestring, sl, raw);
			if (rl >= 0) head(b, 2, (uint64_t)rl), put(b, raw, (size_t)rl);
			free(raw);
			return rl < 0 ? -1 : 0;
		}
		cJSON **k = malloc(sizeof *k * (n ? n : 1));
		for (cJSON *e = j->child; e; e = e->next) k[i++] = e;
		qsort(k, n, sizeof *k, keycmp);
		int bad = 0;
		head(b, 5, (uint64_t)n);
		for (i = 0; i < n && !bad; i++) {
			if (i && !keycmp(&k[i - 1], &k[i])) bad = 1; /* duplicate key */
			text(b, k[i]->string);
			bad = bad || cbor(b, k[i]);
		}
		free(k);
		return bad ? -1 : 0;
	} else {
		return -1;
	}
	return 0;
}

int record_cid(const cJSON *rec, char out[64]) {
	buf b = {0};
	unsigned char c[36];
	int rc = cbor(&b, rec);
	if (!rc) cid_of(&b, c), cid_str(c, out);
	free(b.p);
	return rc;
}

static void varint(buf *b, uint64_t v) {
	do {
		unsigned char c = (v & 0x7f) | (v > 0x7f ? 0x80 : 0);
		put(b, &c, 1);
	} while (v >>= 7);
}

/* Hashes a block; also appends it to car (CAR v1 framing) when given. */
void emit(buf *car, const buf *blk, unsigned char cid[36]) {
	cid_of(blk, cid);
	if (!car) return;
	varint(car, 36 + blk->n);
	put(car, cid, 36);
	put(car, blk->p, blk->n);
}

void car_header(buf *car, const unsigned char root[36]) {
	buf h = {0};
	head(&h, 5, 2);
	text(&h, "roots"), head(&h, 4, 1), cid_put(&h, root);
	text(&h, "version"), head(&h, 0, 1);
	varint(car, h.n);
	put(car, h.p, h.n);
	free(h.p);
}

static int cid_cmp(const void *a, const void *b) { return memcmp(a, b, 36); }

/* Appends to `to` every CAR-framed block of `from` whose CID isn't in `old`. */
void car_diff(buf *to, const buf *from, const buf *old) {
	unsigned char *seen = NULL;
	size_t n = 0;
	for (int pass = 0; pass < 2; pass++) {
		const buf *src = pass ? from : old;
		for (size_t i = 0; i < src->n;) {
			uint64_t len = 0;
			for (int sh = 0;; sh += 7) {
				unsigned char c = src->p[i++];
				len |= (uint64_t)(c & 0x7f) << sh;
				if (!(c & 0x80)) break;
			}
			const unsigned char *cid = src->p + i;
			if (!pass) {
				seen = realloc(seen, 36 * (n + 1));
				memcpy(seen + 36 * n++, cid, 36);
			} else if (!bsearch(cid, seen, n, 36, cid_cmp)) {
				varint(to, len);
				put(to, cid, len);
			}
			i += len;
		}
		if (!pass) qsort(seen, n, 36, cid_cmp);
	}
	free(seen);
}
