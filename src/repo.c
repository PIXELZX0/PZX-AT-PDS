/* repo.c — Merkle Search Tree and signed commits. */
#include <openssl/evp.h>
#include <openssl/sha.h>
#include "pds.h"

typedef struct { char *key; unsigned char cid[36]; int layer; } leaf;

/* MST layer = leading zero bits of sha256(key) / 2 (fanout 4). */
static int key_layer(const char *k) {
	unsigned char h[32];
	int z = 0;
	SHA256((const unsigned char *)k, strlen(k), h);
	for (int i = 0; i < 32; i++) {
		if (h[i]) {
			z += __builtin_clz(h[i]) - 24;
			break;
		}
		z += 8;
	}
	return z / 2;
}

/* Blocks go to car; with a key, only nodes on that key's search path (a proof). */
typedef struct { const leaf *L; size_t n; buf *car; const char *key; } mst_ctx;

/* Node at `layer` over sorted leaves [lo,hi), all with layer <= `layer`.
 * Leaves of this layer are entries; runs of lower ones become subtrees. */
static void mst_node(const mst_ctx *x, size_t lo, size_t hi, int layer, unsigned char cid[36]) {
	const leaf *L = x->L;
	buf b = {0};
	unsigned char sub[36], left[36];
	size_t n = 0, i = lo;
	for (size_t k = lo; k < hi; k++) n += L[k].layer == layer;
	while (i < hi && L[i].layer != layer) i++;
	int has_left = i > lo;
	if (has_left) mst_node(x, lo, i, layer - 1, left);
	head(&b, 5, 2);
	text(&b, "e");
	head(&b, 4, n);
	for (const char *prev = ""; i < hi;) {
		size_t j = i + 1, p = 0;
		while (j < hi && L[j].layer != layer) j++;
		while (prev[p] && prev[p] == L[i].key[p]) p++;
		head(&b, 5, 4);
		text(&b, "k"), head(&b, 2, strlen(L[i].key + p)), put(&b, L[i].key + p, strlen(L[i].key + p));
		text(&b, "p"), head(&b, 0, p);
		text(&b, "t");
		if (j > i + 1) mst_node(x, i + 1, j, layer - 1, sub), cid_put(&b, sub);
		else put(&b, "\xf6", 1);
		text(&b, "v"), cid_put(&b, L[i].cid);
		prev = L[i].key, i = j;
	}
	text(&b, "l");
	if (has_left) cid_put(&b, left);
	else put(&b, "\xf6", 1);
	/* inclusive bounds: when the key is present, also take the spines of its
	 * neighbouring subtrees, which deleting it would merge */
	int on_path = !x->key || ((lo == 0 || strcmp(L[lo - 1].key, x->key) <= 0) &&
	                          (hi == x->n || strcmp(x->key, L[hi].key) <= 0));
	emit(on_path ? x->car : NULL, &b, cid);
	free(b.p);
}

/* ponytail: rebuilds the whole MST from the record table on every write and
 * export, O(records). Persist nodes and update incrementally if repos get big. */
void mst_root(const char *did, buf *car, const char *key, unsigned char root[36]) {
	sqlite3_stmt *s = q("SELECT collection||'/'||rkey, cid FROM record WHERE did=? ORDER BY 1", 1, did);
	leaf *L = NULL;
	size_t n = 0, cap = 0;
	int top = 0;
	while (sqlite3_step(s) == SQLITE_ROW) {
		if (n == cap) L = realloc(L, sizeof *L * (cap = cap * 2 + 64));
		L[n].key = strdup((const char *)sqlite3_column_text(s, 0));
		cid_parse((const char *)sqlite3_column_text(s, 1), L[n].cid);
		if ((L[n].layer = key_layer(L[n].key)) > top) top = L[n].layer;
		n++;
	}
	sqlite3_finalize(s);
	mst_ctx x = {L, n, car, key};
	mst_node(&x, 0, n, top, root);
	while (n) free(L[--n].key);
	free(L);
}

static void commit_cbor(buf *b, const char *did, const char *rev, const unsigned char data[36], const unsigned char *sig) {
	head(b, 5, sig ? 6 : 5); /* keys in dag-cbor order: length, then bytes */
	text(b, "did"), text(b, did);
	text(b, "rev"), text(b, rev);
	if (sig) text(b, "sig"), head(b, 2, 64), put(b, sig, 64);
	text(b, "data"), cid_put(b, data);
	text(b, "prev"), put(b, "\xf6", 1);
	text(b, "version"), head(b, 0, 3);
}

/* Signs a commit over the repo's current records and makes it the head.
 * Call inside the transaction that changed the records. */
/* Also appends the new MST nodes and the commit block to `blocks` if given. */
int new_commit(const char *did, buf *blocks, char cid_out[64], char rev[14]) {
	unsigned char root[36], sig[64], cid[36];
	buf u = {0}, sgn = {0};
	sqlite3_stmt *s = q("SELECT key FROM account WHERE did=?", 1, did);
	EVP_PKEY *k = sqlite3_step(s) == SQLITE_ROW ? load_key((const char *)sqlite3_column_text(s, 0)) : NULL;
	sqlite3_finalize(s);
	mst_root(did, blocks, NULL, root);
	tid(rev);
	commit_cbor(&u, did, rev, root, NULL);
	int rc = !k || sign(k, &u, sig) ? -1 : 0;
	if (!rc) {
		commit_cbor(&sgn, did, rev, root, sig);
		emit(blocks, &sgn, cid);
		cid_str(cid, cid_out);
		s = q("UPDATE account SET head=?, rev=?, head_block=?3 WHERE did=?4", 2, cid_out, rev);
		sqlite3_bind_blob(s, 3, sgn.p, (int)sgn.n, SQLITE_TRANSIENT);
		sqlite3_bind_text(s, 4, did, -1, SQLITE_TRANSIENT);
		rc = exec1(s);
	}
	EVP_PKEY_free(k);
	free(u.p), free(sgn.p);
	return rc;
}
