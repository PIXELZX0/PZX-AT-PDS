/* keys.c — secp256k1 account keys: generate, load, sign. */
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include "pds.h"

char *new_key_pem(void) {
	EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "secp256k1");
	BIO *b = BIO_new(BIO_s_mem());
	char *p, *pem = NULL;
	if (k && PEM_write_bio_PrivateKey(b, k, NULL, NULL, 0, NULL, NULL)) {
		long n = BIO_get_mem_data(b, &p);
		pem = strndup(p, (size_t)n);
	}
	BIO_free(b);
	EVP_PKEY_free(k);
	return pem;
}

EVP_PKEY *load_key(const char *pem) {
	BIO *b = BIO_new_mem_buf(pem, -1);
	EVP_PKEY *k = PEM_read_bio_PrivateKey(b, NULL, NULL, NULL);
	BIO_free(b);
	return k;
}

static void b58(const unsigned char *in, size_t n, char *out) {
	static const char a[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
	unsigned char d[128] = {0}; /* base-58 digits, little endian */
	size_t len = 0, o = 0;
	for (size_t i = 0; i < n && !in[i]; i++) out[o++] = '1';
	for (size_t i = 0; i < n; i++) {
		int carry = in[i];
		for (size_t j = 0; j < len; j++, carry /= 58) d[j] = (unsigned char)((carry += d[j] << 8) % 58);
		for (; carry; carry /= 58) d[len++] = (unsigned char)(carry % 58);
	}
	while (len) out[o++] = a[d[--len]];
	out[o] = 0;
}

/* Multikey form of the compressed public key: "zQ3s…". */
int pub_multikey(EVP_PKEY *k, char out[64]) {
	unsigned char pub[65], mk[35] = {0xe7, 0x01}; /* multicodec secp256k1-pub */
	size_t n;
	if (!EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, pub, sizeof pub, &n)) return -1;
	if (n == 65) mk[2] = 2 | (pub[64] & 1), memcpy(mk + 3, pub + 1, 32);
	else if (n == 33) memcpy(mk + 2, pub, 33);
	else return -1;
	out[0] = 'z';
	b58(mk, sizeof mk, out + 1);
	return 0;
}

/* ECDSA-SHA256 as compact r||s with low-S, as atproto requires. */
int sign(EVP_PKEY *k, const buf *msg, unsigned char sig[64]) {
	unsigned char der[80];
	size_t dl = sizeof der;
	EVP_MD_CTX *ctx = EVP_MD_CTX_new();
	int ok = EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, k) == 1 && EVP_DigestSign(ctx, der, &dl, msg->p, msg->n) == 1;
	EVP_MD_CTX_free(ctx);
	const unsigned char *p = der;
	ECDSA_SIG *es = ok ? d2i_ECDSA_SIG(NULL, &p, (long)dl) : NULL;
	if (!es) return -1;
	const BIGNUM *r, *s;
	ECDSA_SIG_get0(es, &r, &s);
	BIGNUM *order = NULL, *half = BN_new(), *low = BN_dup(s);
	BN_hex2bn(&order, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
	BN_rshift1(half, order);
	if (BN_cmp(low, half) > 0) BN_sub(low, order, low);
	BN_bn2binpad(r, sig, 32);
	BN_bn2binpad(low, sig + 32, 32);
	BN_free(order), BN_free(half), BN_free(low), ECDSA_SIG_free(es);
	return 0;
}
