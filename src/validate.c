/* validate.c — syntax checks for NSIDs, record keys, handles, domains, emails. */
#include <ctype.h>
#include "pds.h"

int valid_nsid(const char *s) {
	size_t n = strlen(s);
	int dots = 0;
	if (n < 5 || n > 317 || s[0] == '.' || s[n - 1] == '.') return 0;
	for (size_t i = 0; i < n; i++) {
		if (s[i] == '.') {
			if (s[i + 1] == '.') return 0;
			dots++;
		} else if (!isalnum((unsigned char)s[i]) && s[i] != '-') {
			return 0;
		}
	}
	return dots >= 2;
}

int valid_rkey(const char *s) {
	size_t n = strlen(s);
	if (n < 1 || n > 512 || !strcmp(s, ".") || !strcmp(s, "..")) return 0;
	for (; *s; s++)
		if (!isalnum((unsigned char)*s) && !strchr("._:~-", *s)) return 0;
	return 1;
}

/* Handles are "<label>.<hostname>"; label is 1-63 of [a-z0-9-], no edge hyphens. */
int valid_handle(const char *h) {
	const char *dot = strchr(h, '.');
	size_t n = dot ? (size_t)(dot - h) : 0;
	if (!n || n > 63 || h[0] == '-' || h[n - 1] == '-' || strcmp(dot + 1, hostname)) return 0;
	for (size_t i = 0; i < n; i++)
		if (!islower((unsigned char)h[i]) && !isdigit((unsigned char)h[i]) && h[i] != '-') return 0;
	return 1;
}

/* Also keeps CR/LF and friends out of the mail headers built from it. */
int valid_email(const char *e) {
	const char *at = strchr(e, '@');
	return strlen(e) <= 254 && at && at > e && at[1] && !strchr(at + 1, '@') && !strpbrk(e, "\r\n <>,;\"()\\");
}

int valid_domain(const char *h) {
	size_t n = strlen(h), label = 0;
	int dots = 0, alpha_tld = 0;
	if (n < 3 || n > 253) return 0;
	for (size_t i = 0; i <= n; i++) {
		if (h[i] == '.' || !h[i]) {
			if (!label || label > 63 || h[i - 1] == '-' || h[i - label] == '-') return 0;
			if (h[i]) dots++, alpha_tld = 0; /* keep the last label's flag at the end */
			label = 0;
		} else if (islower((unsigned char)h[i]) || isdigit((unsigned char)h[i]) || h[i] == '-') {
			label++, alpha_tld |= islower((unsigned char)h[i]);
		} else {
			return 0;
		}
	}
	return dots && alpha_tld;
}
