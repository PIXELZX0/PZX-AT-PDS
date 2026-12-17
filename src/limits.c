/* limits.c — rate limits and client addresses. */
#include <arpa/inet.h>
#include <ctype.h>
#include <openssl/rand.h>
#include <sys/socket.h>
#include "pds.h"

/* ponytail: fixed windows in a hashed in-memory counter table; colliding keys
 * share a budget (errs toward limiting) and counts reset on restart. Use a
 * shared store if this ever runs as several processes. */
#define RL_SLOTS 4096
static struct { time_t start; int n; } rl[RL_SLOTS];
static uint64_t rl_seed;

/* The counter for kind+key in the current window. */
int *rl_slot(const char *kind, const char *key, int window) {
	uint64_t h = 1469598103934665603ULL ^ rl_seed;
	for (const char *p = kind; *p; p++) h = (h ^ (unsigned char)*p) * 1099511628211ULL;
	h = (h ^ ':') * 1099511628211ULL;
	for (const char *p = key; *p; p++) h = (h ^ (unsigned char)tolower((unsigned char)*p)) * 1099511628211ULL;
	time_t now = time(NULL);
	if (now - rl[h % RL_SLOTS].start >= window) rl[h % RL_SLOTS].start = now, rl[h % RL_SLOTS].n = 0;
	return &rl[h % RL_SLOTS].n;
}

/* Counts one attempt; true once there were more than max in the window. */
int rate_limited(const char *kind, const char *key, int max, int window) {
	return ++*rl_slot(kind, key, window) > max;
}

/* Socket peer, or with PDS_TRUST_PROXY the address our reverse proxy saw
 * (the last X-Forwarded-For entry, the one the proxy appended). */
void client_ip(struct MHD_Connection *c, char out[64]) {
	const char *xff = trust_proxy ? MHD_lookup_connection_value(c, MHD_HEADER_KIND, "X-Forwarded-For") : NULL;
	if (xff) {
		const char *last = strrchr(xff, ',');
		last = last ? last + 1 : xff;
		while (*last == ' ') last++;
		snprintf(out, 64, "%s", last);
		return;
	}
	const union MHD_ConnectionInfo *ci = MHD_get_connection_info(c, MHD_CONNECTION_INFO_CLIENT_ADDRESS);
	const struct sockaddr *sa = ci ? ci->client_addr : NULL;
	strcpy(out, "?");
	if (sa && sa->sa_family == AF_INET) inet_ntop(AF_INET, &((const struct sockaddr_in *)sa)->sin_addr, out, 64);
	if (sa && sa->sa_family == AF_INET6) inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)sa)->sin6_addr, out, 64);
}

res too_many(struct MHD_Connection *c) {
	return err(c, 429, "RateLimitExceeded", "too many attempts, try again later");
}

void limits_init(void) { RAND_bytes((unsigned char *)&rl_seed, sizeof rl_seed); }
