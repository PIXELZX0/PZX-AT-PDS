/* config.c — settings, read from PDS_* environment variables at startup. */
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include "pds.h"

int port;
const char *hostname, *plc_url, *crawlers;
const char *appview_url, *appview_did;
const char *smtp_url, *mail_from;
char endpoint[300], service_did[300];
unsigned char jwt_secret[32];
int invite_required, trust_proxy, require_email_confirmed;
char admin_basic[400];

const char *env(const char *k, const char *def) {
	const char *v = getenv(k);
	return v && *v ? v : def;
}

/* -1 if the settings are unusable. PDS_DNS_* are read by dns_init. */
int config_init(void) {
	hostname = env("PDS_HOSTNAME", "localhost");
	port = atoi(env("PDS_PORT", "2583"));
	invite_required = strcmp(env("PDS_INVITE_REQUIRED", "true"), "false") != 0;
	trust_proxy = !strcmp(env("PDS_TRUST_PROXY", "false"), "true");
	require_email_confirmed = !strcmp(env("PDS_REQUIRE_EMAIL_CONFIRMED", "false"), "true");
	const char *admin_pw = getenv("PDS_ADMIN_PASSWORD");
	if (admin_pw && *admin_pw) {
		char userpass[300], *enc = admin_basic + 6;
		if (snprintf(userpass, sizeof userpass, "admin:%s", admin_pw) >= (int)sizeof userpass) {
			fprintf(stderr, "PDS_ADMIN_PASSWORD too long\n");
			return -1;
		}
		strcpy(admin_basic, "Basic ");
		EVP_EncodeBlock((unsigned char *)enc, (unsigned char *)userpass, (int)strlen(userpass));
	} else if (invite_required) {
		fprintf(stderr, "warning: invites required but PDS_ADMIN_PASSWORD unset, so no one can sign up\n");
	}
	const char *secret = getenv("PDS_JWT_SECRET");
	if (secret && *secret) SHA256((const unsigned char *)secret, strlen(secret), jwt_secret);
	else {
		fprintf(stderr, "warning: PDS_JWT_SECRET unset, tokens die on restart\n");
		RAND_bytes(jwt_secret, sizeof jwt_secret);
	}
	if (!strcmp(hostname, "localhost")) snprintf(endpoint, sizeof endpoint, "http://localhost:%d", port);
	else snprintf(endpoint, sizeof endpoint, "https://%s", hostname);
	snprintf(service_did, sizeof service_did, "did:web:%s", hostname);
	int local = !strcmp(hostname, "localhost");
	plc_url = env("PDS_PLC_URL", local ? NULL : "https://plc.directory");
	crawlers = env("PDS_CRAWLERS", local ? NULL : "https://bsky.network");
	appview_url = env("PDS_APPVIEW_URL", "https://api.bsky.app");
	appview_did = env("PDS_APPVIEW_DID", "did:web:api.bsky.app");
	smtp_url = env("PDS_EMAIL_SMTP_URL", NULL);
	mail_from = env("PDS_EMAIL_FROM_ADDRESS", NULL);
	if (smtp_url && !mail_from) {
		fprintf(stderr, "PDS_EMAIL_SMTP_URL needs PDS_EMAIL_FROM_ADDRESS\n");
		return -1;
	}
	return 0;
}
