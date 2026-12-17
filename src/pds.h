/* pds.h — types, settings and functions shared between the modules.
 *
 * Accounts, sessions (HS256 JWT) and record CRUD over XRPC, stored in SQLite.
 * Each write rebuilds the repo's Merkle Search Tree and signs a v3 commit with
 * the account's secp256k1 key; com.atproto.sync.getRepo exports it as a CAR
 * and subscribeRepos streams commits. DIDs are did:plc, registered with the
 * PLC directory, and relays are asked to crawl (both off on localhost).
 * Optionally, handle DIDs are published as _atproto TXT records through a DNS
 * provider API (Cloudflare, or a webhook for anything else).
 */
#ifndef PDS_H
#define PDS_H

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include <cjson/cJSON.h>
#include <curl/curl.h>
#include <microhttpd.h>
#include <openssl/types.h>
#include <sqlite3.h>

#define PDS_VERSION "pds.c 0.1"

/* ---------- types ---------- */

typedef enum MHD_Result res;
typedef struct { unsigned char *p; size_t n, cap; } buf;         /* growable bytes */
typedef struct { char *p; size_t n; int too_big; } body;         /* request body */
typedef struct {
	char did[64], handle[256], email[256], salt[33], hash[65], pubkey[64], head[64], rev[16];
	int takedown, email_confirmed;
} account;
typedef struct { const char *action, *path; const unsigned char *cid, *prev; } repo_op;

/* Query parameter of the current request `c`, or NULL. */
#define ARG(name) MHD_lookup_connection_value(c, MHD_GET_ARGUMENT_KIND, name)

/* ---------- config.c ---------- */

extern int port;
extern const char *hostname, *plc_url, *crawlers; /* NULL: stay local */
extern const char *appview_url, *appview_did;
extern const char *smtp_url, *mail_from; /* smtp_url NULL: mails are logged to stderr */
extern char endpoint[300], service_did[300];
extern unsigned char jwt_secret[32];
extern int invite_required, trust_proxy, require_email_confirmed;
extern char admin_basic[400]; /* expected "Basic <base64(admin:password)>", empty: admin disabled */
int config_init(void);
const char *env(const char *k, const char *def);

/* ---------- util.c ---------- */

void b32(const unsigned char *in, size_t n, char *out);
int b32dec(const char *s, unsigned char *out, size_t max);
void hex(const unsigned char *in, size_t n, char *out);
void b64url(const unsigned char *in, size_t n, char *out);
int b64url_dec(const char *in, size_t n, unsigned char *out);
void tid(char out[14]);
void now_iso(char out[32]);
const char *str(const cJSON *o, const char *k);

/* ---------- cbor.c ---------- */

void put(buf *b, const void *d, size_t n);
void head(buf *b, int major, uint64_t v);
void text(buf *b, const char *s);
void cid_put(buf *b, const unsigned char c[36]);
void cid_of(const buf *blk, unsigned char c[36]);
void cid_str(const unsigned char c[36], char out[64]);
int cid_parse(const char *s, unsigned char c[36]);
int cbor(buf *b, const cJSON *j);
int record_cid(const cJSON *rec, char out[64]);
void emit(buf *car, const buf *blk, unsigned char cid[36]);
void car_header(buf *car, const unsigned char root[36]);
void car_diff(buf *to, const buf *from, const buf *old);

/* ---------- keys.c ---------- */

char *new_key_pem(void);
EVP_PKEY *load_key(const char *pem);
int pub_multikey(EVP_PKEY *k, char out[64]);
int sign(EVP_PKEY *k, const buf *msg, unsigned char sig[64]);

/* ---------- validate.c ---------- */

int valid_nsid(const char *s);
int valid_rkey(const char *s);
int valid_handle(const char *h);
int valid_email(const char *e);
int valid_domain(const char *h);

/* ---------- db.c ---------- */

extern sqlite3 *db;
/* ponytail: one recursive lock serializes all state (sqlite, subscribers,
 * caches); only proxied calls run outside it. Finer locks if contention shows. */
extern pthread_mutex_t big;
int db_open(void);
sqlite3_stmt *q(const char *sql, int n, ...);
int exec1(sqlite3_stmt *s);
int find_account(const char *ident, int with_email, account *a);

/* ---------- http.c ---------- */

res send_raw(struct MHD_Connection *c, unsigned st, const char *type, void *body, size_t n);
res send_body(struct MHD_Connection *c, unsigned st, const char *type, char *body);
res reply(struct MHD_Connection *c, unsigned st, cJSON *o);
res err(struct MHD_Connection *c, unsigned st, const char *name, const char *msg);

/* ---------- limits.c ---------- */

void limits_init(void);
int *rl_slot(const char *kind, const char *key, int window);
int rate_limited(const char *kind, const char *key, int max, int window);
void client_ip(struct MHD_Connection *c, char out[64]);
res too_many(struct MHD_Connection *c);

/* ---------- auth.c ---------- */

void hash_pw(const char *pw, const char *salt, char out[65]);
int set_password(const char *did, const char *pw);
int auth(struct MHD_Connection *c, const char *scope, char did[64]);
res session_start(struct MHD_Connection *c, const account *a);
res session_refresh(struct MHD_Connection *c);
int session_end(struct MHD_Connection *c);
res not_confirmed(struct MHD_Connection *c);
int admin(struct MHD_Connection *c, res *e);
int auth_account(struct MHD_Connection *c, account *a, res *e);

/* ---------- net.c ---------- */

long http_req(const char *method, const char *url, struct curl_slist *hdrs, const void *body, size_t n, buf *out, char ctype[128]);
long http(const char *url, struct curl_slist *hdrs, const void *body, size_t n, buf *out, char ctype[128]);
int post_json(const char *url, const char *body);
void request_crawl(void);

/* ---------- repo.c ---------- */

void mst_root(const char *did, buf *car, const char *key, unsigned char root[36]);
int new_commit(const char *did, buf *blocks, char cid_out[64], char rev[14]);

/* ---------- firehose.c ---------- */

void firehose_init(void);
int commit_event(const char *did, const char *since, const unsigned char *prev_data, const char *ccid, const char *rev, const buf *blocks, const repo_op *ops, int nops);
int identity_event(const char *did, const char *handle);
int account_event(const char *did, const char *status);
void broadcast(void);
res subscribe_repos(struct MHD_Connection *c, cJSON *b);

/* ---------- identity.c ---------- */

char *plc_op(EVP_PKEY *k, const char *pubkey, const char *handle, const char *prev, char did[64]);
cJSON *did_doc(const account *a);
int domain_points_to(const char *handle, const char *did);

/* ---------- dns.c ---------- */

extern const char *dns_provider; /* NULL: off */
int dns_managed(const char *handle);
void dns_queue(const char *handle);
void txt_unquote(const char *in, char *out, size_t n);
int dns_init(void);

/* ---------- mail.c ---------- */

int send_mail(const char *to, const char *subject, const char *text);

/* ---------- proxy.c ---------- */

res proxy(struct MHD_Connection *c, const char *method, const char *nsid, const body *bd);
res get_service_auth(struct MHD_Connection *c, cJSON *b);

/* ---------- api_server.c ---------- */

res get_prefs(struct MHD_Connection *c, cJSON *b);
res put_prefs(struct MHD_Connection *c, cJSON *b);
res health(struct MHD_Connection *c, cJSON *b);
res describe_server(struct MHD_Connection *c, cJSON *b);
res create_account(struct MHD_Connection *c, cJSON *b);
res create_session(struct MHD_Connection *c, cJSON *b);
res get_session(struct MHD_Connection *c, cJSON *b);
res refresh_session(struct MHD_Connection *c, cJSON *b);
res delete_session(struct MHD_Connection *c, cJSON *b);

/* ---------- api_email.c ---------- */

res request_email_confirmation(struct MHD_Connection *c, cJSON *b);
res confirm_email(struct MHD_Connection *c, cJSON *b);
res request_email_update(struct MHD_Connection *c, cJSON *b);
res update_email(struct MHD_Connection *c, cJSON *b);
res request_password_reset(struct MHD_Connection *c, cJSON *b);
res reset_password(struct MHD_Connection *c, cJSON *b);

/* ---------- api_admin.c ---------- */

res admin_sync_dns(struct MHD_Connection *c, cJSON *b);
res admin_get_account_info(struct MHD_Connection *c, cJSON *b);
res admin_delete_account(struct MHD_Connection *c, cJSON *b);
res admin_update_subject_status(struct MHD_Connection *c, cJSON *b);
res admin_update_password(struct MHD_Connection *c, cJSON *b);
res create_invite_code(struct MHD_Connection *c, cJSON *b);
res admin_get_invite_codes(struct MHD_Connection *c, cJSON *b);
res admin_disable_invite_codes(struct MHD_Connection *c, cJSON *b);
res admin_list_accounts(struct MHD_Connection *c, cJSON *b);
res admin_get_server_info(struct MHD_Connection *c, cJSON *b);

/* ---------- admin_web.c ---------- */

res admin_web(struct MHD_Connection *c, const char *path);

/* ---------- api_identity.c ---------- */

res resolve_handle(struct MHD_Connection *c, cJSON *b);
res update_handle(struct MHD_Connection *c, cJSON *b);
res tls_check(struct MHD_Connection *c);
res service_did_doc(struct MHD_Connection *c);
res well_known_did(struct MHD_Connection *c);

/* ---------- api_repo.c ---------- */

int find_repo(struct MHD_Connection *c, const char *ident, int did_only, account *a, res *e);
res describe_repo(struct MHD_Connection *c, cJSON *b);
res get_record(struct MHD_Connection *c, cJSON *b);
res list_records(struct MHD_Connection *c, cJSON *b);
res create_record(struct MHD_Connection *c, cJSON *b);
res put_record(struct MHD_Connection *c, cJSON *b);
res delete_record(struct MHD_Connection *c, cJSON *b);
res apply_writes(struct MHD_Connection *c, cJSON *b);

/* ---------- api_sync.c ---------- */

res get_latest_commit(struct MHD_Connection *c, cJSON *b);
res get_repo_status(struct MHD_Connection *c, cJSON *b);
res list_repos(struct MHD_Connection *c, cJSON *b);
res get_repo(struct MHD_Connection *c, cJSON *b);

/* ---------- api_blob.c ---------- */

res get_blob(struct MHD_Connection *c, cJSON *b);
res list_blobs(struct MHD_Connection *c, cJSON *b);
res upload_blob(struct MHD_Connection *c, const body *bd);

#endif
