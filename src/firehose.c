/* firehose.c — event log and com.atproto.sync.subscribeRepos. */
#include <fcntl.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <sys/socket.h>
#include "pds.h"

/* Event frames are stored whole (header + body) under their seq. */
static long long event_begin(const char *did, buf *f, const char *type) {
	if (exec1(q("INSERT INTO event(did) VALUES(?)", 1, did))) return -1;
	head(f, 5, 2);
	text(f, "t"), text(f, type);
	text(f, "op"), head(f, 0, 1);
	return sqlite3_last_insert_rowid(db);
}

static int event_end(long long seq, buf *f) {
	sqlite3_stmt *s = q("UPDATE event SET frame=?1 WHERE seq=?2", 0);
	sqlite3_bind_blob(s, 1, f->p, (int)f->n, SQLITE_TRANSIENT);
	sqlite3_bind_int64(s, 2, seq);
	free(f->p);
	return exec1(s);
}

/* #commit: blocks are the CAR-framed diff (commit, new MST nodes, new records). */
int commit_event(const char *did, const char *since, const unsigned char *prev_data, const char *ccid,
                        const char *rev, const buf *blocks, const repo_op *ops, int nops) {
	buf f = {0}, car = {0};
	unsigned char cc[36];
	char t[32];
	long long seq = event_begin(did, &f, "#commit");
	if (seq < 0) return -1;
	cid_parse(ccid, cc);
	car_header(&car, cc);
	put(&car, blocks->p, blocks->n);
	now_iso(t);
	head(&f, 5, prev_data ? 12 : 11); /* keys in dag-cbor order: length, then bytes */
	text(&f, "ops"), head(&f, 4, (uint64_t)nops);
	for (int i = 0; i < nops; i++) {
		head(&f, 5, ops[i].prev ? 4 : 3);
		text(&f, "cid");
		if (ops[i].cid) cid_put(&f, ops[i].cid);
		else put(&f, "\xf6", 1);
		text(&f, "path"), text(&f, ops[i].path);
		if (ops[i].prev) text(&f, "prev"), cid_put(&f, ops[i].prev);
		text(&f, "action"), text(&f, ops[i].action);
	}
	text(&f, "rev"), text(&f, rev);
	text(&f, "seq"), head(&f, 0, (uint64_t)seq);
	text(&f, "repo"), text(&f, did);
	text(&f, "time"), text(&f, t);
	text(&f, "blobs"), head(&f, 4, 0);
	text(&f, "since");
	if (since && *since) text(&f, since);
	else put(&f, "\xf6", 1);
	text(&f, "blocks"), head(&f, 2, car.n), put(&f, car.p, car.n);
	text(&f, "commit"), cid_put(&f, cc);
	text(&f, "rebase"), put(&f, "\xf4", 1);
	text(&f, "tooBig"), put(&f, "\xf4", 1);
	if (prev_data) text(&f, "prevData"), cid_put(&f, prev_data);
	free(car.p);
	return event_end(seq, &f);
}

int identity_event(const char *did, const char *handle) {
	char t[32];
	buf f = {0};
	long long seq = event_begin(did, &f, "#identity");
	if (seq < 0) return -1;
	now_iso(t);
	head(&f, 5, 4);
	text(&f, "did"), text(&f, did);
	text(&f, "seq"), head(&f, 0, (uint64_t)seq);
	text(&f, "time"), text(&f, t);
	text(&f, "handle"), text(&f, handle);
	return event_end(seq, &f);
}

/* #account: status is NULL when active, else e.g. "takendown", "deleted". */
int account_event(const char *did, const char *status) {
	char t[32];
	buf f = {0};
	long long seq = event_begin(did, &f, "#account");
	if (seq < 0) return -1;
	now_iso(t);
	head(&f, 5, status ? 5 : 4);
	text(&f, "did"), text(&f, did);
	text(&f, "seq"), head(&f, 0, (uint64_t)seq);
	text(&f, "time"), text(&f, t);
	text(&f, "active"), put(&f, status ? "\xf4" : "\xf5", 1);
	if (status) text(&f, "status"), text(&f, status);
	return event_end(seq, &f);
}

#define MAX_SUBS 256
static struct { MHD_socket fd; struct MHD_UpgradeResponseHandle *urh; } subs[MAX_SUBS];
static int nsubs;
static long long sent_seq; /* highest seq pushed to live subscribers */

static int send_all(MHD_socket fd, const void *p, size_t n) {
	for (ssize_t w; n; p = (const char *)p + w, n -= (size_t)w)
		if ((w = send(fd, p, n, 0)) <= 0) return -1;
	return 0;
}

static int ws_send(MHD_socket fd, const void *p, size_t n) {
	unsigned char h[10] = {0x82}; /* FIN + binary */
	size_t hl = 2;
	if (n < 126) h[1] = (unsigned char)n;
	else if (n < 65536) h[1] = 126, h[2] = (unsigned char)(n >> 8), h[3] = (unsigned char)n, hl = 4;
	else {
		h[1] = 127, hl = 10;
		for (int i = 0; i < 8; i++) h[2 + i] = (unsigned char)((uint64_t)n >> (56 - 8 * i));
	}
	return send_all(fd, h, hl) || send_all(fd, p, n);
}

/* Pushes events committed since the last call to every subscriber. */
void broadcast(void) {
	sqlite3_stmt *s = q("SELECT seq, frame FROM event WHERE seq>?1 ORDER BY seq", 0);
	sqlite3_bind_int64(s, 1, sent_seq);
	while (sqlite3_step(s) == SQLITE_ROW) {
		sent_seq = sqlite3_column_int64(s, 0);
		for (int i = 0; i < nsubs; i++)
			if (ws_send(subs[i].fd, sqlite3_column_blob(s, 1), (size_t)sqlite3_column_bytes(s, 1))) {
				MHD_upgrade_action(subs[i].urh, MHD_UPGRADE_ACTION_CLOSE);
				subs[i--] = subs[--nsubs];
			}
	}
	sqlite3_finalize(s);
}

/* ponytail: sends are blocking with a 5s timeout under the global lock,
 * so one stuck subscriber can stall everyone briefly, and incoming frames
 * (ping/close) are never read. Move to per-subscriber queues + poll if needed. */
static void subscribe(long long cursor, MHD_socket fd, struct MHD_UpgradeResponseHandle *urh) {
	struct timeval tv = {5, 0};
	fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK);
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
	if (nsubs == MAX_SUBS) {
		MHD_upgrade_action(urh, MHD_UPGRADE_ACTION_CLOSE);
		return;
	}
	if (cursor > sent_seq) {
		buf f = {0};
		head(&f, 5, 1), text(&f, "op"), head(&f, 1, 0); /* op: -1 */
		head(&f, 5, 2), text(&f, "error"), text(&f, "FutureCursor");
		text(&f, "message"), text(&f, "cursor is ahead of the stream");
		ws_send(fd, f.p, f.n);
		free(f.p);
		MHD_upgrade_action(urh, MHD_UPGRADE_ACTION_CLOSE);
		return;
	}
	if (cursor >= 0) { /* backfill; events are kept forever */
		sqlite3_stmt *s = q("SELECT frame FROM event WHERE seq>?1 AND seq<=?2 ORDER BY seq", 0);
		sqlite3_bind_int64(s, 1, cursor);
		sqlite3_bind_int64(s, 2, sent_seq);
		int bad = 0;
		while (!bad && sqlite3_step(s) == SQLITE_ROW)
			bad = ws_send(fd, sqlite3_column_blob(s, 0), (size_t)sqlite3_column_bytes(s, 0));
		sqlite3_finalize(s);
		if (bad) {
			MHD_upgrade_action(urh, MHD_UPGRADE_ACTION_CLOSE);
			return;
		}
	}
	subs[nsubs].fd = fd;
	subs[nsubs++].urh = urh;
}

static void on_upgrade(void *cls, struct MHD_Connection *c, void *req_cls, const char *extra, size_t extra_n,
                       MHD_socket fd, struct MHD_UpgradeResponseHandle *urh) {
	(void)c, (void)req_cls, (void)extra, (void)extra_n;
	pthread_mutex_lock(&big);
	subscribe((long long)(intptr_t)cls - 1, fd, urh);
	pthread_mutex_unlock(&big);
}

res subscribe_repos(struct MHD_Connection *c, cJSON *b) {
	(void)b;
	const char *key = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "Sec-WebSocket-Key"),
	           *up = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "Upgrade"), *cur = ARG("cursor");
	if (!key || strlen(key) > 64 || !up || strcasecmp(up, "websocket"))
		return err(c, 400, "InvalidRequest", "websocket upgrade required");
	char *end;
	long long cursor = cur ? strtoll(cur, &end, 10) : -1;
	if (cur && (*end || cursor < 0)) return err(c, 400, "InvalidRequest", "invalid cursor");
	char in[128], accept[32];
	unsigned char h[20];
	snprintf(in, sizeof in, "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key);
	SHA1((unsigned char *)in, strlen(in), h);
	EVP_EncodeBlock((unsigned char *)accept, h, sizeof h);
	struct MHD_Response *r = MHD_create_response_for_upgrade(on_upgrade, (void *)(intptr_t)(cursor + 1));
	MHD_add_response_header(r, "Upgrade", "websocket");
	MHD_add_response_header(r, "Sec-WebSocket-Accept", accept);
	res ret = MHD_queue_response(c, MHD_HTTP_SWITCHING_PROTOCOLS, r);
	MHD_destroy_response(r);
	return ret;
}

/* Events from before startup only go out as backfill. */
void firehose_init(void) {
	sqlite3_stmt *s = q("SELECT ifnull(max(seq), 0) FROM event", 0);
	sqlite3_step(s);
	sent_seq = sqlite3_column_int64(s, 0);
	sqlite3_finalize(s);
}
