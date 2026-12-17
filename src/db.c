/* db.c — SQLite: schema, query helpers, account lookup. */
#include <stdarg.h>
#include "pds.h"

sqlite3 *db;
pthread_mutex_t big;

/* Opens PDS_DB and creates or upgrades the schema; -1 on failure. */
int db_open(void) {
	pthread_mutexattr_t ma;
	pthread_mutexattr_init(&ma);
	pthread_mutexattr_settype(&ma, PTHREAD_MUTEX_RECURSIVE);
	pthread_mutex_init(&big, &ma);

	if (sqlite3_open(env("PDS_DB", "pds.sqlite"), &db) ||
	    sqlite3_exec(db,
	                 "PRAGMA journal_mode=WAL;"
	                 "CREATE TABLE IF NOT EXISTS account(did TEXT PRIMARY KEY, handle TEXT UNIQUE NOT NULL,"
	                 " email TEXT UNIQUE, salt TEXT NOT NULL, hash TEXT NOT NULL, key TEXT NOT NULL,"
	                 " pubkey TEXT NOT NULL, head TEXT, rev TEXT, head_block BLOB, plc_op TEXT, created_at TEXT, takedown TEXT);"
	                 "CREATE TABLE IF NOT EXISTS record(did TEXT NOT NULL, collection TEXT NOT NULL,"
	                 " rkey TEXT NOT NULL, cid TEXT NOT NULL, value TEXT NOT NULL,"
	                 " PRIMARY KEY(did, collection, rkey));"
	                 "CREATE TABLE IF NOT EXISTS invite(code TEXT PRIMARY KEY, uses_left INTEGER NOT NULL,"
	                 " for_account TEXT NOT NULL, created_at TEXT);"
	                 "CREATE TABLE IF NOT EXISTS email_token(did TEXT NOT NULL, purpose TEXT NOT NULL,"
	                 " token TEXT NOT NULL, requested_at INTEGER NOT NULL, PRIMARY KEY(did, purpose));"
	                 "CREATE TABLE IF NOT EXISTS session(id TEXT PRIMARY KEY, did TEXT NOT NULL, jti TEXT NOT NULL,"
	                 " prev_jti TEXT, prev_until INTEGER NOT NULL DEFAULT 0, expires_at INTEGER NOT NULL);"
	                 "CREATE INDEX IF NOT EXISTS session_did ON session(did);"
	                 "CREATE TABLE IF NOT EXISTS pref(did TEXT PRIMARY KEY, prefs TEXT NOT NULL);"
	                 "CREATE TABLE IF NOT EXISTS blob(did TEXT NOT NULL, cid TEXT NOT NULL, mime TEXT NOT NULL,"
	                 " size INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY(did, cid));"
	                 "CREATE TABLE IF NOT EXISTS event(seq INTEGER PRIMARY KEY AUTOINCREMENT, did TEXT NOT NULL,"
	                 " frame BLOB);",
	                 NULL, NULL, NULL)) {
		fprintf(stderr, "db: %s\n", sqlite3_errmsg(db));
		return -1;
	}
	/* columns added after the first schema; fails harmlessly once present */
	sqlite3_exec(db, "ALTER TABLE account ADD COLUMN created_at TEXT", NULL, NULL, NULL);
	sqlite3_exec(db, "ALTER TABLE account ADD COLUMN takedown TEXT", NULL, NULL, NULL);
	sqlite3_exec(db, "ALTER TABLE account ADD COLUMN email_confirmed_at TEXT", NULL, NULL, NULL);
	sqlite3_exec(db, "ALTER TABLE invite ADD COLUMN created_at TEXT", NULL, NULL, NULL);
	return 0;
}

sqlite3_stmt *q(const char *sql, int n, ...) {
	sqlite3_stmt *s;
	if (sqlite3_prepare_v2(db, sql, -1, &s, NULL)) {
		fprintf(stderr, "sql error: %s\n", sqlite3_errmsg(db));
		exit(1);
	}
	va_list ap;
	va_start(ap, n);
	for (int i = 1; i <= n; i++) sqlite3_bind_text(s, i, va_arg(ap, const char *), -1, SQLITE_TRANSIENT);
	va_end(ap);
	return s;
}

int exec1(sqlite3_stmt *s) {
	int rc = sqlite3_step(s);
	sqlite3_finalize(s);
	return rc == SQLITE_DONE ? 0 : -1;
}

/* ident may be a DID or handle; with_email also matches email. */
int find_account(const char *ident, int with_email, account *a) {
	if (!ident) return -1;
	sqlite3_stmt *s = q(with_email ? "SELECT did,handle,ifnull(email,''),salt,hash,pubkey,ifnull(head,''),ifnull(rev,''),takedown IS NOT NULL,email_confirmed_at IS NOT NULL FROM account "
	                                 "WHERE did=?1 OR handle=lower(?1) OR lower(email)=lower(?1)"
	                               : "SELECT did,handle,ifnull(email,''),salt,hash,pubkey,ifnull(head,''),ifnull(rev,''),takedown IS NOT NULL,email_confirmed_at IS NOT NULL FROM account "
	                                 "WHERE did=?1 OR handle=lower(?1)",
	                    1, ident);
	int found = sqlite3_step(s) == SQLITE_ROW;
	if (found) {
		snprintf(a->did, sizeof a->did, "%s", sqlite3_column_text(s, 0));
		snprintf(a->handle, sizeof a->handle, "%s", sqlite3_column_text(s, 1));
		snprintf(a->email, sizeof a->email, "%s", sqlite3_column_text(s, 2));
		snprintf(a->salt, sizeof a->salt, "%s", sqlite3_column_text(s, 3));
		snprintf(a->hash, sizeof a->hash, "%s", sqlite3_column_text(s, 4));
		snprintf(a->pubkey, sizeof a->pubkey, "%s", sqlite3_column_text(s, 5));
		snprintf(a->head, sizeof a->head, "%s", sqlite3_column_text(s, 6));
		snprintf(a->rev, sizeof a->rev, "%s", sqlite3_column_text(s, 7));
		a->takedown = sqlite3_column_int(s, 8);
		a->email_confirmed = sqlite3_column_int(s, 9);
	}
	sqlite3_finalize(s);
	return found ? 0 : -1;
}
