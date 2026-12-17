/* mail.c — outgoing mail. */
#include "pds.h"

typedef struct { char to[256], msg[2048]; const char *p; size_t left; } mail_job;

static size_t mail_read(char *dst, size_t size, size_t n, void *cls) {
	mail_job *m = cls;
	size_t k = size * n < m->left ? size * n : m->left;
	memcpy(dst, m->p, k);
	m->p += k, m->left -= k;
	return k;
}

static void *mail_thread(void *arg) {
	mail_job *m = arg;
	char from[300];
	snprintf(from, sizeof from, "%s", mail_from);
	char *lt = strrchr(from, '<'); /* "Name <addr>" → envelope "<addr>" */
	struct curl_slist *rcpt = curl_slist_append(NULL, m->to);
	CURL *c = curl_easy_init();
	curl_easy_setopt(c, CURLOPT_URL, smtp_url);
	curl_easy_setopt(c, CURLOPT_USE_SSL, (long)CURLUSESSL_ALL);
	curl_easy_setopt(c, CURLOPT_MAIL_FROM, lt ? lt : from);
	curl_easy_setopt(c, CURLOPT_MAIL_RCPT, rcpt);
	curl_easy_setopt(c, CURLOPT_READFUNCTION, mail_read);
	curl_easy_setopt(c, CURLOPT_READDATA, m);
	curl_easy_setopt(c, CURLOPT_UPLOAD, 1L);
	curl_easy_setopt(c, CURLOPT_TIMEOUT, 30L);
	CURLcode rc = curl_easy_perform(c);
	if (rc != CURLE_OK) fprintf(stderr, "mail to %s failed: %s\n", m->to, curl_easy_strerror(rc));
	curl_easy_cleanup(c);
	curl_slist_free_all(rcpt);
	free(m);
	return NULL;
}

/* Sends over PDS_EMAIL_SMTP_URL (smtp:// or smtps://user:pass@host:port), or
 * just logs the mail when that's unset. `to` must have passed valid_email.
 * Delivery runs on its own thread, so the reply never waits on SMTP and takes
 * as long whether or not a mail went out (requestPasswordReset relies on that);
 * delivery failures are only logged. */
int send_mail(const char *to, const char *subject, const char *text) {
	if (!smtp_url) return fprintf(stderr, "mail to %s: %s\n%s\n", to, subject, text), 0;
	mail_job *m = malloc(sizeof *m);
	char date[64];
	time_t t = time(NULL);
	struct tm tm;
	gmtime_r(&t, &tm);
	strftime(date, sizeof date, "%a, %d %b %Y %H:%M:%S +0000", &tm);
	int n = snprintf(m->msg, sizeof m->msg,
	                 "Date: %s\r\nFrom: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\n"
	                 "Content-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n",
	                 date, mail_from, to, subject, text);
	pthread_t th;
	pthread_attr_t at;
	pthread_attr_init(&at);
	pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
	snprintf(m->to, sizeof m->to, "%s", to);
	m->p = m->msg, m->left = (size_t)n;
	int rc = n < (int)sizeof m->msg && !pthread_create(&th, &at, mail_thread, m) ? 0 : -1;
	pthread_attr_destroy(&at);
	if (rc) free(m);
	return rc;
}
