/* SPDX-License-Identifier: MIT */
/* SPDX-FileCopyrightText: 2026 Fry Networks */
#define _POSIX_C_SOURCE 200809L
#include "devfee_noid.h"
#include "dns.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

int noid_parse_host_port(const char *spec, char *host, size_t hlen, int *port)
{
    if (!spec || !*spec || !host || hlen == 0 || !port) return -1;
    const char *s = spec;
    if (strncmp(s, "stratum+tcp://", 14) == 0) s += 14;
    else if (strncmp(s, "stratum://", 10) == 0) s += 10;

    const char *colon = strrchr(s, ':');
    if (!colon || colon == s || !colon[1]) return -1;
    size_t n = (size_t)(colon - s);
    if (n >= hlen) return -1;

    char *endp = NULL;
    errno = 0;
    long p = strtol(colon + 1, &endp, 10);
    if (errno != 0 || !endp || *endp != '\0' || p < 1 || p > 65535) return -1;

    memcpy(host, s, n);
    host[n] = '\0';
    *port = (int)p;
    return 0;
}

void noid_devfee_resolve_target(const char *user_host, int user_port,
                                const char *explicit_pool,
                                const char *explicit_worker,
                                const char *explicit_pass,
                                char *out_pool, size_t out_pool_sz,
                                const char **out_worker,
                                const char **out_pass)
{
    if (out_pool && out_pool_sz > 0) {
        if (explicit_pool && *explicit_pool)
            snprintf(out_pool, out_pool_sz, "%s", explicit_pool);
        else if (user_host && *user_host && user_port > 0 && user_port <= 65535)
            snprintf(out_pool, out_pool_sz, "%s:%d", user_host, user_port);
        else
            out_pool[0] = '\0';
    }
    if (out_worker) {
        *out_worker = (explicit_worker && *explicit_worker)
                    ? explicit_worker
                    : NOID_DEVFEE_WORKER;
    }
    if (out_pass) {
        *out_pass = (explicit_pass && *explicit_pass) ? explicit_pass : "x";
    }
}

void noid_devfee_resolve_fallback(const char *explicit_pool,
                                  const char *explicit_worker,
                                  const char *explicit_pass,
                                  char *out_pool, size_t out_pool_sz,
                                  const char **out_worker,
                                  const char **out_pass)
{
    if (out_pool && out_pool_sz > 0) {
        if (explicit_pool && *explicit_pool) {
            if (strcmp(explicit_pool, "none") == 0 || strcmp(explicit_pool, "off") == 0)
                out_pool[0] = '\0';
            else
                snprintf(out_pool, out_pool_sz, "%s", explicit_pool);
        } else if (NOID_DEVFEE_FALLBACK_POOL_DEFAULT[0] != '\0') {
            snprintf(out_pool, out_pool_sz, "%s", NOID_DEVFEE_FALLBACK_POOL_DEFAULT);
        } else {
            out_pool[0] = '\0';
        }
    }
    if (out_worker) {
        *out_worker = (explicit_worker && *explicit_worker)
                    ? explicit_worker
                    : NOID_DEVFEE_WORKER;
    }
    if (out_pass) {
        *out_pass = (explicit_pass && *explicit_pass) ? explicit_pass : "x";
    }
}

/* ----------------------------------------------------- non-blocking session */

static void sess_schedule_backoff(noid_dev_session_t *s, uint64_t now)
{
    s->backoff_s = s->backoff_s ? (s->backoff_s * 2u) : NOID_DEV_BACKOFF_MIN_S;
    if (s->backoff_s > NOID_DEV_BACKOFF_MAX_S) s->backoff_s = NOID_DEV_BACKOFF_MAX_S;
    uint64_t next = now + s->backoff_s;
    if (s->retry_at < next) s->retry_at = next;
}

static void sess_drop(noid_dev_session_t *s, int apply_backoff)
{
    if (s->fd >= 0) {
        close(s->fd);
        s->fd = -1;
    }
    s->connecting = 0;
    s->authorized = 0;
    s->have_job = 0;
    s->paused = 0;
    s->rx_len = 0;
    s->discard_until_nl = 0;
    memset(s->pending_submit_used, 0, sizeof s->pending_submit_used);
    if (apply_backoff) sess_schedule_backoff(s, s->last_now);
}

static int sess_send_all(noid_dev_session_t *s, const char *buf, size_t len)
{
    if (s->fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(s->fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n > 0) { off += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            fd_set wfds;
            FD_ZERO(&wfds);
            FD_SET(s->fd, &wfds);
            struct timeval tv = { 0, 50000 };
            if (select(s->fd + 1, NULL, &wfds, NULL, &tv) <= 0) {
                sess_drop(s, 1);
                return -1;
            }
            continue;
        }
        sess_drop(s, 1);
        return -1;
    }
    return 0;
}

static uint32_t sess_next_id(noid_dev_session_t *s)
{
    s->next_id++;
    if (s->next_id == 0) s->next_id = 1;
    return s->next_id;
}

static void sess_send_handshake(noid_dev_session_t *s)
{
    char txbuf[1024];
    s->sub_id  = sess_next_id(s);
    s->auth_id = sess_next_id(s);

    int n = noid_stratum_fmt_subscribe(txbuf, sizeof txbuf, s->sub_id, "osprey-noid/1.0");
    if (n <= 0 || sess_send_all(s, txbuf, (size_t)n) != 0) return;

    n = noid_stratum_fmt_authorize(txbuf, sizeof txbuf, s->auth_id, s->worker, s->password);
    if (n <= 0 || sess_send_all(s, txbuf, (size_t)n) != 0) return;
}

static void sess_dial(noid_dev_session_t *s, uint64_t now)
{
    s->last_now = now;
    if (!s->configured || now < s->retry_at) return;

    if (s->addr[0] == '\0') {
        char derr[192];
        if (dns_resolve_a(s->host, s->addr, sizeof s->addr, 2000, derr, sizeof derr) != 0) {
            s->addr[0] = '\0';
            sess_schedule_backoff(s, now);
            return;
        }
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        sess_schedule_backoff(s, now);
        return;
    }

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port   = htons((uint16_t)s->port);
    if (inet_pton(AF_INET, s->addr, &sa.sin_addr) != 1) {
        close(fd);
        s->addr[0] = '\0';
        sess_schedule_backoff(s, now);
        return;
    }

    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);

    int rc = connect(fd, (struct sockaddr *)&sa, sizeof sa);
    if (rc != 0 && errno != EINPROGRESS) {
        close(fd);
        sess_schedule_backoff(s, now);
        return;
    }

    int connected_now = (rc == 0);
    if (!connected_now) {
        fd_set wfds;
        FD_ZERO(&wfds);
        FD_SET(fd, &wfds);
        struct timeval tv = { 0, 50000 }; /* 50 ms fast-path for LAN/loopback */
        int sel = select(fd + 1, NULL, &wfds, NULL, &tv);
        if (sel > 0) {
            int so_err = 0;
            socklen_t slen = sizeof so_err;
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
                close(fd);
                sess_schedule_backoff(s, now);
                return;
            }
            connected_now = 1;
        }
    }

    /* Do NOT reset backoff_s on connect(): backoff clears ONLY on authorize:true! */
    s->fd = fd;
    s->rx_len = 0;
    s->discard_until_nl = 0;
    s->reconnects++;

    if (connected_now) {
        s->connecting = 0;
        sess_send_handshake(s);
    } else {
        s->connecting = 1;
    }
}

static void sess_handle_line(noid_dev_session_t *s, noid_devfee_stats_t *stats,
                             const char *line, uint64_t now)
{
    s->last_now = now;
    if (noid_stratum_is_pause(line)) {
        s->paused = 1;
        return;
    }
    if (noid_stratum_is_resume(line)) {
        s->paused = 0;
        return;
    }

    noid_stratum_job_t job;
    if (noid_stratum_parse_notify(line, &job) == 0) {
        noid_active_work_t w;
        memset(&w, 0, sizeof w);
        w.job = job;
        noid_compute_midstate_flat(w.job.fields, w.mid, w.tail);
        w.nonce_hi64 = w.job.has_nonce_prefix ? w.job.nonce_hi64 : s->session_nonce_hi64;
        memcpy(w.hw_target_le, w.job.target_le, 32);
        w.active = 1;
        w.paused = 0;
        s->work = w;
        s->have_job = 1;
        s->paused = 0;
        return;
    }

    noid_stratum_sub_t sub;
    if (noid_stratum_parse_subscribe_resp(line, &sub) == 0) {
        if (sub.has_session_namespace) {
            s->session_nonce_hi64 = sub.session_nonce_hi64;
        }
        return;
    }

    uint32_t rid = 0;
    int rbool = 0, rerr = 0;
    if (noid_stratum_parse_reply(line, &rid, &rbool, &rerr) == 0) {
        if (rid == s->auth_id) {
            s->authorized = (rbool == 1 && !rerr);
            if (s->authorized) {
                s->auth_rejected = 0;
                s->backoff_s = 0;
            } else {
                s->auth_rejected = 1;
                if (s->backoff_s < NOID_AUTH_REJECT_COOLDOWN_S)
                    s->backoff_s = NOID_AUTH_REJECT_COOLDOWN_S;
                uint64_t until = now + NOID_AUTH_REJECT_COOLDOWN_S;
                if (s->retry_at < until) s->retry_at = until;
            }
            return;
        }

        for (int i = 0; i < 16; ++i) {
            if (s->pending_submit_used[i] && s->pending_submit_ids[i] == rid) {
                s->pending_submit_used[i] = 0;
                if (rbool == 1 && !rerr) stats->shares_accepted++;
                else                     stats->shares_rejected++;
                break;
            }
        }
    }
}

static void sess_poll(noid_dev_session_t *s, noid_devfee_stats_t *stats, uint64_t now)
{
    s->last_now = now;
    if (!s->configured) return;

    if (s->fd < 0) {
        sess_dial(s, now);
        return;
    }

    if (s->connecting) {
        fd_set wfds;
        FD_ZERO(&wfds);
        FD_SET(s->fd, &wfds);
        struct timeval tv = { 0, 0 };
        int sel = select(s->fd + 1, NULL, &wfds, NULL, &tv);
        if (sel <= 0) return;
        int so_err = 0;
        socklen_t slen = sizeof so_err;
        if (getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
            sess_drop(s, 1);
            return;
        }
        s->connecting = 0;
        sess_send_handshake(s);
        if (s->fd < 0) return;
    }

    int peer_closed = 0;
    for (;;) {
        if (s->rx_len + 1 >= sizeof s->rx) {
            s->rx_len = 0;
            s->discard_until_nl = 1;
        }
        ssize_t n = recv(s->fd, s->rx + s->rx_len, sizeof s->rx - 1 - s->rx_len, 0);
        if (n == 0) { peer_closed = 1; break; }
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (errno == EINTR) continue;
            sess_drop(s, 1);
            return;
        }
        s->rx_len += (size_t)n;
        s->rx[s->rx_len] = '\0';
    }

    /* Process ALL buffered complete lines BEFORE dropping on peer EOF so
     * authorize:false + immediate TCP FIN sets auth_rejected & 300s cooldown! */
    char *start = s->rx;
    char *nl;
    while ((nl = memchr(start, '\n', (size_t)((s->rx + s->rx_len) - start))) != NULL) {
        *nl = '\0';
        if (s->discard_until_nl) {
            s->discard_until_nl = 0;
        } else if (nl > start) {
            sess_handle_line(s, stats, start, now);
        }
        start = nl + 1;
        if (s->fd < 0) return;
    }
    size_t left = (size_t)((s->rx + s->rx_len) - start);
    if (left > 0 && start != s->rx) memmove(s->rx, start, left);
    s->rx_len = left;
    s->rx[left] = '\0';

    if (peer_closed) {
        sess_drop(s, 1);
    }
}

static int sess_ready(const noid_dev_session_t *s)
{
    return s->configured && s->fd >= 0 && !s->connecting &&
           s->authorized && s->have_job && !s->paused;
}

static void sess_init_from_spec(noid_dev_session_t *s, const char *pool_spec,
                                const char *worker, const char *pass)
{
    memset(s, 0, sizeof *s);
    s->fd = -1;
    if (!pool_spec || !*pool_spec || !worker || !*worker) return;
    char h[192];
    int p = 0;
    if (noid_parse_host_port(pool_spec, h, sizeof h, &p) != 0) return;

    snprintf(s->host, sizeof s->host, "%s", h);
    s->port = p;
    snprintf(s->worker, sizeof s->worker, "%s", worker);
    snprintf(s->password, sizeof s->password, "%s", (pass && *pass) ? pass : "x");
    s->configured = 1;
}

/* --------------------------------------------------------------- manager API */

void noid_devfee_mgr_init(noid_devfee_mgr_t *mgr,
                          const char *user_host, int user_port,
                          const char *explicit_pool,
                          const char *explicit_worker,
                          const char *explicit_pass,
                          const char *fb_pool,
                          const char *fb_worker,
                          const char *fb_pass)
{
    memset(mgr, 0, sizeof *mgr);
    mgr->primary.fd = -1;
    mgr->fallback.fd = -1;

    char p_pool[256];
    const char *p_worker = NULL, *p_pass = NULL;
    noid_devfee_resolve_target(user_host, user_port,
                               explicit_pool, explicit_worker, explicit_pass,
                               p_pool, sizeof p_pool, &p_worker, &p_pass);
    sess_init_from_spec(&mgr->primary, p_pool, p_worker, p_pass);

    char f_pool[256];
    const char *f_worker = NULL, *f_pass = NULL;
    noid_devfee_resolve_fallback(fb_pool, fb_worker, fb_pass,
                                 f_pool, sizeof f_pool, &f_worker, &f_pass);
    sess_init_from_spec(&mgr->fallback, f_pool, f_worker, f_pass);
}

void noid_devfee_mgr_poll(noid_devfee_mgr_t *mgr, uint64_t now_s)
{
    if (!mgr) return;
    if (mgr->primary.configured) {
        sess_poll(&mgr->primary, &mgr->stats, now_s);
    }
    if (mgr->fallback.configured) {
        if (!mgr->fallback_active &&
            (!mgr->primary.configured || mgr->primary.auth_rejected)) {
            mgr->fallback_active = 1;
        }
        if (mgr->fallback_active) {
            sess_poll(&mgr->fallback, &mgr->stats, now_s);
        }
    }
}

void noid_devfee_mgr_select_work(noid_devfee_mgr_t *mgr,
                                 const noid_active_work_t *user_work,
                                 noid_active_work_t *out_work,
                                 int *out_is_dev,
                                 int *out_from_fallback)
{
    if (out_is_dev) *out_is_dev = 0;
    if (out_from_fallback) *out_from_fallback = 0;

    mgr->stats.pool_jobs++;
    if ((mgr->stats.pool_jobs % NOID_DEVFEE_INTERVAL) == 0) {
        mgr->stats.pool_dev_jobs++;
        if (sess_ready(&mgr->primary)) {
            *out_work = mgr->primary.work;
            if (out_is_dev) *out_is_dev = 1;
            if (out_from_fallback) *out_from_fallback = 0;
            return;
        }
        if (mgr->fallback_active && sess_ready(&mgr->fallback)) {
            mgr->stats.pool_fallback_jobs++;
            *out_work = mgr->fallback.work;
            if (out_is_dev) *out_is_dev = 1;
            if (out_from_fallback) *out_from_fallback = 1;
            return;
        }
        mgr->stats.pool_skipped++;
    }

    *out_work = *user_work;
}

int noid_devfee_mgr_dev_ready(const noid_devfee_mgr_t *mgr, int from_fallback)
{
    if (!mgr) return 0;
    const noid_dev_session_t *s = from_fallback ? &mgr->fallback : &mgr->primary;
    if (from_fallback && !mgr->fallback_active) return 0;
    return sess_ready(s);
}

int noid_devfee_should_hold_dev_epoch(const noid_devfee_mgr_t *mgr,
                                      int work_is_dev, int work_from_fb,
                                      uint64_t last_epoch_ms,
                                      uint64_t now_ms,
                                      uint64_t epoch_ms)
{
    if (!work_is_dev || last_epoch_ms == 0 || epoch_ms == 0) return 0;
    if (now_ms < last_epoch_ms) return 0;
    if ((now_ms - last_epoch_ms) >= epoch_ms) return 0;
    return noid_devfee_mgr_dev_ready(mgr, work_from_fb);
}

int noid_devfee_mgr_submit(noid_devfee_mgr_t *mgr, int from_fallback,
                           const noid_stratum_job_t *job, noid_u128_t nonce)
{
    if (!mgr || !job) return -1;
    noid_dev_session_t *s = from_fallback ? &mgr->fallback : &mgr->primary;
    if (!s->configured || s->fd < 0 || !s->authorized) return -1;

    uint32_t sid = sess_next_id(s);
    char txbuf[1024];
    int sn = noid_stratum_fmt_submit_v1(txbuf, sizeof txbuf, sid,
                                        s->worker, job->job_id,
                                        nonce, job->work_domain_id);
    if (sn <= 0 || sess_send_all(s, txbuf, (size_t)sn) != 0) return -1;

    for (int i = 0; i < 16; ++i) {
        if (!s->pending_submit_used[i]) {
            s->pending_submit_used[i] = 1;
            s->pending_submit_ids[i] = sid;
            break;
        }
    }
    mgr->stats.pool_shares++;
    return 0;
}

void noid_devfee_mgr_close(noid_devfee_mgr_t *mgr)
{
    if (!mgr) return;
    sess_drop(&mgr->primary, 0);
    sess_drop(&mgr->fallback, 0);
}
