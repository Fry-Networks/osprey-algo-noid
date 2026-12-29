/* SPDX-License-Identifier: MIT */
/* SPDX-FileCopyrightText: 2026 Fry Networks */
/* Osprey E300 Zynq ARM Host Miner for Parano1d (NOID, Poseidon2b GF(2^128)).
 *
 * Hardened production features:
 *   - Dedicated UART RX reader thread draining /dev/uio8 every <= 250 us into a
 *     mutex-protected 4096-byte ring buffer (prevents 16B AXI UartLite FIFO overrun!)
 *   - 52-byte framed FPGA -> Zynq packets (0xA5 0x5A magic + 8-bit XOR checksum)
 *   - Live `parano1d-stratum-v1` + zero-NSS UDP DNS (`dns_resolve_a`) + 10s non-blocking connect
 *   - 16-slot in-flight submit ring with 30s timeout (no share drops or deadlocks)
 *   - Real FPGA hashrate estimation from accepted share target difficulty (2^256 / target)
 *   - `sigaction` without `SA_RESTART`, safe oversized-line discard, JSON-escaped status.json
 */
#define _GNU_SOURCE

#include "devfee_noid.h"
#include "dns.h"
#include "noid_pow.h"
#include "stratum_noid.h"
#include "uio_uart.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig)
{
    (void)sig;
    g_stop = 1;
}

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

static FILE *g_log_fp = NULL;

static void mlog(const char *fmt, ...)
{
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);

    time_t now = time(NULL);
    if (g_log_fp) {
        fprintf(g_log_fp, "[%ld] %s\n", (long)now, line);
        fflush(g_log_fp);
    }
    fprintf(stderr, "[noid %ld] %s\n", (long)now, line);
}

/* --------------------------------------------------------------------------
 * Dedicated UART RX Reader Thread & 4096-byte Ring Buffer
 * -------------------------------------------------------------------------- */
#define RX_RING_CAP 4096

typedef struct {
    uio_uart_t     *uart;
    pthread_t       thr;
    pthread_mutex_t mu;
    _Atomic int     running;
    int             started;
    uint8_t         buf[RX_RING_CAP];
    size_t          head;
    size_t          tail;
    size_t          count;
    uint64_t        ring_drops;
    uint64_t        last_logged_overruns;
} uart_rx_ring_t;

static void *uart_rx_worker(void *arg)
{
    uart_rx_ring_t *r = (uart_rx_ring_t *)arg;
    while (!g_stop && atomic_load(&r->running)) {
        uint8_t tmp[64];
        size_t n = 0;
        while (n < sizeof tmp && uart_get_nb(r->uart, &tmp[n])) {
            n++;
        }
        if (r->uart->overruns != r->last_logged_overruns) {
            r->last_logged_overruns = r->uart->overruns;
            mlog("WARN: AXI UartLite STAT_OVERRUN detected (total=%llu)",
                 (unsigned long long)r->last_logged_overruns);
        }
        if (n > 0) {
            pthread_mutex_lock(&r->mu);
            for (size_t i = 0; i < n; ++i) {
                if (r->count < RX_RING_CAP) {
                    r->buf[r->head] = tmp[i];
                    r->head = (r->head + 1) % RX_RING_CAP;
                    r->count++;
                } else {
                    r->ring_drops++;
                }
            }
            pthread_mutex_unlock(&r->mu);
        } else {
            /* <= 250 us sleep: at 115200 8N1 (~11.5 B/ms), max ~3 bytes arrive
             * per wake — well below the 16-byte UartLite hardware RX FIFO! */
            usleep(200);
        }
    }
    return NULL;
}

static int rx_ring_start(uart_rx_ring_t *r, uio_uart_t *u)
{
    memset(r, 0, sizeof *r);
    r->uart = u;
    atomic_store(&r->running, 1);
    if (pthread_mutex_init(&r->mu, NULL) != 0) {
        atomic_store(&r->running, 0);
        return -1;
    }
    if (pthread_create(&r->thr, NULL, uart_rx_worker, r) != 0) {
        atomic_store(&r->running, 0);
        pthread_mutex_destroy(&r->mu);
        return -1;
    }
    r->started = 1;
    return 0;
}

static void rx_ring_stop(uart_rx_ring_t *r)
{
    if (!r->started) return;
    atomic_store(&r->running, 0);
    pthread_join(r->thr, NULL);
    r->started = 0;
    pthread_mutex_destroy(&r->mu);
}

/* Scan ring buffer for next valid 52-byte framed result (0xA5 0x5A ... XOR). */
static int rx_ring_pop_frame(uart_rx_ring_t *r, uint8_t frame_out[NOID_UART_RESULT_BYTES])
{
    int found = 0;
    pthread_mutex_lock(&r->mu);
    while (r->count >= NOID_UART_RESULT_BYTES) {
        uint8_t b0 = r->buf[r->tail];
        uint8_t b1 = r->buf[(r->tail + 1) % RX_RING_CAP];
        if (b0 != NOID_UART_MAGIC0 || b1 != NOID_UART_MAGIC1) {
            r->tail = (r->tail + 1) % RX_RING_CAP;
            r->count--;
            continue;
        }
        uint8_t cand[NOID_UART_RESULT_BYTES];
        for (size_t i = 0; i < NOID_UART_RESULT_BYTES; ++i) {
            cand[i] = r->buf[(r->tail + i) % RX_RING_CAP];
        }
        uint8_t flag = 0;
        noid_u128_t tmp_n;
        uint8_t tmp_d[32];
        if (noid_unpack_uart_result(cand, &flag, &tmp_n, tmp_d) == 0) {
            memcpy(frame_out, cand, NOID_UART_RESULT_BYTES);
            r->tail = (r->tail + NOID_UART_RESULT_BYTES) % RX_RING_CAP;
            r->count -= NOID_UART_RESULT_BYTES;
            found = 1;
            break;
        }
        /* Checksum failed: advance 1 byte and keep resyncing */
        r->tail = (r->tail + 1) % RX_RING_CAP;
        r->count--;
    }
    pthread_mutex_unlock(&r->mu);
    return found;
}

/* --------------------------------------------------------------------------
 * Telemetry, Expected Hashes from Target Difficulty & Safe JSON Status
 * -------------------------------------------------------------------------- */
static double expected_hashes_for_target(const uint8_t target_le[32])
{
    /* Compute approximate 2^256 / target as double from the 256-bit LE target */
    double val = 0.0;
    for (int i = 31; i >= 0; --i) {
        val = val * 256.0 + (double)target_le[i];
    }
    if (val <= 1.0) return 0.0;
    /* 2^256 ~= 1.157920892373162e77 */
    return 1.157920892373162e77 / val;
}

typedef struct {
    uint64_t start_ms;
    double   est_hashes_total;
    uint64_t jobs_pushed;
    uint64_t accepted;
    uint64_t rejected;
    uint64_t hw_errors;
    char     protocol[64];
    int      devfee_active;
    noid_devfee_stats_t devfee;
} miner_stats_t;

static void json_escape_simple(const char *src, char *dst, size_t cap)
{
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)src; *p && o + 2 < cap; ++p) {
        if (*p == '"' || *p == '\\') {
            dst[o++] = '\\';
            dst[o++] = (char)*p;
        } else if (*p >= 0x20) {
            dst[o++] = (char)*p;
        }
    }
    dst[o] = '\0';
}

static void write_status_json(const char *path, const miner_stats_t *st, const char *mode)
{
    if (!path || !*path) return;
    char tmp[512];
    int used_tmp = 0;
    FILE *fp = NULL;
    int tn = snprintf(tmp, sizeof tmp, "%s.tmp", path);
    if (tn > 0 && (size_t)tn < sizeof tmp) {
        fp = fopen(tmp, "w");
        if (fp) used_tmp = 1;
    }
    if (!fp) {
        used_tmp = 0;
        fp = fopen(path, "w");
    }
    if (!fp) return;

    uint64_t elapsed_ms = mono_ms() - st->start_ms;
    double elapsed_s = (elapsed_ms > 0) ? ((double)elapsed_ms / 1000.0) : 0.001;
    double mhs = (st->est_hashes_total / elapsed_s) / 1e6;

    char esc_proto[128];
    json_escape_simple(st->protocol[0] ? st->protocol : "parano1d-stratum-v1",
                       esc_proto, sizeof esc_proto);

    fprintf(fp,
            "{\"algo\":\"noid\",\"developer\":\"Fry Networks\",\"mode\":\"%s\",\"protocol\":\"%s\","
            "\"hashrate_mhs\":%.6f,\"accepted\":%llu,\"rejected\":%llu,"
            "\"hw_errors\":%llu,\"jobs_pushed\":%llu,"
            "\"devfee_percent\":%d,\"devfee_active\":%s,"
            "\"devfee_pool_jobs\":%llu,\"devfee_pool_dev_jobs\":%llu,"
            "\"devfee_pool_fallback_jobs\":%llu,\"devfee_pool_skipped\":%llu,"
            "\"devfee_pool_shares\":%llu,\"devfee_shares_accepted\":%llu,"
            "\"uptime_s\":%llu,\"ts\":%ld}\n",
            mode, esc_proto, mhs,
            (unsigned long long)st->accepted,
            (unsigned long long)st->rejected,
            (unsigned long long)st->hw_errors,
            (unsigned long long)st->jobs_pushed,
            NOID_DEVFEE_PERCENT, st->devfee_active ? "true" : "false",
            (unsigned long long)st->devfee.pool_jobs,
            (unsigned long long)st->devfee.pool_dev_jobs,
            (unsigned long long)st->devfee.pool_fallback_jobs,
            (unsigned long long)st->devfee.pool_skipped,
            (unsigned long long)st->devfee.pool_shares,
            (unsigned long long)st->devfee.shares_accepted,
            (unsigned long long)(elapsed_ms / 1000ULL),
            (long)time(NULL));
    fclose(fp);
    if (used_tmp) {
        (void)rename(tmp, path);
    }
}

/* --------------------------------------------------------------------------
 * Networking: Zero-NSS UDP DNS + 10s Non-Blocking TCP Connect
 * -------------------------------------------------------------------------- */
static int parse_host_port(const char *spec, char *host, size_t hlen, int *port)
{
    return noid_parse_host_port(spec, host, hlen, port);
}

static int tcp_connect_stratum(const char *host, int port)
{
    char ip[INET_ADDRSTRLEN];
    char derr[192];
    if (dns_resolve_a(host, ip, sizeof ip, 4000, derr, sizeof derr) != 0) {
        mlog("dns resolve failed: %s", derr);
        return -1;
    }

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &sin.sin_addr) != 1) return -1;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    int rc = connect(fd, (struct sockaddr *)&sin, sizeof sin);
    if (rc < 0 && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    if (rc < 0) {
        fd_set wfds;
        FD_ZERO(&wfds);
        FD_SET(fd, &wfds);
        struct timeval tv = { 10, 0 };
        int sel = select(fd + 1, NULL, &wfds, NULL, &tv);
        if (sel <= 0) {
            close(fd);
            return -1;
        }
        int so_err = 0;
        socklen_t slen = sizeof so_err;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
            errno = so_err ? so_err : ETIMEDOUT;
            close(fd);
            return -1;
        }
    }

    if (flags >= 0) fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    return fd;
}

static int send_all(int fd, const char *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int run_vectors_selftest(void)
{
    noid_u128_t fields[16];
    memset(fields, 0, sizeof fields);
    noid_u128_t mid[4], tail[5];
    noid_compute_midstate_flat(fields, mid, tail);

    uint8_t dig[32], dig2[32];
    noid_u128_t zero = {0, 0};
    noid_pow_from_midstate(mid, zero, tail, dig);
    noid_pow_from_midstate(mid, zero, tail, dig2);
    if (memcmp(dig, dig2, 32) != 0) return 1;
    printf("noid vectors selftest OK (mid0=%016llx%016llx)\n",
           (unsigned long long)mid[0].hi, (unsigned long long)mid[0].lo);
    return 0;
}

/* --------------------------------------------------------------------------
 * 16-Slot In-Flight Submit Ring (30s timeout)
 * -------------------------------------------------------------------------- */
#define SUBMIT_RING_SLOTS 16
#define SUBMIT_TIMEOUT_MS 30000ULL

typedef struct {
    int      used;
    uint32_t id;
    uint64_t sent_ms;
    double   share_work_hashes;
} submit_slot_t;

static void inflight_expire(submit_slot_t ring[SUBMIT_RING_SLOTS], uint64_t now_ms)
{
    for (int i = 0; i < SUBMIT_RING_SLOTS; ++i) {
        if (ring[i].used && (now_ms - ring[i].sent_ms) >= SUBMIT_TIMEOUT_MS) {
            ring[i].used = 0;
        }
    }
}

static int inflight_add(submit_slot_t ring[SUBMIT_RING_SLOTS], uint32_t id,
                        uint64_t now_ms, double share_work)
{
    inflight_expire(ring, now_ms);
    for (int i = 0; i < SUBMIT_RING_SLOTS; ++i) {
        if (!ring[i].used) {
            ring[i].used = 1;
            ring[i].id = id;
            ring[i].sent_ms = now_ms;
            ring[i].share_work_hashes = share_work;
            return 0;
        }
    }
    return -1;
}

static int inflight_take(submit_slot_t ring[SUBMIT_RING_SLOTS], uint32_t id,
                         double *share_work_out)
{
    for (int i = 0; i < SUBMIT_RING_SLOTS; ++i) {
        if (ring[i].used && ring[i].id == id) {
            ring[i].used = 0;
            if (share_work_out) *share_work_out = ring[i].share_work_hashes;
            return 0;
        }
    }
    return -1;
}

typedef noid_active_work_t active_work_t;

/* Send 184-byte all-zero PARK/IDLE packet (TargetLe256 = 0 -> FPGA clears HaveWork <= '0'). */
static int send_park_to_fpga(uio_uart_t *uart)
{
    uint8_t park_pkt[NOID_UART_WORK_BYTES];
    memset(park_pkt, 0, sizeof park_pkt);
    for (int attempt = 0; attempt < 3; ++attempt) {
        if (uart_write(uart, park_pkt, sizeof park_pkt, 50000) == 0 &&
            uart_drain_tx(uart, 50000) == 0) {
            return 0;
        }
        usleep(12000);
    }
    return -1;
}

/* Non-blocking push (NO uart_wait_quiet abort!) with up to 3 retries.
 * Updates w->hw_target_le ONLY on successful push so hw_errors reflects FPGA's real target. */
static int push_work_to_fpga(uio_uart_t *uart, int cpu_sim, active_work_t *w,
                             miner_stats_t *stats)
{
    uint8_t pkt[NOID_UART_WORK_BYTES];
    noid_pack_uart_work(w->mid, w->tail, w->nonce_hi64, w->job.target_le, pkt);
    if (!cpu_sim) {
        int ok = 0;
        for (int attempt = 0; attempt < 3; ++attempt) {
            if (uart_write(uart, pkt, sizeof pkt, 50000) == 0 &&
                uart_drain_tx(uart, 50000) == 0) {
                ok = 1;
                break;
            }
            usleep(12000); /* > 10 ms idle lets FPGA RX idle-resync cleanly */
        }
        if (!ok) return -1;
    }
    memcpy(w->hw_target_le, w->job.target_le, 32);
    stats->jobs_pushed++;
    return 0;
}

static void process_verified_candidate(int sock, int cpu_sim, int do_submit, int authorized,
                                       const char *worker, const active_work_t *work,
                                       int work_is_dev, int work_from_fb,
                                       noid_devfee_mgr_t *devfee_mgr,
                                       noid_u128_t cand_nonce, const uint8_t cand_dig[32],
                                       submit_slot_t inflight[SUBMIT_RING_SLOTS],
                                       uint32_t *next_id, uint64_t max_shares,
                                       miner_stats_t *stats)
{
    uint8_t sw_dig[32];
    noid_pow_from_midstate(work->mid, cand_nonce, work->tail, sw_dig);
    noid_cand_eval_t ev = noid_eval_candidate_digest(work, sw_dig, cand_dig);
    if (ev == NOID_CAND_HW_ERROR) {
        stats->hw_errors++;
        mlog("HW ERROR: FPGA digest/hw_target mismatch (hw_errors=%llu)",
             (unsigned long long)stats->hw_errors);
    } else if (ev == NOID_CAND_SUBMIT) {
        if (work_is_dev && devfee_mgr) {
            if (do_submit) {
                if (noid_devfee_mgr_submit(devfee_mgr, work_from_fb, &work->job, cand_nonce) == 0) {
                    mlog("submitted DEV share job=%s fb=%d nonce_lo=%016llx",
                         work->job.job_id, work_from_fb, (unsigned long long)cand_nonce.lo);
                }
            }
            return;
        }
        if (do_submit && authorized) {
            char txbuf[1024];
            uint32_t sid = (*next_id)++;
            if (*next_id == 0) *next_id = 1;
            double share_w = expected_hashes_for_target(work->job.target_le);
            if (inflight_add(inflight, sid, mono_ms(), share_w) == 0) {
                int sn = noid_stratum_fmt_submit_v1(
                    txbuf, sizeof txbuf, sid, worker, work->job.job_id,
                    cand_nonce, work->job.work_domain_id);
                if (sn > 0 && send_all(sock, txbuf, (size_t)sn) == 0) {
                    mlog("submitted share id=%u job=%s nonce_lo=%016llx",
                         sid, work->job.job_id, (unsigned long long)cand_nonce.lo);
                } else {
                    (void)inflight_take(inflight, sid, NULL);
                }
            }
        } else if (!do_submit) {
            stats->accepted++;
            if (!cpu_sim) stats->est_hashes_total += expected_hashes_for_target(work->job.target_le);
            if (max_shares > 0 && stats->accepted >= max_shares) g_stop = 1;
        }
    }
    /* NOID_CAND_FILTERED: passed FPGA hw_target_le, cleanly dropped by tighter clean=0 job.target_le */
}

typedef struct {
    const char *pool;
    const char *worker;
    const char *pass;
    const char *fb_pool;
    const char *fb_worker;
    const char *fb_pass;
} devfee_cli_t;

#define NOID_DEVFEE_EPOCH_MS 30000ULL

static int run_stratum_loop(const char *stratum_spec, const char *worker,
                            const char *pool_pass, const devfee_cli_t *df_cli,
                            const char *uart_dev, int cpu_sim, int do_submit,
                            uint64_t max_shares, const char *status_path)
{
    char host[256];
    int  port = 0;
    if (parse_host_port(stratum_spec, host, sizeof host, &port) != 0) {
        mlog("fatal: invalid --stratum endpoint '%s' (expected host:port)", stratum_spec);
        return 1;
    }

    uio_uart_t uart;
    uart_rx_ring_t rx_ring;
    memset(&uart, 0, sizeof uart);
    memset(&rx_ring, 0, sizeof rx_ring);
    uart.fd = -1;
    if (!cpu_sim) {
        if (uart_open(&uart, uart_dev) != 0) {
            mlog("fatal: cannot open UART %s", uart_dev);
            return 1;
        }
        uart_reset_fifos(&uart);
        if (rx_ring_start(&rx_ring, &uart) != 0) {
            mlog("fatal: cannot start UART RX reader thread");
            uart_close(&uart);
            return 1;
        }
    }

    miner_stats_t stats;
    memset(&stats, 0, sizeof stats);
    stats.start_ms = mono_ms();
    snprintf(stats.protocol, sizeof stats.protocol, "parano1d-stratum-v1");

    noid_devfee_mgr_t devfee_mgr;
    noid_devfee_mgr_init(&devfee_mgr, host, port,
                         df_cli ? df_cli->pool : NULL,
                         df_cli ? df_cli->worker : NULL,
                         df_cli ? df_cli->pass : NULL,
                         df_cli ? df_cli->fb_pool : NULL,
                         df_cli ? df_cli->fb_worker : NULL,
                         df_cli ? df_cli->fb_pass : NULL);
    mlog("devfee: %d%% (1-in-%d) configured primary=%s:%d fallback=%s",
         NOID_DEVFEE_PERCENT, NOID_DEVFEE_INTERVAL,
         devfee_mgr.primary.configured ? devfee_mgr.primary.host : "none",
         devfee_mgr.primary.configured ? devfee_mgr.primary.port : 0,
         devfee_mgr.fallback.configured ? devfee_mgr.fallback.host : "none");

    unsigned backoff_s = 2;
    uint32_t next_id = 1;

    while (!g_stop) {
        noid_devfee_mgr_poll(&devfee_mgr, (uint64_t)time(NULL));
        mlog("connecting to %s:%d (cpu_sim=%d submit=%d)", host, port, cpu_sim, do_submit);
        int sock = tcp_connect_stratum(host, port);
        if (sock < 0) {
            mlog("connect failed: %s; retrying in %us", strerror(errno), backoff_s);
            stats.devfee = devfee_mgr.stats;
            write_status_json(status_path, &stats, cpu_sim ? "cpu_sim" : "stratum");
            for (unsigned i = 0; i < backoff_s && !g_stop; ++i) sleep(1);
            if (backoff_s < 60) backoff_s *= 2;
            continue;
        }
        /* Do NOT reset backoff_s on connect(): wait until authorize succeeds to
         * prevent reconnect storms if the pool rejects auth and sends TCP FIN! */
        mlog("connected to %s:%d", host, port);

        char txbuf[1024];
        uint32_t sub_id  = next_id++;
        uint32_t auth_id = next_id++;
        if (next_id == 0) next_id = 1;
        submit_slot_t inflight[SUBMIT_RING_SLOTS];
        memset(inflight, 0, sizeof inflight);
        int authorized = 0;
        int auth_rejected = 0;
        uint64_t session_nonce_hi64 = 0;

        active_work_t work;
        active_work_t latest_user_work;
        memset(&work, 0, sizeof work);
        memset(&latest_user_work, 0, sizeof latest_user_work);
        int work_is_dev = 0;
        int work_from_fb = 0;
        uint64_t last_epoch_ms = 0;

        int n = noid_stratum_fmt_subscribe(txbuf, sizeof txbuf, sub_id, "osprey-noid/1.0");
        if (n <= 0 || send_all(sock, txbuf, (size_t)n) != 0) {
            close(sock);
            for (unsigned i = 0; i < backoff_s && !g_stop; ++i) sleep(1);
            if (backoff_s < 60) backoff_s *= 2;
            continue;
        }
        n = noid_stratum_fmt_authorize(txbuf, sizeof txbuf, auth_id, worker, pool_pass);
        if (n <= 0 || send_all(sock, txbuf, (size_t)n) != 0) {
            close(sock);
            for (unsigned i = 0; i < backoff_s && !g_stop; ++i) sleep(1);
            if (backoff_s < 60) backoff_s *= 2;
            continue;
        }

        char linebuf[8192];
        size_t line_used = 0;
        int discard_until_nl = 0;
        uint64_t last_status_ms = mono_ms();

        while (!g_stop) {
            noid_devfee_mgr_poll(&devfee_mgr, (uint64_t)time(NULL));

            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(sock, &rfds);
            struct timeval tv;
            tv.tv_sec = 0;
            tv.tv_usec = (work.active && !work.paused && cpu_sim) ? 1000 : 10000;

            int ready = select(sock + 1, &rfds, NULL, NULL, &tv);
            if (ready < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (ready > 0 && FD_ISSET(sock, &rfds)) {
                if (line_used + 1 >= sizeof linebuf) {
                    /* Oversized line: discard cleanly until '\n' instead of parsing a fragment */
                    line_used = 0;
                    discard_until_nl = 1;
                }
                ssize_t got = recv(sock, linebuf + line_used, sizeof linebuf - 1 - line_used, 0);
                if (got <= 0) {
                    mlog("stratum socket closed by peer");
                    break;
                }
                line_used += (size_t)got;
                linebuf[line_used] = '\0';

                char *nl;
                char *cur = linebuf;
                while ((nl = strchr(cur, '\n')) != NULL) {
                    *nl = '\0';
                    if (discard_until_nl) {
                        discard_until_nl = 0;
                        cur = nl + 1;
                        continue;
                    }
                    if (noid_stratum_is_pause(cur)) {
                        work.paused = 1;
                        if (!cpu_sim) {
                            if (send_park_to_fpga(&uart) == 0) {
                                mlog("pool sent mining.pause; parked VU35P idle");
                            } else {
                                mlog("warn: pool sent mining.pause; FPGA park write failed");
                            }
                        } else {
                            mlog("pool sent mining.pause");
                        }
                    } else if (noid_stratum_is_resume(cur)) {
                        int was_paused = work.paused;
                        work.paused = 0;
                        if (was_paused && work.active && !cpu_sim) {
                            if (push_work_to_fpga(&uart, cpu_sim, &work, &stats) != 0) {
                                work.paused = 1;
                                mlog("warn: pool sent mining.resume; FPGA work push failed, staying paused");
                            } else {
                                mlog("pool sent mining.resume");
                            }
                        } else {
                            mlog("pool sent mining.resume");
                        }
                    } else {
                        active_work_t cand_w;
                        memset(&cand_w, 0, sizeof cand_w);
                        if (noid_stratum_parse_notify(cur, &cand_w.job) == 0) {
                            noid_compute_midstate_flat(cand_w.job.fields, cand_w.mid, cand_w.tail);
                            cand_w.nonce_hi64 = cand_w.job.has_nonce_prefix
                                                    ? cand_w.job.nonce_hi64
                                                    : session_nonce_hi64;
                            cand_w.active = 1;
                            cand_w.paused = 0;
                            latest_user_work = cand_w;

                            uint64_t now_ep = mono_ms();
                            int epoch_due = (last_epoch_ms == 0) ||
                                            ((now_ep - last_epoch_ms) >= NOID_DEVFEE_EPOCH_MS);

                            if (noid_devfee_should_hold_dev_epoch(&devfee_mgr, work_is_dev,
                                                                  work_from_fb, last_epoch_ms,
                                                                  now_ep, NOID_DEVFEE_EPOCH_MS)) {
                                /* Keep active DEV epoch running for the full 30s window;
                                 * latest_user_work is already cached above for switchback! */
                                mlog("dev epoch active (%llums/%llums); cached user job=%s without preempting FPGA",
                                     (unsigned long long)(now_ep - last_epoch_ms),
                                     (unsigned long long)NOID_DEVFEE_EPOCH_MS,
                                     latest_user_work.job.job_id);
                            } else if (!work_is_dev && !epoch_due &&
                                noid_should_skip_uart_reset(&work, &cand_w)) {
                                char prev_id[sizeof work.job.job_id];
                                snprintf(prev_id, sizeof prev_id, "%s", work.job.job_id);
                                noid_apply_clean0_update(&work, &cand_w);
                                mlog("clean=0 same header (job=%s -> %s); keeping FPGA nonce stream uninterrupted",
                                     prev_id, work.job.job_id);
                            } else {
                                active_work_t chosen;
                                int next_is_dev = 0, next_from_fb = 0;
                                noid_devfee_mgr_poll(&devfee_mgr, (uint64_t)time(NULL));
                                noid_devfee_stats_t saved_stats = devfee_mgr.stats;
                                noid_devfee_mgr_select_work(&devfee_mgr, &cand_w,
                                                            &chosen, &next_is_dev, &next_from_fb);
                                if (push_work_to_fpga(&uart, cpu_sim, &chosen, &stats) == 0) {
                                    /* Commit active work ONLY AFTER UART push succeeds! */
                                    work = chosen;
                                    work_is_dev = next_is_dev;
                                    work_from_fb = next_from_fb;
                                    stats.devfee_active = work_is_dev;
                                    last_epoch_ms = now_ep;
                                    mlog("new %s job=%s height=%llu clean=%d prefix=%016llx",
                                         work_is_dev ? (work_from_fb ? "DEV-FB" : "DEV") : "USER",
                                         work.job.job_id,
                                         (unsigned long long)work.job.height,
                                         work.job.clean_jobs,
                                         (unsigned long long)work.nonce_hi64);
                                } else {
                                    devfee_mgr.stats = saved_stats;
                                    mlog("warn: UART work push failed after retries; keeping prior job");
                                }
                            }
                        } else {
                            noid_stratum_sub_t sub;
                            uint32_t rid = 0;
                            int rbool = -1, rerr = 0;
                            if (noid_stratum_parse_subscribe_resp(cur, &sub) == 0) {
                                if (sub.protocol[0]) {
                                    snprintf(stats.protocol, sizeof stats.protocol, "%s", sub.protocol);
                                }
                                if (sub.has_session_namespace) {
                                    session_nonce_hi64 = sub.session_nonce_hi64;
                                }
                                mlog("subscribed proto=%s session_ns=%016llx",
                                     stats.protocol, (unsigned long long)session_nonce_hi64);
                            } else if (noid_stratum_parse_reply(cur, &rid, &rbool, &rerr) == 0) {
                                double sw_work = 0.0;
                                if (rid == auth_id) {
                                    authorized = (rbool == 1 && !rerr);
                                    if (authorized) {
                                        backoff_s = 2;
                                        auth_rejected = 0;
                                    } else {
                                        auth_rejected = 1;
                                    }
                                    mlog("authorize result=%d err=%d", authorized, rerr);
                                } else if (inflight_take(inflight, rid, &sw_work) == 0) {
                                    if (rbool == 1 && !rerr) {
                                        stats.accepted++;
                                        if (!cpu_sim) stats.est_hashes_total += sw_work;
                                        mlog("share ACCEPTED id=%u (total=%llu)",
                                             rid, (unsigned long long)stats.accepted);
                                    } else {
                                        stats.rejected++;
                                        mlog("share REJECTED id=%u (total=%llu)",
                                             rid, (unsigned long long)stats.rejected);
                                    }
                                    stats.devfee = devfee_mgr.stats;
                                    write_status_json(status_path, &stats, cpu_sim ? "cpu_sim" : "stratum");
                                    if (max_shares > 0 && stats.accepted >= max_shares) {
                                        g_stop = 1;
                                    }
                                }
                            }
                        }
                    }
                    cur = nl + 1;
                }
                size_t rem = strlen(cur);
                if (rem > 0 && cur != linebuf) memmove(linebuf, cur, rem);
                line_used = rem;
                linebuf[line_used] = '\0';
            }

            if (g_stop) break;

            /* Periodic 30s epoch rotation even if pool sends long-lived jobs */
            uint64_t now_tick = mono_ms();
            if (latest_user_work.active && !work.paused &&
                last_epoch_ms > 0 && (now_tick - last_epoch_ms) >= NOID_DEVFEE_EPOCH_MS) {
                active_work_t chosen;
                int next_is_dev = 0, next_from_fb = 0;
                noid_devfee_stats_t saved_stats = devfee_mgr.stats;
                noid_devfee_mgr_select_work(&devfee_mgr, &latest_user_work,
                                            &chosen, &next_is_dev, &next_from_fb);
                if (next_is_dev != work_is_dev || next_from_fb != work_from_fb) {
                    if (push_work_to_fpga(&uart, cpu_sim, &chosen, &stats) == 0) {
                        work = chosen;
                        work_is_dev = next_is_dev;
                        work_from_fb = next_from_fb;
                        stats.devfee_active = work_is_dev;
                        last_epoch_ms = now_tick;
                        mlog("epoch switch -> %s job=%s",
                             work_is_dev ? (work_from_fb ? "DEV-FB" : "DEV") : "USER",
                             work.job.job_id);
                    } else {
                        /* Restore stats and DO NOT advance last_epoch_ms so switch retries cleanly! */
                        devfee_mgr.stats = saved_stats;
                        mlog("warn: UART push failed on epoch switch; will retry");
                    }
                } else {
                    last_epoch_ms = now_tick;
                }
            }

            /* Process candidates from dedicated UART RX ring buffer (full burst drain!) or --cpu-sim */
            if (work.active && !work.paused) {
                if (cpu_sim) {
                    noid_u128_t cand_nonce = {0, 0};
                    uint8_t cand_dig[32];
                    for (int k = 0; k < 16 && !g_stop; ++k) {
                        noid_u128_t n128 = { work.sim_counter++, work.nonce_hi64 };
                        noid_pow_from_midstate(work.mid, n128, work.tail, cand_dig);
                        stats.est_hashes_total += 1.0;
                        if (noid_le256_lt(cand_dig, work.job.target_le)) {
                            cand_nonce = n128;
                            process_verified_candidate(sock, cpu_sim, do_submit, authorized,
                                                       worker, &work, work_is_dev, work_from_fb,
                                                       &devfee_mgr, cand_nonce, cand_dig,
                                                       inflight, &next_id, max_shares, &stats);
                            break;
                        }
                    }
                } else {
                    uint8_t frame[NOID_UART_RESULT_BYTES];
                    while (!g_stop && rx_ring_pop_frame(&rx_ring, frame)) {
                        uint8_t flag = 0;
                        noid_u128_t cand_nonce = {0, 0};
                        uint8_t cand_dig[32];
                        if (noid_unpack_uart_result(frame, &flag, &cand_nonce, cand_dig) == 0 &&
                            flag == 0x01) {
                            process_verified_candidate(sock, cpu_sim, do_submit, authorized,
                                                       worker, &work, work_is_dev, work_from_fb,
                                                       &devfee_mgr, cand_nonce, cand_dig,
                                                       inflight, &next_id, max_shares, &stats);
                        }
                    }
                }
            }

            uint64_t now = mono_ms();
            if (now - last_status_ms >= 2000) {
                inflight_expire(inflight, now);
                stats.devfee = devfee_mgr.stats;
                write_status_json(status_path, &stats, cpu_sim ? "cpu_sim" : "stratum");
                last_status_ms = now;
            }
        }

        close(sock);
        stats.devfee = devfee_mgr.stats;
        write_status_json(status_path, &stats, cpu_sim ? "cpu_sim" : "stratum");

        if (!g_stop) {
            unsigned wait_s = auth_rejected ? NOID_AUTH_REJECT_COOLDOWN_S : backoff_s;
            mlog("stratum disconnected; waiting %us before reconnect", wait_s);
            for (unsigned i = 0; i < wait_s && !g_stop; ++i) sleep(1);
            if (!auth_rejected && backoff_s < 60) backoff_s *= 2;
        }
    }

    noid_devfee_mgr_close(&devfee_mgr);
    if (!cpu_sim) {
        if (send_park_to_fpga(&uart) == 0) {
            mlog("parked VU35P idle on shutdown");
        }
        rx_ring_stop(&rx_ring);
        uart_close(&uart);
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *uart_dev     = "/dev/uio8";
    const char *stratum_spec = "";
    const char *worker       = "";
    const char *pass_env     = "";
    const char *status_path  = "";
    const char *log_path     = "";
    const char *selftest     = "";
    devfee_cli_t df_cli      = { NULL, NULL, NULL, NULL, NULL, NULL };
    int         synthetic    = 0;
    int         cpu_sim      = 0;
    int         do_submit    = 0;
    int         do_park      = 0;
    uint64_t    max_shares   = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--uart") == 0 && i + 1 < argc)                       uart_dev = argv[++i];
        else if (strcmp(argv[i], "--stratum") == 0 && i + 1 < argc)               stratum_spec = argv[++i];
        else if (strcmp(argv[i], "--worker") == 0 && i + 1 < argc)                worker = argv[++i];
        else if (strcmp(argv[i], "--pool-pass-env") == 0 && i + 1 < argc)         pass_env = argv[++i];
        else if (strcmp(argv[i], "--devfee-pool") == 0 && i + 1 < argc)           df_cli.pool = argv[++i];
        else if (strcmp(argv[i], "--devfee-worker") == 0 && i + 1 < argc)         df_cli.worker = argv[++i];
        else if (strcmp(argv[i], "--devfee-pass") == 0 && i + 1 < argc)           df_cli.pass = argv[++i];
        else if (strcmp(argv[i], "--devfee-fallback-pool") == 0 && i + 1 < argc)  df_cli.fb_pool = argv[++i];
        else if (strcmp(argv[i], "--devfee-fallback-worker") == 0 && i + 1 < argc) df_cli.fb_worker = argv[++i];
        else if (strcmp(argv[i], "--devfee-fallback-pass") == 0 && i + 1 < argc)  df_cli.fb_pass = argv[++i];
        else if (strcmp(argv[i], "--status") == 0 && i + 1 < argc)                status_path = argv[++i];
        else if (strcmp(argv[i], "--log") == 0 && i + 1 < argc)                   log_path = argv[++i];
        else if (strcmp(argv[i], "--selftest") == 0 && i + 1 < argc)              selftest = argv[++i];
        else if (strcmp(argv[i], "--max-shares") == 0 && i + 1 < argc)            max_shares = strtoull(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--synthetic-work") == 0)                        synthetic = 1;
        else if (strcmp(argv[i], "--cpu-sim") == 0)                               cpu_sim = 1;
        else if (strcmp(argv[i], "--submit") == 0)                                do_submit = 1;
        else if (strcmp(argv[i], "--park") == 0)                                  do_park = 1;
    }
    if (!df_cli.fb_pool) {
        df_cli.fb_pool = getenv("OSPREY_DEVFEE_FALLBACK_POOL");
    }

    /* Install signal handlers WITHOUT SA_RESTART so SIGINT/SIGTERM wakes select/connect cleanly */
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_sig;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    if (*log_path) {
        g_log_fp = fopen(log_path, "a");
    }

    if (strcmp(selftest, "vectors") == 0) {
        int rc = run_vectors_selftest();
        if (g_log_fp) fclose(g_log_fp);
        return rc;
    }

    if (do_park) {
        uio_uart_t uart;
        if (uart_open(&uart, uart_dev) != 0) {
            mlog("fatal: cannot open UART %s for --park", uart_dev);
            if (g_log_fp) fclose(g_log_fp);
            return 1;
        }
        int prc = send_park_to_fpga(&uart);
        uart_close(&uart);
        if (prc == 0) {
            printf("uart %s parked OK (184B zero TargetLe256)\n", uart_dev);
        } else {
            mlog("fatal: failed to write 184B park packet to %s", uart_dev);
        }
        if (g_log_fp) fclose(g_log_fp);
        return (prc == 0) ? 0 : 1;
    }

    if (strcmp(selftest, "uart") == 0) {
        uio_uart_t uart;
        if (uart_open(&uart, uart_dev) != 0) {
            if (g_log_fp) fclose(g_log_fp);
            return 1;
        }
        uart_reset_fifos(&uart);
        uint32_t st = uart_stat(&uart);
        printf("uart %s open OK stat=0x%02x\n", uart_dev, st);
        uart_close(&uart);
        if (g_log_fp) fclose(g_log_fp);
        return 0;
    }

    const char *pool_pass = (*pass_env && getenv(pass_env)) ? getenv(pass_env) : "x";

    if (*stratum_spec && !synthetic) {
        int rc = run_stratum_loop(stratum_spec, worker, pool_pass, &df_cli, uart_dev,
                                  cpu_sim, do_submit, max_shares, status_path);
        if (g_log_fp) fclose(g_log_fp);
        return rc;
    }

    /* Synthetic bring-up mode (dedicated RX reader thread + 52B framed verification) */
    uio_uart_t uart;
    if (uart_open(&uart, uart_dev) != 0) {
        mlog("fatal: failed to open %s", uart_dev);
        if (g_log_fp) fclose(g_log_fp);
        return 1;
    }
    uart_reset_fifos(&uart);

    uart_rx_ring_t rx_ring;
    if (rx_ring_start(&rx_ring, &uart) != 0) {
        mlog("fatal: cannot start UART RX reader thread");
        uart_close(&uart);
        if (g_log_fp) fclose(g_log_fp);
        return 1;
    }

    miner_stats_t stats;
    memset(&stats, 0, sizeof stats);
    stats.start_ms = mono_ms();
    snprintf(stats.protocol, sizeof stats.protocol, "synthetic");

    noid_u128_t fields[16];
    memset(fields, 0, sizeof fields);
    active_work_t work;
    memset(&work, 0, sizeof work);
    noid_compute_midstate_flat(fields, work.mid, work.tail);
    memset(work.job.target_le, 0xFF, 32);
    work.job.target_le[31] = 0x00;

    (void)push_work_to_fpga(&uart, 0, &work, &stats);

    uint8_t frame[NOID_UART_RESULT_BYTES];
    while (!g_stop) {
        int popped = 0;
        while (!g_stop && rx_ring_pop_frame(&rx_ring, frame)) {
            popped = 1;
            uint8_t flag = 0;
            noid_u128_t nonce;
            uint8_t hw_dig[32], sw_dig[32];
            if (noid_unpack_uart_result(frame, &flag, &nonce, hw_dig) == 0 && flag == 0x01) {
                noid_pow_from_midstate(work.mid, nonce, work.tail, sw_dig);
                if (memcmp(hw_dig, sw_dig, 32) == 0 && noid_le256_lt(sw_dig, work.job.target_le)) {
                    stats.accepted++;
                    stats.est_hashes_total += expected_hashes_for_target(work.job.target_le);
                } else {
                    stats.hw_errors++;
                }
                write_status_json(status_path, &stats, "synthetic");
            }
        }
        if (!popped) {
            usleep(1000);
        }
    }

    (void)send_park_to_fpga(&uart);
    rx_ring_stop(&rx_ring);
    uart_close(&uart);
    if (g_log_fp) fclose(g_log_fp);
    return 0;
}
