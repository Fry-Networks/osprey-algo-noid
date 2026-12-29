/* RED -> GREEN Verification Suite for Osprey NOID 10% Dev Fee & Neon Audit Fixes.
 *
 * Covers:
 *   1. Neon Audit Defect #1: strict host:port parsing (1..65535, rejects trailing junk)
 *   2. Neon Audit Defect #3: fail-closed JSON string truncation & escape decoding
 *   3. Verified Fry Networks NOID payout address & 10% (1-in-10) cadence constants
 *   4. Config 1 (Address-based NOID Stratum): 2/20 dev epochs, share accepted, 0 skipped
 *   5. Config 2 (Account-based pool + lazy fallback dev pool): dormant until reject,
 *      activates lazily, 2/20 fallback dev epochs, share accepted, 0 primary storm (60s)
 *   6. Config 3 (Account-based pool + unavailable fallback): 20/20 user uninterrupted,
 *      2/20 devfee_pool_skipped, 0 reconnect storm on primary & fallback (60s)
 *   7. Config 4 (Explicit --devfee-pool / --devfee-worker / --devfee-pass override)
 *   8. Config 5 (Dev pool drop & reconnect recovery across 20 epochs)
 */
#define _POSIX_C_SOURCE 200809L

#include "devfee_noid.h"
#include "noid_pow.h"
#include "stratum_noid.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int g_pass;
static int g_fail;

static void ok(const char *what)
{
    printf("  ok   %s\n", what);
    g_pass++;
}

static void fail(const char *what, const char *why)
{
    printf("  FAIL %s: %s\n", what, why);
    g_fail++;
}

static void sleep_ms(unsigned ms)
{
    struct timespec ts = { (time_t)(ms / 1000), (long)((ms % 1000) * 1000000L) };
    nanosleep(&ts, NULL);
}

static int loop_listen(int *out_port)
{
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return -1;
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(lfd, (struct sockaddr *)&sa, sizeof sa) != 0) { close(lfd); return -1; }
    socklen_t l = sizeof sa;
    if (getsockname(lfd, (struct sockaddr *)&sa, &l) != 0) { close(lfd); return -1; }
    *out_port = ntohs(sa.sin_port);
    if (listen(lfd, 8) != 0) { close(lfd); return -1; }
    return lfd;
}

static int loop_accept(int lfd, unsigned wait_ms)
{
    fd_set r;
    FD_ZERO(&r);
    FD_SET(lfd, &r);
    struct timeval tv = { (time_t)(wait_ms / 1000), (long)((wait_ms % 1000) * 1000) };
    if (select(lfd + 1, &r, NULL, NULL, &tv) <= 0) return -1;
    return accept(lfd, NULL, NULL);
}

static ssize_t loop_recv(int cfd, char *buf, size_t sz, unsigned wait_ms)
{
    fd_set r;
    FD_ZERO(&r);
    FD_SET(cfd, &r);
    struct timeval tv = { (time_t)(wait_ms / 1000), (long)((wait_ms % 1000) * 1000) };
    if (select(cfd + 1, &r, NULL, NULL, &tv) <= 0) { buf[0] = '\0'; return 0; }
    ssize_t n = recv(cfd, buf, sz - 1, 0);
    if (n < 0) n = 0;
    buf[n] = '\0';
    return n;
}

static void send_str(int fd, const char *s)
{
    size_t len = strlen(s), off = 0;
    while (off < len) {
        ssize_t n = send(fd, s + off, len - off, 0);
        if (n <= 0) break;
        off += (size_t)n;
    }
}

static void send_noid_sub(int fd, int id)
{
    char msg[256];
    snprintf(msg, sizeof msg,
             "{\"error\":null,\"id\":%d,\"result\":{\"nonce_bits\":64,"
             "\"protocol\":\"parano1d-stratum-v1\",\"session_namespace\":\"0xa9199bd6541d0000\"}}\n",
             id);
    send_str(fd, msg);
}

static void send_noid_auth(int fd, int id, int ok_val)
{
    char msg[192];
    if (ok_val)
        snprintf(msg, sizeof msg, "{\"id\":%d,\"result\":true,\"error\":null}\n", id);
    else
        snprintf(msg, sizeof msg, "{\"id\":%d,\"result\":false,\"error\":{\"code\":24,\"message\":\"unauthorized\"}}\n", id);
    send_str(fd, msg);
}

static void send_noid_notify(int fd, const char *job_id, unsigned tag)
{
    char fields_hex[513];
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 256; ++i) {
        uint8_t b = (uint8_t)((i + tag) & 0xffu);
        fields_hex[2 * i]     = hex[b >> 4];
        fields_hex[2 * i + 1] = hex[b & 0xf];
    }
    fields_hex[512] = '\0';

    char msg[1536];
    snprintf(msg, sizeof msg,
             "{\"id\":null,\"method\":\"mining.notify\",\"params\":[{\"job_id\":\"%s\","
             "\"pow_fields_hex\":\"%s\",\"nonce_prefix_hex\":\"0xa9199bd6541d0000\","
             "\"work_domain_id\":\"11111111111111111111111111111111111111111111111111111111111111%02x\","
             "\"share_target_hex\":\"0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00\","
             "\"height\":%u,\"clean\":true}]}\n",
             job_id, fields_hex, tag & 0xffu, 420000u + tag);
    send_str(fd, msg);
}

static noid_active_work_t make_user_work(unsigned tag)
{
    noid_active_work_t w;
    memset(&w, 0, sizeof w);
    w.active = 1;
    snprintf(w.job.job_id, sizeof w.job.job_id, "user_job_%u", tag);
    w.job.height = 420000u + tag;
    memset(w.job.target_le, 0xff, 32);
    w.job.target_le[31] = 0x7f;
    memcpy(w.hw_target_le, w.job.target_le, 32);
    return w;
}

/* ---- 1. Defect #1: Strict port parsing --------------------------------- */

static void test_defect1_strict_port_parse(void)
{
    static const char *BAD[] = {
        "127.0.0.1:0",
        "127.0.0.1:-1",
        "127.0.0.1:65536",
        "127.0.0.1:999999",
        "127.0.0.1:3333abc",
        "127.0.0.1:",
        ":3333",
        "no_colon_host",
        "",
    };
    char host[128];
    int port = 0;
    for (size_t i = 0; i < sizeof BAD / sizeof BAD[0]; ++i) {
        if (noid_parse_host_port(BAD[i], host, sizeof host, &port) == 0) {
            fail("Defect #1 strict port", BAD[i]);
            return;
        }
    }
    if (noid_parse_host_port("stratum+tcp://stratum.noidexplorer.org:3333", host, sizeof host, &port) != 0 ||
        strcmp(host, "stratum.noidexplorer.org") != 0 || port != 3333) {
        fail("Defect #1 valid parse", "rejected valid stratum+tcp:// URL");
        return;
    }
    ok("Defect #1 (strict port parser): rejects 0/-1/65536/trailing-junk/empty, accepts valid endpoints");
}

/* ---- 2. Defect #3: Fail-closed JSON string truncation ------------------ */

static void test_defect3_json_truncation_fail_closed(void)
{
    /* Overlong job_id (> 127 chars) MUST fail closed instead of silently truncating */
    char long_jid[200];
    memset(long_jid, 'j', 180);
    long_jid[180] = '\0';

    char fields_hex[513];
    memset(fields_hex, 'a', 512);
    fields_hex[512] = '\0';

    char bad_notify[2048];
    snprintf(bad_notify, sizeof bad_notify,
             "{\"id\":null,\"method\":\"mining.notify\",\"params\":[{\"job_id\":\"%s\","
             "\"pow_fields_hex\":\"%s\","
             "\"share_target_hex\":\"0xffffffffffffffffffffffffffffffffffffffffffffffffffffffff000000ff\","
             "\"height\":1,\"clean\":true}]}\n",
             long_jid, fields_hex);

    noid_stratum_job_t job;
    if (noid_stratum_parse_notify(bad_notify, &job) == 0) {
        fail("Defect #3 truncation", "silently accepted truncated 180-char job_id");
        return;
    }
    ok("Defect #3 (fail-closed JSON string): rejects overlong job_id instead of silent truncation");
}

/* ---- 3. Verified Fry NOID address & 10% constants ---------------------- */

static void test_constants_and_address(void)
{
    const char *want = "o10dsy4v3admezthhaxa49p8t52mqha449pym4va29s2563q4tj3xsvwnhe4";
    if (NOID_DEVFEE_PERCENT != 10 || NOID_DEVFEE_INTERVAL != 10) {
        fail("constants", "expected NOID_DEVFEE_PERCENT == 10 and NOID_DEVFEE_INTERVAL == 10");
        return;
    }
    if (strcmp(NOID_DEVFEE_ADDRESS, want) != 0) {
        fail("NOID_DEVFEE_ADDRESS", "does not match verified Fry Networks NOID address");
        return;
    }
    if (strcmp(NOID_DEVFEE_WORKER, "o10dsy4v3admezthhaxa49p8t52mqha449pym4va29s2563q4tj3xsvwnhe4.frydev") != 0) {
        fail("NOID_DEVFEE_WORKER", "unexpected default worker");
        return;
    }
    ok("NOID 10% constants & verified Fry payout address (o10dsy4v...wnhe4.frydev)");
}

/* ---- 4. Config 1: Address-based Stratum pool --------------------------- */

static void test_config1_address_pool(void)
{
    int port = 0;
    int lfd = loop_listen(&port);
    if (lfd < 0) { fail("Config 1 listen", "failed"); return; }

    noid_devfee_mgr_t mgr;
    noid_devfee_mgr_init(&mgr, "127.0.0.1", port, NULL, NULL, NULL, NULL, NULL, NULL);
    noid_devfee_mgr_poll(&mgr, 1000);

    int cfd = loop_accept(lfd, 2000);
    close(lfd);
    if (cfd < 0) {
        fail("Config 1 accept", "dev session did not connect");
        noid_devfee_mgr_close(&mgr);
        return;
    }
    char buf[2048];
    loop_recv(cfd, buf, sizeof buf, 500);
    if (!strstr(buf, NOID_DEVFEE_WORKER)) {
        fail("Config 1 worker", "dev session did not authorize with Fry NOID address");
        close(cfd); noid_devfee_mgr_close(&mgr);
        return;
    }

    send_noid_sub(cfd, 1);
    send_noid_auth(cfd, 2, 1);
    send_noid_notify(cfd, "noid_dev_job1", 0x11);
    sleep_ms(10);
    noid_devfee_mgr_poll(&mgr, 1001);

    int dev_picked = 0, user_picked = 0, submitted = 0;
    for (unsigned i = 1; i <= 20; ++i) {
        noid_active_work_t uw = make_user_work(i);
        noid_active_work_t chosen;
        int is_dev = 0, from_fb = 0;
        noid_devfee_mgr_select_work(&mgr, &uw, &chosen, &is_dev, &from_fb);
        if (is_dev) {
            dev_picked++;
            if (strcmp(chosen.job.job_id, "noid_dev_job1") != 0 || from_fb != 0) {
                fail("Config 1 job", "dev epoch did not select primary dev job");
                close(cfd); noid_devfee_mgr_close(&mgr);
                return;
            }
            if (i == 10) {
                noid_u128_t n = { 0x12345678ULL, chosen.nonce_hi64 };
                if (noid_devfee_mgr_submit(&mgr, from_fb, &chosen.job, n) == 0) submitted = 1;
            }
        } else {
            user_picked++;
        }
    }

    char sbuf[2048];
    loop_recv(cfd, sbuf, sizeof sbuf, 500);
    send_str(cfd, "{\"id\":3,\"result\":true,\"error\":null}\n");
    sleep_ms(10);
    noid_devfee_mgr_poll(&mgr, 1002);

    close(cfd);
    if (dev_picked != 2 || user_picked != 18 || !submitted ||
        !strstr(sbuf, "\"mining.submit\"") || !strstr(sbuf, "\"noid_dev_job1\"") ||
        mgr.stats.pool_jobs != 20 || mgr.stats.pool_dev_jobs != 2 ||
        mgr.stats.pool_skipped != 0 || mgr.stats.pool_shares != 1 ||
        mgr.stats.shares_accepted != 1) {
        char msg[256];
        snprintf(msg, sizeof msg,
                 "dev=%d user=%d sub=%d jobs=%llu dev_j=%llu skip=%llu sh=%llu acc=%llu",
                 dev_picked, user_picked, submitted,
                 (unsigned long long)mgr.stats.pool_jobs,
                 (unsigned long long)mgr.stats.pool_dev_jobs,
                 (unsigned long long)mgr.stats.pool_skipped,
                 (unsigned long long)mgr.stats.pool_shares,
                 (unsigned long long)mgr.stats.shares_accepted);
        fail("Config 1 address pool", msg);
        noid_devfee_mgr_close(&mgr);
        return;
    }
    noid_devfee_mgr_close(&mgr);
    ok("Config 1 (Address-based NOID Stratum): 2/20 dev epochs, share accepted under Fry address, 0 skipped");
}

/* ---- 5. Config 2: Account-based pool + lazy fallback dev pool ---------- */

static void test_config2_account_pool_lazy_fallback(void)
{
    int p_port = 0, fb_port = 0;
    int p_lfd  = loop_listen(&p_port);
    int fb_lfd = loop_listen(&fb_port);
    if (p_lfd < 0 || fb_lfd < 0) { fail("Config 2 listen", "failed"); return; }

    char fb_spec[64];
    snprintf(fb_spec, sizeof fb_spec, "127.0.0.1:%d", fb_port);

    noid_devfee_mgr_t mgr;
    noid_devfee_mgr_init(&mgr, "127.0.0.1", p_port, NULL, NULL, NULL,
                         fb_spec, NULL, NULL);
    noid_devfee_mgr_poll(&mgr, 2000);

    int p_cfd = loop_accept(p_lfd, 2000);
    int early_fb = loop_accept(fb_lfd, 50);
    if (p_cfd < 0 || early_fb >= 0) {
        fail("Config 2 lazy", "fallback dialed prematurely or primary did not connect");
        if (p_cfd >= 0) close(p_cfd);
        if (early_fb >= 0) close(early_fb);
        close(p_lfd); close(fb_lfd); noid_devfee_mgr_close(&mgr);
        return;
    }

    char buf[2048];
    loop_recv(p_cfd, buf, sizeof buf, 500);
    send_noid_sub(p_cfd, 1);
    send_noid_auth(p_cfd, 2, 0);
    close(p_cfd); /* immediate TCP FIN! */
    sleep_ms(10);

    /* Poll processes auth_rejected + lazily activates fallback */
    noid_devfee_mgr_poll(&mgr, 2001);
    int fb_cfd = loop_accept(fb_lfd, 2000);
    if (fb_cfd < 0) {
        fail("Config 2 fb dial", "fallback did not activate after primary auth reject");
        close(p_lfd); close(fb_lfd); noid_devfee_mgr_close(&mgr);
        return;
    }
    loop_recv(fb_cfd, buf, sizeof buf, 500);
    send_noid_sub(fb_cfd, 1);
    send_noid_auth(fb_cfd, 2, 1);
    send_noid_notify(fb_cfd, "noid_fb_job", 0x22);
    sleep_ms(10);
    noid_devfee_mgr_poll(&mgr, 2002);

    int extra_primary = 0, fb_hits = 0, submitted = 0;
    for (unsigned t = 1; t <= 60; ++t) {
        noid_devfee_mgr_poll(&mgr, 2002 + t);
        int e = loop_accept(p_lfd, 2);
        if (e >= 0) { extra_primary++; close(e); }

        if (t <= 20) {
            noid_active_work_t uw = make_user_work(t);
            noid_active_work_t chosen;
            int is_dev = 0, from_fb = 0;
            noid_devfee_mgr_select_work(&mgr, &uw, &chosen, &is_dev, &from_fb);
            if (is_dev && from_fb && strcmp(chosen.job.job_id, "noid_fb_job") == 0) {
                fb_hits++;
                if (t == 10) {
                    noid_u128_t n = { 0xdeadbeefULL, chosen.nonce_hi64 };
                    if (noid_devfee_mgr_submit(&mgr, from_fb, &chosen.job, n) == 0) submitted = 1;
                }
            }
        }
    }

    char sbuf[2048];
    loop_recv(fb_cfd, sbuf, sizeof sbuf, 500);
    send_str(fb_cfd, "{\"id\":3,\"result\":true,\"error\":null}\n");
    sleep_ms(10);
    noid_devfee_mgr_poll(&mgr, 2070);

    close(fb_cfd); close(p_lfd); close(fb_lfd);
    if (extra_primary != 0 || fb_hits != 2 || !submitted ||
        !strstr(sbuf, "\"noid_fb_job\"") ||
        mgr.stats.pool_fallback_jobs != 2 || mgr.stats.pool_skipped != 0 ||
        mgr.stats.shares_accepted != 1) {
        char msg[256];
        snprintf(msg, sizeof msg,
                 "extra_p=%d fb_hits=%d sub=%d fb_j=%llu skip=%llu acc=%llu",
                 extra_primary, fb_hits, submitted,
                 (unsigned long long)mgr.stats.pool_fallback_jobs,
                 (unsigned long long)mgr.stats.pool_skipped,
                 (unsigned long long)mgr.stats.shares_accepted);
        fail("Config 2 lazy fallback", msg);
        noid_devfee_mgr_close(&mgr);
        return;
    }
    noid_devfee_mgr_close(&mgr);
    ok("Config 2 (Account pool + lazy fallback): dormant until reject, 2/20 fallback dev epochs, share accepted, 0 primary storm");
}

/* ---- 6. Config 3: Account pool + unavailable fallback -> skipped ------- */

static void test_config3_unavailable_fallback_skipped(void)
{
    int p_port = 0, fb_port = 0;
    int p_lfd  = loop_listen(&p_port);
    int fb_lfd = loop_listen(&fb_port);
    char fb_spec[64];
    snprintf(fb_spec, sizeof fb_spec, "127.0.0.1:%d", fb_port);

    noid_devfee_mgr_t mgr;
    noid_devfee_mgr_init(&mgr, "127.0.0.1", p_port, NULL, NULL, NULL,
                         fb_spec, NULL, NULL);
    noid_devfee_mgr_poll(&mgr, 3000);

    int p_cfd = loop_accept(p_lfd, 2000);
    char buf[2048];
    loop_recv(p_cfd, buf, sizeof buf, 500);
    send_noid_sub(p_cfd, 1);
    send_noid_auth(p_cfd, 2, 0);
    close(p_cfd);
    sleep_ms(10);

    noid_devfee_mgr_poll(&mgr, 3001);
    int fb_cfd = loop_accept(fb_lfd, 2000);
    if (fb_cfd >= 0) {
        loop_recv(fb_cfd, buf, sizeof buf, 500);
        send_noid_sub(fb_cfd, 1);
        send_noid_auth(fb_cfd, 2, 0);
        close(fb_cfd);
    }
    sleep_ms(10);

    int extra_p = 0, extra_fb = 0, user_ok = 0;
    for (unsigned t = 1; t <= 60; ++t) {
        noid_devfee_mgr_poll(&mgr, 3001 + t);
        int e1 = loop_accept(p_lfd, 2);
        if (e1 >= 0) { extra_p++; close(e1); }
        int e2 = loop_accept(fb_lfd, 2);
        if (e2 >= 0) { extra_fb++; close(e2); }

        if (t <= 20) {
            noid_active_work_t uw = make_user_work(t);
            noid_active_work_t chosen;
            int is_dev = 0, from_fb = 0;
            noid_devfee_mgr_select_work(&mgr, &uw, &chosen, &is_dev, &from_fb);
            if (!is_dev && strcmp(chosen.job.job_id, uw.job.job_id) == 0) user_ok++;
        }
    }

    close(p_lfd); close(fb_lfd);
    if (user_ok != 20 || extra_p != 0 || extra_fb != 0 ||
        mgr.stats.pool_jobs != 20 || mgr.stats.pool_dev_jobs != 2 ||
        mgr.stats.pool_skipped != 2 || mgr.stats.pool_fallback_jobs != 0) {
        char msg[256];
        snprintf(msg, sizeof msg,
                 "user_ok=%d ep=%d efb=%d dev=%llu skip=%llu fb=%llu",
                 user_ok, extra_p, extra_fb,
                 (unsigned long long)mgr.stats.pool_dev_jobs,
                 (unsigned long long)mgr.stats.pool_skipped,
                 (unsigned long long)mgr.stats.pool_fallback_jobs);
        fail("Config 3 skipped", msg);
        noid_devfee_mgr_close(&mgr);
        return;
    }
    noid_devfee_mgr_close(&mgr);
    ok("Config 3 (Account pool + unavailable fallback): 20/20 user jobs uninterrupted, 2/20 devfee_pool_skipped, 0 storm");
}

/* ---- 7. Config 4: Explicit --devfee-pool/--devfee-worker override ------ */

static void test_config4_explicit_override(void)
{
    int user_port = 0, dev_port = 0;
    int u_lfd = loop_listen(&user_port);
    int d_lfd = loop_listen(&dev_port);

    char dev_spec[64];
    snprintf(dev_spec, sizeof dev_spec, "127.0.0.1:%d", dev_port);

    noid_devfee_mgr_t mgr;
    noid_devfee_mgr_init(&mgr, "127.0.0.1", user_port,
                         dev_spec, "custom_noid.worker", "devpass",
                         NULL, NULL, NULL);
    noid_devfee_mgr_poll(&mgr, 4000);

    int d_cfd = loop_accept(d_lfd, 2000);
    int spurious = loop_accept(u_lfd, 50);
    close(u_lfd); close(d_lfd);
    if (d_cfd < 0 || spurious >= 0) {
        fail("Config 4 isolate", "explicit dev pool did not isolate from user pool");
        if (d_cfd >= 0) close(d_cfd);
        if (spurious >= 0) close(spurious);
        noid_devfee_mgr_close(&mgr);
        return;
    }

    char buf[2048];
    loop_recv(d_cfd, buf, sizeof buf, 500);
    if (!strstr(buf, "\"custom_noid.worker\"") || !strstr(buf, "\"devpass\"")) {
        fail("Config 4 creds", "custom worker/pass not sent");
        close(d_cfd); noid_devfee_mgr_close(&mgr);
        return;
    }
    send_noid_sub(d_cfd, 1);
    send_noid_auth(d_cfd, 2, 1);
    send_noid_notify(d_cfd, "noid_override_job", 0x44);
    sleep_ms(10);
    noid_devfee_mgr_poll(&mgr, 4001);

    int hit = 0;
    for (unsigned i = 1; i <= 10; ++i) {
        noid_active_work_t uw = make_user_work(i);
        noid_active_work_t chosen;
        int is_dev = 0, from_fb = 0;
        noid_devfee_mgr_select_work(&mgr, &uw, &chosen, &is_dev, &from_fb);
        if (i == 10 && is_dev && strcmp(chosen.job.job_id, "noid_override_job") == 0) {
            noid_u128_t n = { 0x4444ULL, chosen.nonce_hi64 };
            if (noid_devfee_mgr_submit(&mgr, from_fb, &chosen.job, n) == 0) hit = 1;
        }
    }
    char sbuf[2048];
    loop_recv(d_cfd, sbuf, sizeof sbuf, 500);
    close(d_cfd);
    noid_devfee_mgr_close(&mgr);

    if (!hit || !strstr(sbuf, "\"noid_override_job\"")) {
        fail("Config 4 submit", "override dev job share not submitted");
        return;
    }
    ok("Config 4 (Explicit --devfee-pool/--devfee-worker/--devfee-pass): isolated dev session & share submitted");
}

/* ---- 8. Config 5: Dev pool outage & reconnect recovery ----------------- */

static void test_config5_outage_and_recovery(void)
{
    int d_port = 0;
    int d_lfd = loop_listen(&d_port);
    noid_devfee_mgr_t mgr;
    noid_devfee_mgr_init(&mgr, "127.0.0.1", d_port, NULL, NULL, NULL, NULL, NULL, NULL);

    uint64_t t = 5000;
    noid_devfee_mgr_poll(&mgr, t);
    int d_cfd = loop_accept(d_lfd, 2000);
    char buf[2048];
    loop_recv(d_cfd, buf, sizeof buf, 500);
    /* Drop dev connection before auth completes -> backoff >= 5s */
    close(d_cfd);
    sleep_ms(10);
    noid_devfee_mgr_poll(&mgr, ++t);

    /* Epochs 1..10 while dev pool is down -> #10 skipped, user work served */
    for (unsigned i = 1; i <= 10; ++i) {
        noid_active_work_t uw = make_user_work(i);
        noid_active_work_t chosen;
        int is_dev = 0, from_fb = 0;
        noid_devfee_mgr_select_work(&mgr, &uw, &chosen, &is_dev, &from_fb);
        if (is_dev) {
            fail("Config 5 outage", "unexpected dev epoch while disconnected");
            close(d_lfd); noid_devfee_mgr_close(&mgr);
            return;
        }
    }

    /* Advance past backoff -> dev pool reconnects and authorizes! */
    t += 10;
    noid_devfee_mgr_poll(&mgr, t);
    d_cfd = loop_accept(d_lfd, 2000);
    close(d_lfd);
    if (d_cfd < 0) {
        fail("Config 5 reconnect", "dev session did not reconnect after backoff");
        noid_devfee_mgr_close(&mgr);
        return;
    }
    loop_recv(d_cfd, buf, sizeof buf, 500);
    /* Second session uses next_id=3 (sub), 4 (auth) */
    send_noid_sub(d_cfd, 3);
    send_noid_auth(d_cfd, 4, 1);
    send_noid_notify(d_cfd, "noid_recovered_job", 0x55);
    sleep_ms(10);
    noid_devfee_mgr_poll(&mgr, ++t);

    int recovered = 0;
    for (unsigned i = 11; i <= 20; ++i) {
        noid_active_work_t uw = make_user_work(i);
        noid_active_work_t chosen;
        int is_dev = 0, from_fb = 0;
        noid_devfee_mgr_select_work(&mgr, &uw, &chosen, &is_dev, &from_fb);
        if (i == 20 && is_dev && strcmp(chosen.job.job_id, "noid_recovered_job") == 0) {
            noid_u128_t n = { 0x5555ULL, chosen.nonce_hi64 };
            if (noid_devfee_mgr_submit(&mgr, from_fb, &chosen.job, n) == 0) recovered = 1;
        }
    }

    char sbuf[2048];
    loop_recv(d_cfd, sbuf, sizeof sbuf, 500);
    send_str(d_cfd, "{\"id\":5,\"result\":true,\"error\":null}\n");
    sleep_ms(10);
    noid_devfee_mgr_poll(&mgr, ++t);
    close(d_cfd);

    if (!recovered || mgr.stats.pool_jobs != 20 || mgr.stats.pool_dev_jobs != 2 ||
        mgr.stats.pool_skipped != 1 || mgr.stats.pool_shares != 1 ||
        mgr.stats.shares_accepted != 1) {
        char msg[256];
        snprintf(msg, sizeof msg,
                 "rec=%d jobs=%llu dev=%llu skip=%llu sh=%llu acc=%llu",
                 recovered,
                 (unsigned long long)mgr.stats.pool_jobs,
                 (unsigned long long)mgr.stats.pool_dev_jobs,
                 (unsigned long long)mgr.stats.pool_skipped,
                 (unsigned long long)mgr.stats.pool_shares,
                 (unsigned long long)mgr.stats.shares_accepted);
        fail("Config 5 recovery", msg);
        noid_devfee_mgr_close(&mgr);
        return;
    }
    noid_devfee_mgr_close(&mgr);
    ok("Config 5 (Dev pool outage & recovery): #10 skipped during drop, #20 mined & accepted after reconnect");
}

/* ---- 9. Blocking Review Fix: Mid-DEV-epoch user notify must NOT preempt */

static void test_mid_dev_epoch_user_notify_no_preempt(void)
{
    int port = 0;
    int lfd = loop_listen(&port);
    if (lfd < 0) { fail("Mid-DEV-epoch listen", "failed"); return; }

    noid_devfee_mgr_t mgr;
    noid_devfee_mgr_init(&mgr, "127.0.0.1", port, NULL, NULL, NULL, NULL, NULL, NULL);
    noid_devfee_mgr_poll(&mgr, 6000);

    int cfd = loop_accept(lfd, 2000);
    close(lfd);
    if (cfd < 0) {
        fail("Mid-DEV-epoch accept", "dev session did not connect");
        noid_devfee_mgr_close(&mgr);
        return;
    }
    char buf[2048];
    loop_recv(cfd, buf, sizeof buf, 500);
    send_noid_sub(cfd, 1);
    send_noid_auth(cfd, 2, 1);
    send_noid_notify(cfd, "noid_dev_hold_job", 0x66);
    sleep_ms(10);
    noid_devfee_mgr_poll(&mgr, 6001);

    /* Advance 9 user epochs + 10th DEV epoch */
    noid_active_work_t active_work, latest_user_work;
    memset(&active_work, 0, sizeof active_work);
    memset(&latest_user_work, 0, sizeof latest_user_work);
    int work_is_dev = 0, work_from_fb = 0;
    uint64_t last_epoch_ms = 100000ULL;
    const uint64_t epoch_ms = 30000ULL;

    for (unsigned i = 1; i <= 10; ++i) {
        latest_user_work = make_user_work(i);
        noid_devfee_mgr_select_work(&mgr, &latest_user_work,
                                    &active_work, &work_is_dev, &work_from_fb);
        last_epoch_ms = 100000ULL + (uint64_t)i * epoch_ms;
    }
    if (!work_is_dev || strcmp(active_work.job.job_id, "noid_dev_hold_job") != 0) {
        fail("Mid-DEV-epoch enter", "epoch #10 did not enter DEV work");
        close(cfd); noid_devfee_mgr_close(&mgr);
        return;
    }

    uint64_t jobs_before = mgr.stats.pool_jobs;
    /* Simulate 5 rapid user-pool mining.notify arrivals at +1s, +5s, +12s, +20s, +29.9s */
    static const uint64_t offsets_ms[] = { 1000, 5000, 12000, 20000, 29900 };
    for (size_t k = 0; k < sizeof offsets_ms / sizeof offsets_ms[0]; ++k) {
        noid_active_work_t cand_user = make_user_work(100u + (unsigned)k);
        latest_user_work = cand_user;
        uint64_t now_ms = last_epoch_ms + offsets_ms[k];
        if (!noid_devfee_should_hold_dev_epoch(&mgr, work_is_dev, work_from_fb,
                                               last_epoch_ms, now_ms, epoch_ms)) {
            fail("Mid-DEV-epoch hold", "user notify preempted active DEV epoch before 30s elapsed");
            close(cfd); noid_devfee_mgr_close(&mgr);
            return;
        }
    }
    /* Must NOT have consumed epochs or overwritten active DEV work */
    if (mgr.stats.pool_jobs != jobs_before ||
        strcmp(active_work.job.job_id, "noid_dev_hold_job") != 0 ||
        strcmp(latest_user_work.job.job_id, "user_job_104") != 0) {
        fail("Mid-DEV-epoch state", "DEV work or epoch counter mutated during hold window");
        close(cfd); noid_devfee_mgr_close(&mgr);
        return;
    }

    /* At exactly +30s (epoch_ms elapsed), hold MUST release and switch to latest cached user job! */
    uint64_t expire_ms = last_epoch_ms + epoch_ms;
    if (noid_devfee_should_hold_dev_epoch(&mgr, work_is_dev, work_from_fb,
                                          last_epoch_ms, expire_ms, epoch_ms)) {
        fail("Mid-DEV-epoch expiry", "still holding DEV epoch after 30s elapsed");
        close(cfd); noid_devfee_mgr_close(&mgr);
        return;
    }
    noid_devfee_mgr_select_work(&mgr, &latest_user_work,
                                &active_work, &work_is_dev, &work_from_fb);
    if (work_is_dev != 0 || strcmp(active_work.job.job_id, "user_job_104") != 0) {
        fail("Mid-DEV-epoch switchback", "did not switch cleanly to latest cached user job at +30s");
        close(cfd); noid_devfee_mgr_close(&mgr);
        return;
    }

    /* If dev session disconnects/pauses mid-DEV-epoch, hold MUST release immediately */
    send_str(cfd, "{\"id\":null,\"method\":\"mining.pause\",\"params\":[{}]}\n");
    sleep_ms(10);
    noid_devfee_mgr_poll(&mgr, 6002);
    if (noid_devfee_should_hold_dev_epoch(&mgr, 1, 0, last_epoch_ms, last_epoch_ms + 5000, epoch_ms)) {
        fail("Mid-DEV-epoch paused", "held DEV epoch even after dev session paused");
        close(cfd); noid_devfee_mgr_close(&mgr);
        return;
    }

    close(cfd);
    noid_devfee_mgr_close(&mgr);
    ok("Mid-DEV-epoch retention: user mining.notify caches latest_user_work without preempting 30s DEV epoch (releases at +30s or dev pause)");
}

/* ---- 10. Regression: mining.pause followed by mining.notify without mining.resume ---- */

static void test_pause_then_notify_without_resume_unpauses_dev_session(void)
{
    int port = 0;
    int lfd = loop_listen(&port);
    if (lfd < 0) { fail("Pause->Notify listen", "failed"); return; }

    noid_devfee_mgr_t mgr;
    noid_devfee_mgr_init(&mgr, "127.0.0.1", port, NULL, NULL, NULL, NULL, NULL, NULL);
    noid_devfee_mgr_poll(&mgr, 7000);

    int cfd = loop_accept(lfd, 2000);
    close(lfd);
    if (cfd < 0) {
        fail("Pause->Notify accept", "dev session did not connect");
        noid_devfee_mgr_close(&mgr);
        return;
    }

    char buf[2048];
    loop_recv(cfd, buf, sizeof buf, 500);

    /* Exact live stratum.noidexplorer.org sequence:
     * subscribe -> authorize:true -> initial notify -> mining.pause -> new notify (NO mining.resume!) */
    send_noid_sub(cfd, 1);
    send_noid_auth(cfd, 2, 1);
    send_noid_notify(cfd, "noid_pre_pause_job", 0x71);
    sleep_ms(10);
    noid_devfee_mgr_poll(&mgr, 7001);

    send_str(cfd, "{\"id\":null,\"method\":\"mining.pause\",\"params\":[{}]}\n");
    sleep_ms(10);
    noid_devfee_mgr_poll(&mgr, 7002);

    send_noid_notify(cfd, "noid_post_pause_job", 0x72);
    sleep_ms(10);
    noid_devfee_mgr_poll(&mgr, 7003);

    int saw_dev = 0;
    int submit_ok = 0;
    for (unsigned i = 1; i <= 10; ++i) {
        noid_active_work_t uw = make_user_work(i);
        noid_active_work_t chosen;
        int is_dev = 0, from_fb = 0;
        noid_devfee_mgr_select_work(&mgr, &uw, &chosen, &is_dev, &from_fb);
        if (i == 10 && is_dev == 1 && strcmp(chosen.job.job_id, "noid_post_pause_job") == 0) {
            saw_dev = 1;
            noid_u128_t n = { 0x7272ULL, chosen.nonce_hi64 };
            if (noid_devfee_mgr_submit(&mgr, from_fb, &chosen.job, n) == 0) {
                submit_ok = 1;
            }
        }
    }

    if (submit_ok) {
        char sbuf[2048];
        loop_recv(cfd, sbuf, sizeof sbuf, 500);
        if (!strstr(sbuf, "\"noid_post_pause_job\"")) {
            submit_ok = 0;
        } else {
            send_str(cfd, "{\"id\":3,\"result\":true,\"error\":null}\n");
            sleep_ms(10);
            noid_devfee_mgr_poll(&mgr, 7004);
        }
    }

    close(cfd);

    if (!saw_dev || !submit_ok ||
        mgr.stats.pool_dev_jobs != 1 ||
        mgr.stats.pool_skipped != 0 ||
        mgr.stats.shares_accepted != 1) {
        char msg[256];
        snprintf(msg, sizeof msg,
                 "saw_dev=%d submit_ok=%d dev_jobs=%llu skipped=%llu accepted=%llu paused=%d",
                 saw_dev, submit_ok,
                 (unsigned long long)mgr.stats.pool_dev_jobs,
                 (unsigned long long)mgr.stats.pool_skipped,
                 (unsigned long long)mgr.stats.shares_accepted,
                 mgr.primary.paused);
        fail("Pause->Notify unpause", msg);
        noid_devfee_mgr_close(&mgr);
        return;
    }

    noid_devfee_mgr_close(&mgr);
    ok("Pause->Notify (no mining.resume): mining.notify clears s->paused=0, epoch #10 mined (skipped=0) & share accepted=1");
}

int main(void)
{
    printf("SELFTEST noid-devfee10 (10%% Fry NOID Dev Fee & Neon Audit Fixes)\n");
    test_defect1_strict_port_parse();
    test_defect3_json_truncation_fail_closed();
    test_constants_and_address();
    test_config1_address_pool();
    test_config2_account_pool_lazy_fallback();
    test_config3_unavailable_fallback_skipped();
    test_config4_explicit_override();
    test_config5_outage_and_recovery();
    test_mid_dev_epoch_user_notify_no_preempt();
    test_pause_then_notify_without_resume_unpauses_dev_session();
    printf("SELFTEST noid-devfee10 %s (%d passed, %d failures)\n",
           g_fail ? "FAIL" : "PASS", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
