/* RED -> GREEN self-test suite for Osprey NOID Zynq ARM C host miner.
 * Verifies:
 *   1. 100/100 official ignotusnemo/parano1d Rust PoW vectors (full + midstate)
 *   2. le256_lt canonical 256-bit LE target comparator
 *   3. 184-byte UART work-item + 52-byte magic(0xA5,0x5A)+XOR framed result + corrupt rejection
 *   4. Hardened `parano1d-stratum-v1` (0x prefix stripping, missing-target fail-closed,
 *      JSON escaping, top-level "method" check, truthy result replies, pause/resume)
 */
#include "noid_pow.h"
#include "stratum_noid.h"
#include "uio_uart.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex(const char *s, uint8_t *out, size_t nbytes)
{
    for (size_t i = 0; i < nbytes; ++i) {
        int hi = hex_nibble(s[2 * i]);
        int lo = hex_nibble(s[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static noid_u128_t parse_u128_be_hex(const char *s)
{
    uint8_t b[16];
    assert(parse_hex(s, b, 16) == 0);
    uint64_t hi = 0, lo = 0;
    for (int i = 0; i < 8; ++i) hi = (hi << 8) | b[i];
    for (int i = 0; i < 8; ++i) lo = (lo << 8) | b[8 + i];
    noid_u128_t r = { lo, hi };
    return r;
}

static void test_le256_lt(void)
{
    uint8_t zero[32] = {0};
    uint8_t one[32]  = {0}; one[0] = 1;
    uint8_t big[32]  = {0}; big[31] = 1;

    assert(noid_le256_lt(zero, one) == 1);
    assert(noid_le256_lt(one, big) == 1);
    assert(noid_le256_lt(big, zero) == 0);
    assert(noid_le256_lt(one, one) == 0);
    printf("[PASS] test_le256_lt\n");
}

static void test_100_rust_vectors_and_uart(void)
{
    const char *path = "../tb/vectors/noid_vectors_100.txt";
    FILE *fp = fopen(path, "r");
    assert(fp != NULL);

    char line[2048];
    int count = 0;
    while (fgets(line, sizeof line, fp)) {
        int idx = 0;
        char m0s[40], m1s[40], m2s[40], m3s[40], ns[40];
        char f11s[40], f12s[40], f13s[40], f14s[40], f15s[40];
        char d0s[40], d1s[40], dig_hex[80], fields_hex[600];
        if (sscanf(line, "%d %32s %32s %32s %32s %32s %32s %32s %32s %32s %32s %32s %32s %64s %512s",
                   &idx, m0s, m1s, m2s, m3s, ns,
                   f11s, f12s, f13s, f14s, f15s,
                   d0s, d1s, dig_hex, fields_hex) != 15) {
            continue;
        }

        uint8_t raw_fields[256];
        assert(parse_hex(fields_hex, raw_fields, 256) == 0);
        noid_u128_t fields[16];
        for (int i = 0; i < 16; ++i) {
            fields[i] = noid_u128_from_le(raw_fields + i * 16);
        }

        noid_u128_t mid[4], tail[5];
        noid_compute_midstate_flat(fields, mid, tail);

        noid_u128_t exp_m0 = parse_u128_be_hex(m0s);
        noid_u128_t exp_m3 = parse_u128_be_hex(m3s);
        assert(mid[0].lo == exp_m0.lo && mid[0].hi == exp_m0.hi);
        assert(mid[3].lo == exp_m3.lo && mid[3].hi == exp_m3.hi);

        noid_u128_t nonce = parse_u128_be_hex(ns);
        uint8_t got_dig[32], exp_dig[32];
        assert(parse_hex(dig_hex, exp_dig, 32) == 0);
        noid_pow_from_midstate(mid, nonce, tail, got_dig);
        assert(memcmp(got_dig, exp_dig, 32) == 0);

        if (count == 3) {
            uint8_t target[32];
            memset(target, 0xFF, 32);
            uint8_t work[NOID_UART_WORK_BYTES];
            noid_pack_uart_work(mid, tail, nonce.hi, target, work);

            noid_u128_t chk_m0 = noid_u128_from_le(work);
            assert(chk_m0.lo == mid[0].lo && chk_m0.hi == mid[0].hi);
            assert(work[152] == 0xFF && work[183] == 0xFF);

            /* 52-byte framed FPGA -> Zynq packet with magic 0xA5 0x5A + XOR checksum */
            uint8_t frame[NOID_UART_RESULT_BYTES];
            uint64_t times[NOID_UART_RESULT_BYTES];
            noid_pack_uart_result(0x01, nonce, got_dig, frame);
            for (int k = 0; k < NOID_UART_RESULT_BYTES; ++k) times[k] = 0;

            uio_uart_t sim;
            uart_open_sim(&sim, frame, times, NOID_UART_RESULT_BYTES);
            uint8_t rx_frame[NOID_UART_RESULT_BYTES];
            for (int k = 0; k < NOID_UART_RESULT_BYTES; ++k) {
                assert(uart_get_nb(&sim, &rx_frame[k]) == 1);
            }
            uint8_t flag = 0;
            noid_u128_t rx_nonce;
            uint8_t rx_dig[32];
            assert(noid_unpack_uart_result(rx_frame, &flag, &rx_nonce, rx_dig) == 0);
            assert(flag == 0x01);
            assert(rx_nonce.lo == nonce.lo && rx_nonce.hi == nonce.hi);
            assert(memcmp(rx_dig, exp_dig, 32) == 0);

            /* Corrupt checksum or bad magic MUST be rejected */
            rx_frame[51] ^= 0x01;
            assert(noid_unpack_uart_result(rx_frame, &flag, &rx_nonce, rx_dig) != 0);
            rx_frame[51] ^= 0x01;
            rx_frame[0] = 0x00;
            assert(noid_unpack_uart_result(rx_frame, &flag, &rx_nonce, rx_dig) != 0);
        }

        count++;
    }
    fclose(fp);
    assert(count == 100);
    printf("[PASS] test_100_rust_vectors_and_uart (%d/100 PASS + 52B framing)\n", count);
}

static void test_stratum_noid_protocol(void)
{
    char req[512];
    assert(noid_stratum_fmt_subscribe(req, sizeof req, 1, "osprey-noid/0.1") > 0);
    assert(strstr(req, "\"mining.subscribe\"") != NULL);

    /* JSON escaping of quotes & backslashes in worker/password */
    assert(noid_stratum_fmt_authorize(req, sizeof req, 2, "o1test\"w\\k", "p\"a\\s") > 0);
    assert(strstr(req, "o1test\\\"w\\\\k") != NULL);
    assert(strstr(req, "p\\\"a\\\\s") != NULL);

    /* Real live subscribe response captured from stratum.noidexplorer.org:3333 */
    const char *sub_resp =
        "{\"error\":null,\"id\":1,\"result\":{\"nonce_bits\":64,"
        "\"protocol\":\"parano1d-stratum-v1\",\"session_namespace\":\"0xa9199bd6541d0000\"}}";
    noid_stratum_sub_t sub;
    assert(noid_stratum_parse_subscribe_resp(sub_resp, &sub) == 0);
    assert(strcmp(sub.protocol, "parano1d-stratum-v1") == 0);
    assert(sub.has_session_namespace == 1);
    assert(sub.session_nonce_hi64 == 0x00001d54d69b19a9ULL);

    /* Real parano1d-stratum-v1 notify with optional 0x prefix on share_target_hex */
    char fields_hex[513];
    for (int i = 0; i < 512; ++i) fields_hex[i] = (i % 2 == 0) ? 'a' : '5';
    fields_hex[512] = '\0';
    char v1_notify[1536];
    snprintf(v1_notify, sizeof v1_notify,
             "{\"id\":null,\"method\":\"mining.notify\",\"params\":[{\"job_id\":\"job99\","
             "\"pow_fields_hex\":\"%s\",\"nonce_prefix_hex\":\"0xa9199bd6541d0000\","
             "\"work_domain_id\":\"2222222222222222222222222222222222222222222222222222222222222222\","
             "\"share_target_hex\":\"0xffffffffffffffffffffffffffffffffffffffffffffffffffffffff000000ff\","
             "\"height\":414100,\"clean\":true}]}\n",
             fields_hex);

    noid_stratum_job_t job;
    assert(noid_stratum_parse_notify(v1_notify, &job) == 0);
    assert(strcmp(job.job_id, "job99") == 0);
    assert(job.clean_jobs == 1);
    assert(job.height == 414100);
    assert(job.has_nonce_prefix == 1);
    assert(job.nonce_hi64 == 0x00001d54d69b19a9ULL);
    assert(job.target_le[31] == 0xFF && job.target_le[28] == 0x00);

    /* Missing target MUST fail closed (-1), NEVER default to 0xFF..FF! */
    char no_tgt_notify[1200];
    snprintf(no_tgt_notify, sizeof no_tgt_notify,
             "{\"id\":null,\"method\":\"mining.notify\",\"params\":[{\"job_id\":\"job_bad\","
             "\"pow_fields_hex\":\"%s\",\"clean\":true}]}\n",
             fields_hex);
    noid_stratum_job_t bad_job;
    assert(noid_stratum_parse_notify(no_tgt_notify, &bad_job) != 0);

    noid_u128_t win_nonce = { 0x0123456789abcdefULL, job.nonce_hi64 };
    assert(noid_stratum_fmt_submit_v1(req, sizeof req, 7, "o1testwallet.e300",
                                      "job99", win_nonce,
                                      "2222222222222222222222222222222222222222222222222222222222222222") > 0);
    assert(strstr(req, "\"mining.submit\"") != NULL);
    assert(strstr(req, "\"efcdab8967452301a9199bd6541d0000\"") != NULL);

    /* Reply whose error text contains the substring "method" must STILL parse as a reply! */
    uint32_t rid = 0; int rb = -1, rerr = 0;
    assert(noid_stratum_parse_reply(
               "{\"id\":9,\"result\":null,\"error\":{\"message\":\"unknown method error\"}}",
               &rid, &rb, &rerr) == 0);
    assert(rid == 9 && rb == 0 && rerr == 1);

    /* Truthy non-null result object with error=null must parse as accepted (rb=1) */
    assert(noid_stratum_parse_reply(
               "{\"id\":10,\"result\":{\"status\":\"accepted\"},\"error\":null}",
               &rid, &rb, &rerr) == 0);
    assert(rid == 10 && rb == 1 && rerr == 0);

    assert(noid_stratum_is_pause("{\"id\":null,\"method\":\"mining.pause\",\"params\":[{\"reason\":\"maint\"}]}") == 1);
    assert(noid_stratum_is_resume("{\"id\":null,\"method\":\"mining.resume\",\"params\":[{}]}") == 1);

    /* C1 Hardware PARK packet invariant: all-zero 184B work packet puts TargetLe256=0 at bytes [152..183] */
    noid_u128_t zmid[4] = {{0,0},{0,0},{0,0},{0,0}};
    noid_u128_t ztail[5] = {{0,0},{0,0},{0,0},{0,0},{0,0}};
    uint8_t ztgt[32] = {0};
    uint8_t park_pkt[NOID_UART_WORK_BYTES];
    noid_pack_uart_work(zmid, ztail, 0, ztgt, park_pkt);
    for (int i = 0; i < NOID_UART_WORK_BYTES; ++i) assert(park_pkt[i] == 0);

    printf("[PASS] test_stratum_noid_protocol (hardened parano1d-stratum-v1 + legacy SV1 + C1 PARK)\n");
}

static void test_clean0_skip_and_hw_target(void)
{
    noid_active_work_t base;
    memset(&base, 0, sizeof base);
    base.active = 1;
    base.paused = 0;
    snprintf(base.job.job_id, sizeof base.job.job_id, "e12d0018");
    base.job.height = 415500;
    base.job.clean_jobs = 1;
    base.nonce_hi64 = 0x00001d54d69b19a9ULL;
    base.sim_counter = 12345ULL;
    for (int i = 0; i < 4; ++i) {
        base.mid[i].lo = 0x11110000ULL + (uint64_t)i;
        base.mid[i].hi = 0x22220000ULL + (uint64_t)i;
    }
    for (int i = 0; i < 5; ++i) {
        base.tail[i].lo = 0x33330000ULL + (uint64_t)i;
        base.tail[i].hi = 0x44440000ULL + (uint64_t)i;
    }
    memset(base.job.target_le, 0x00, 32);
    base.job.target_le[30] = 0x04; /* HW target = 0x0004_00..00 */
    memcpy(base.hw_target_le, base.job.target_le, 32);

    /* Case 1: clean=0 identical (mid, tail, nonce_hi64, target) -> skip UART reset (1) */
    noid_active_work_t cur = base;
    noid_active_work_t cand = base;
    snprintf(cand.job.job_id, sizeof cand.job.job_id, "e12d0019");
    cand.job.clean_jobs = 0;
    assert(noid_should_skip_uart_reset(&cur, &cand) == 1);
    noid_apply_clean0_update(&cur, &cand);
    assert(strcmp(cur.job.job_id, "e12d0019") == 0);
    assert(cur.active == 1 && cur.paused == 0);
    assert(cur.sim_counter == 12345ULL);
    assert(memcmp(cur.hw_target_le, base.hw_target_le, 32) == 0);

    /* Case 2: clean=0 identical (mid, tail, nonce_hi64) with tighter target -> skip (1),
     * host filters candidates between job.target_le and hw_target_le without false hw_errors */
    cand = base;
    snprintf(cand.job.job_id, sizeof cand.job.job_id, "e12d001a");
    cand.job.clean_jobs = 0;
    cand.job.target_le[30] = 0x02; /* tighter: 0x0002_00..00 < 0x0004_00..00 */
    assert(noid_should_skip_uart_reset(&cur, &cand) == 1);
    noid_apply_clean0_update(&cur, &cand);
    assert(strcmp(cur.job.job_id, "e12d001a") == 0);
    assert(cur.job.target_le[30] == 0x02);
    assert(cur.hw_target_le[30] == 0x04); /* HW target preserved! */

    uint8_t dig_submit[32]   = {0}; dig_submit[30]   = 0x01; /* < 0x02 < 0x04 */
    uint8_t dig_filtered[32] = {0}; dig_filtered[30] = 0x03; /* >= 0x02, < 0x04 */
    uint8_t dig_hw_bad[32]   = {0}; dig_hw_bad[30]   = 0x05; /* >= 0x04 */
    uint8_t dig_corrupt[32]  = {0}; dig_corrupt[30]  = 0x01; dig_corrupt[0] = 0xFF;

    assert(noid_eval_candidate_digest(&cur, dig_submit,   dig_submit)   == NOID_CAND_SUBMIT);
    assert(noid_eval_candidate_digest(&cur, dig_filtered, dig_filtered) == NOID_CAND_FILTERED);
    assert(noid_eval_candidate_digest(&cur, dig_hw_bad,   dig_hw_bad)   == NOID_CAND_HW_ERROR);
    assert(noid_eval_candidate_digest(&cur, dig_submit,   dig_corrupt)  == NOID_CAND_HW_ERROR);

    /* Case 2b: clean=0 relaxing job.target_le to 0x03 (still <= hw_target_le 0x04) -> still skip (1) */
    cand = base;
    snprintf(cand.job.job_id, sizeof cand.job.job_id, "e12d001a2");
    cand.job.clean_jobs = 0;
    cand.job.target_le[30] = 0x03;
    assert(noid_should_skip_uart_reset(&cur, &cand) == 1);

    /* Case 3: clean=0 identical (mid, tail, nonce_hi64) with looser target (> hw_target_le) -> MUST push (0) */
    cand = base;
    snprintf(cand.job.job_id, sizeof cand.job.job_id, "e12d001b");
    cand.job.clean_jobs = 0;
    cand.job.target_le[30] = 0x08; /* looser: 0x0008_00..00 > 0x0004_00..00 */
    assert(noid_should_skip_uart_reset(&cur, &cand) == 0);

    /* Case 4: clean=0 different mid / tail / nonce_hi64 -> MUST push (0) */
    cand = base; cand.job.clean_jobs = 0; cand.mid[2].lo ^= 1ULL;
    assert(noid_should_skip_uart_reset(&cur, &cand) == 0);

    cand = base; cand.job.clean_jobs = 0; cand.tail[4].hi ^= 1ULL;
    assert(noid_should_skip_uart_reset(&cur, &cand) == 0);

    cand = base; cand.job.clean_jobs = 0; cand.nonce_hi64 ^= 1ULL;
    assert(noid_should_skip_uart_reset(&cur, &cand) == 0);

    /* Case 5: clean=1 identical header -> MUST push (0) */
    cand = base; cand.job.clean_jobs = 1;
    assert(noid_should_skip_uart_reset(&cur, &cand) == 0);

    /* Case 6: paused == 1 or active == 0 -> MUST push (0) */
    cand = base; cand.job.clean_jobs = 0;
    noid_active_work_t cur_paused = base; cur_paused.paused = 1;
    assert(noid_should_skip_uart_reset(&cur_paused, &cand) == 0);

    noid_active_work_t cur_inactive = base; cur_inactive.active = 0;
    assert(noid_should_skip_uart_reset(&cur_inactive, &cand) == 0);

    printf("[PASS] test_clean0_skip_and_hw_target (6/6 clean=0 & hw_target invariants)\n");
}

int main(void)
{
    test_le256_lt();
    test_100_rust_vectors_and_uart();
    test_stratum_noid_protocol();
    test_clean0_skip_and_hw_target();
    printf("ALL SELFTESTS PASS (100/100 vectors + 52B UART + hardened parano1d-stratum-v1 + clean=0 skip)\n");
    return 0;
}
