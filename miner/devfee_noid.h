/* SPDX-License-Identifier: MIT */
/* SPDX-FileCopyrightText: 2026 Fry Networks */
/* Transparent 10% (exact 1-in-10) time-based Fry Networks developer fee for
 * Osprey E300 Parano1d (NOID, Poseidon2b GF(2^128)).
 *
 * Every NOID_DEVFEE_INTERVAL-th work epoch mines on a separate non-blocking
 * Stratum dev session paying Fry Networks' verified public NOID address.
 *
 * When mining on an account-based pool that rejects wallet-address auth:
 *   1. The primary dev session enters a 300 s cooldown (zero reconnect storm).
 *   2. If an optional fallback dev pool is configured (--devfee-fallback-pool
 *      or OSPREY_DEVFEE_FALLBACK_POOL), it activates lazily to serve dev epochs.
 *   3. If no fallback is configured or reachable, the epoch is accounted in
 *      devfee_pool_skipped and mining falls back immediately to the operator's
 *      session with zero user-mining disruption.
 */
#ifndef OSPREY_DEVFEE_NOID_H
#define OSPREY_DEVFEE_NOID_H

#include "noid_pow.h"
#include "stratum_noid.h"

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>

#define NOID_DEVFEE_PERCENT  10
#define NOID_DEVFEE_INTERVAL 10   /* 1 in 10 == 10% */

/* Verified Fry Networks Parano1d (NOID) public payout address. */
#define NOID_DEVFEE_ADDRESS \
    "o10dsy4v3admezthhaxa49p8t52mqha449pym4va29s2563q4tj3xsvwnhe4"

#define NOID_DEVFEE_WORKER NOID_DEVFEE_ADDRESS ".frydev"

/* Empty by default so offline/private deployments never dial an unrequested
 * host; supply via --devfee-fallback-pool HOST:PORT or
 * OSPREY_DEVFEE_FALLBACK_POOL. */
#define NOID_DEVFEE_FALLBACK_POOL_DEFAULT ""

#define NOID_AUTH_REJECT_COOLDOWN_S 300u
#define NOID_DEV_BACKOFF_MIN_S        5u
#define NOID_DEV_BACKOFF_MAX_S      300u

/* Strict host:port parser (supports optional stratum:// or stratum+tcp://
 * prefix, strictly validates port 1..65535 with zero trailing garbage). */
int noid_parse_host_port(const char *spec, char *host, size_t hlen, int *port);

void noid_devfee_resolve_target(const char *user_host, int user_port,
                                const char *explicit_pool,
                                const char *explicit_worker,
                                const char *explicit_pass,
                                char *out_pool, size_t out_pool_sz,
                                const char **out_worker,
                                const char **out_pass);

void noid_devfee_resolve_fallback(const char *explicit_pool,
                                  const char *explicit_worker,
                                  const char *explicit_pass,
                                  char *out_pool, size_t out_pool_sz,
                                  const char **out_worker,
                                  const char **out_pass);

typedef struct {
    uint64_t pool_jobs;
    uint64_t pool_dev_jobs;
    uint64_t pool_fallback_jobs;
    uint64_t pool_skipped;
    uint64_t pool_shares;
    uint64_t shares_accepted;
    uint64_t shares_rejected;
} noid_devfee_stats_t;

typedef struct {
    int      configured;
    char     host[192];
    char     addr[INET_ADDRSTRLEN];
    int      port;
    char     worker[192];
    char     password[160];

    int      fd;
    int      connecting;
    char     rx[8192];
    size_t   rx_len;
    int      discard_until_nl;

    uint32_t next_id;
    uint32_t sub_id;
    uint32_t auth_id;
    uint32_t pending_submit_ids[16];
    int      pending_submit_used[16];

    int      authorized;
    int      auth_rejected;
    int      paused;
    uint64_t session_nonce_hi64;
    int      have_job;
    noid_active_work_t work;

    unsigned backoff_s;
    uint64_t retry_at;
    uint64_t last_now;
    uint64_t reconnects;
} noid_dev_session_t;

typedef struct {
    noid_dev_session_t  primary;
    noid_dev_session_t  fallback;
    int                 fallback_active;
    noid_devfee_stats_t stats;
} noid_devfee_mgr_t;

/* Initialize dev-fee manager for a Stratum run. Never blocks or dials during init. */
void noid_devfee_mgr_init(noid_devfee_mgr_t *mgr,
                          const char *user_host, int user_port,
                          const char *explicit_pool,
                          const char *explicit_worker,
                          const char *explicit_pass,
                          const char *fb_pool,
                          const char *fb_worker,
                          const char *fb_pass);

/* Non-blocking poll of primary (and lazily-activated fallback) dev sessions. */
void noid_devfee_mgr_poll(noid_devfee_mgr_t *mgr, uint64_t now_s);

/* Advance 1-in-10 epoch counter and select work (dev primary -> dev fallback ->
 * user work + devfee_pool_skipped). Never fails when user_work is valid. */
void noid_devfee_mgr_select_work(noid_devfee_mgr_t *mgr,
                                 const noid_active_work_t *user_work,
                                 noid_active_work_t *out_work,
                                 int *out_is_dev,
                                 int *out_from_fallback);

/* Returns 1 if the selected dev session (primary or fallback) is currently
 * connected, authorized, has a job, and is not paused. */
int noid_devfee_mgr_dev_ready(const noid_devfee_mgr_t *mgr, int from_fallback);

/* Returns 1 when an active DEV epoch must NOT be preempted by an incoming
 * user-pool mining.notify (i.e. work_is_dev != 0, epoch_ms has not yet elapsed
 * since last_epoch_ms, and the active dev session is still ready/unpaused). */
int noid_devfee_should_hold_dev_epoch(const noid_devfee_mgr_t *mgr,
                                      int work_is_dev, int work_from_fb,
                                      uint64_t last_epoch_ms,
                                      uint64_t now_ms,
                                      uint64_t epoch_ms);

/* Submit a verified share on the active dev session (primary or fallback). */
int noid_devfee_mgr_submit(noid_devfee_mgr_t *mgr, int from_fallback,
                           const noid_stratum_job_t *job, noid_u128_t nonce);

/* Cleanly close open dev sockets. */
void noid_devfee_mgr_close(noid_devfee_mgr_t *mgr);

#endif /* OSPREY_DEVFEE_NOID_H */
