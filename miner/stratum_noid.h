/* SPDX-License-Identifier: MIT */
/* SPDX-FileCopyrightText: 2026 Fry Networks */
#ifndef OSPREY_STRATUM_NOID_H
#define OSPREY_STRATUM_NOID_H

#include "noid_pow.h"
#include <stddef.h>
#include <stdint.h>

typedef struct {
    char        job_id[128];
    noid_u128_t fields[16];
    uint8_t     target_le[32];
    int         has_nonce_prefix;
    uint64_t    nonce_hi64;       /* 8-byte LE prefix -> top 64 bits of 128-bit nonce */
    char        work_domain_id[80];
    uint64_t    height;
    int         clean_jobs;
} noid_stratum_job_t;

typedef struct {
    char     protocol[64];
    uint64_t session_nonce_hi64;
    int      has_session_namespace;
    int      nonce_bits;
} noid_stratum_sub_t;

int noid_stratum_fmt_subscribe(char *buf, size_t len, uint32_t id, const char *agent);
int noid_stratum_fmt_authorize(char *buf, size_t len, uint32_t id,
                               const char *worker, const char *pass);
int noid_stratum_fmt_submit(char *buf, size_t len, uint32_t id,
                            const char *worker, const char *job_id,
                            noid_u128_t nonce);
int noid_stratum_fmt_submit_v1(char *buf, size_t len, uint32_t id,
                               const char *worker, const char *job_id,
                               noid_u128_t nonce, const char *work_domain_id);

int noid_stratum_parse_subscribe_resp(const char *json_line, noid_stratum_sub_t *sub_out);
int noid_stratum_parse_notify(const char *json_line, noid_stratum_job_t *job_out);
int noid_stratum_parse_reply(const char *json_line, uint32_t *id_out,
                             int *result_bool_out, int *has_error_out);
typedef struct {
    int                active;
    int                paused;
    noid_stratum_job_t job;
    noid_u128_t        mid[4];
    noid_u128_t        tail[5];
    uint64_t           nonce_hi64;
    uint8_t            hw_target_le[32]; /* Target currently programmed in FPGA hardware */
    uint64_t           sim_counter;
} noid_active_work_t;

typedef enum {
    NOID_CAND_HW_ERROR = -1, /* Digest mismatch OR failed FPGA hw_target_le */
    NOID_CAND_FILTERED =  0, /* Valid vs hw_target_le, dropped by tighter clean=0 job.target_le */
    NOID_CAND_SUBMIT   =  1  /* Valid vs both hw_target_le and job.target_le -> submit */
} noid_cand_eval_t;

int noid_should_skip_uart_reset(const noid_active_work_t *cur, const noid_active_work_t *cand);
void noid_apply_clean0_update(noid_active_work_t *cur, const noid_active_work_t *cand);
noid_cand_eval_t noid_eval_candidate_digest(const noid_active_work_t *work,
                                            const uint8_t sw_dig[32],
                                            const uint8_t hw_dig[32]);

int noid_stratum_is_pause(const char *json_line);
int noid_stratum_is_resume(const char *json_line);

#endif /* OSPREY_STRATUM_NOID_H */
