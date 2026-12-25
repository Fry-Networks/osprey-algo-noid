/* SPDX-License-Identifier: MIT */
/* SPDX-FileCopyrightText: 2026 Fry Networks */
#ifndef OSPREY_NOID_POW_H
#define OSPREY_NOID_POW_H

#include <stddef.h>
#include <stdint.h>

#define NOID_UART_WORK_BYTES   184
#define NOID_UART_RESULT_BYTES 52
#define NOID_UART_MAGIC0       0xA5u
#define NOID_UART_MAGIC1       0x5Au

/* Portable 128-bit struct (32-bit ARM armhf has no __uint128_t). */
typedef struct {
    uint64_t lo;
    uint64_t hi;
} noid_u128_t;

noid_u128_t noid_u128_from_le(const uint8_t b[16]);
void        noid_u128_to_le(noid_u128_t v, uint8_t out[16]);

noid_u128_t noid_tower_to_flat(noid_u128_t v);
noid_u128_t noid_flat_to_tower(noid_u128_t v);
noid_u128_t noid_clmul_gcm(noid_u128_t a, noid_u128_t b);
noid_u128_t noid_square_flat(noid_u128_t a);
noid_u128_t noid_sbox_x7_flat(noid_u128_t x);
void        noid_permute_flat(noid_u128_t st[4]);

void noid_compute_midstate_flat(const noid_u128_t fields[16],
                                noid_u128_t mid_out[4],
                                noid_u128_t tail_out[5]);

void noid_pow_from_midstate(const noid_u128_t mid[4],
                            noid_u128_t nonce,
                            const noid_u128_t tail[5],
                            uint8_t digest_out[32]);

int  noid_le256_lt(const uint8_t a[32], const uint8_t b[32]);

void noid_pack_uart_work(const noid_u128_t mid[4],
                         const noid_u128_t tail[5],
                         uint64_t nonce_hi64,
                         const uint8_t target_le[32],
                         uint8_t out[NOID_UART_WORK_BYTES]);

void noid_pack_uart_result(uint8_t flag,
                           noid_u128_t nonce,
                           const uint8_t digest[32],
                           uint8_t out[NOID_UART_RESULT_BYTES]);

int  noid_unpack_uart_result(const uint8_t frame[NOID_UART_RESULT_BYTES],
                             uint8_t *flag_out,
                             noid_u128_t *nonce_out,
                             uint8_t digest_out[32]);

#endif /* OSPREY_NOID_POW_H */
