/* SPDX-License-Identifier: MIT */
/* SPDX-FileCopyrightText: 2026 Fry Networks */
/* AXI UART Lite over UIO for Osprey E300 (Zynq PL /dev/uio8 @ 0x42c0_0000).
 * Adapted from Fry-Networks/osprey-blake2b/miner/uio_uart.h.
 */
#ifndef OSPREY_UIO_UART_H
#define OSPREY_UIO_UART_H

#include <stddef.h>
#include <stdint.h>

#define UARTLITE_RX     0x00
#define UARTLITE_TX     0x04
#define UARTLITE_STAT   0x08
#define UARTLITE_CTRL   0x0C

#define STAT_RX_VALID   (1u << 0)
#define STAT_RX_FULL    (1u << 1)
#define STAT_TX_EMPTY   (1u << 2)
#define STAT_TX_FULL    (1u << 3)
#define STAT_OVERRUN    (1u << 5)
#define STAT_FRAME_ERR  (1u << 6)
#define STAT_PARITY_ERR (1u << 7)

#define CTRL_RST_TX     (1u << 0)
#define CTRL_RST_RX     (1u << 1)

#define UIO_MAP_SIZE    0x10000

typedef struct {
    int      fd;
    void    *base;
    uint64_t tx_stall_us;
    uint64_t overruns;
    uint64_t rx_bytes;
    uint64_t tx_bytes;

    const uint8_t  *sim_buf;
    const uint64_t *sim_at_us;
    size_t          sim_len;
    size_t          sim_pos;
    uint64_t        sim_t0_us;
} uio_uart_t;

int      uart_open(uio_uart_t *u, const char *dev);
void     uart_close(uio_uart_t *u);
void     uart_open_sim(uio_uart_t *u, const uint8_t *buf,
                       const uint64_t *at_us, size_t n);
uint32_t uart_stat(uio_uart_t *u);
void     uart_reset_fifos(uio_uart_t *u);
int      uart_put(uio_uart_t *u, uint8_t b, unsigned timeout_us);
int      uart_get_nb(uio_uart_t *u, uint8_t *b);
int      uart_write(uio_uart_t *u, const uint8_t *buf, size_t len, unsigned timeout_us);
void     uart_purge_rx(uio_uart_t *u);
int      uart_drain_tx(uio_uart_t *u, unsigned timeout_us);
int      uart_wait_quiet(uio_uart_t *u, unsigned idle_us, unsigned timeout_us);

#endif /* OSPREY_UIO_UART_H */
