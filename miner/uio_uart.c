/* SPDX-License-Identifier: MIT */
/* SPDX-FileCopyrightText: 2026 Fry Networks */
#define _POSIX_C_SOURCE 200809L
#include "uio_uart.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

static volatile uint32_t *reg(uio_uart_t *u, unsigned off)
{
    return (volatile uint32_t *)((char *)u->base + off);
}

static uint64_t now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000);
}

int uart_open(uio_uart_t *u, const char *dev)
{
    memset(u, 0, sizeof *u);
    u->fd = open(dev, O_RDWR | O_SYNC);
    if (u->fd < 0) {
        fprintf(stderr, "uart_open: cannot open %s: %s\n", dev, strerror(errno));
        return -1;
    }
    u->base = mmap(NULL, UIO_MAP_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, u->fd, 0);
    if (u->base == MAP_FAILED) {
        fprintf(stderr, "uart_open: Cannot mmap UART %s\n", dev);
        close(u->fd);
        u->fd = -1;
        u->base = NULL;
        return -1;
    }
    return 0;
}

void uart_close(uio_uart_t *u)
{
    if (u->base) munmap(u->base, UIO_MAP_SIZE);
    if (u->fd >= 0) close(u->fd);
    u->base = NULL;
    u->fd = -1;
}

uint32_t uart_stat(uio_uart_t *u) { return *reg(u, UARTLITE_STAT); }

void uart_reset_fifos(uio_uart_t *u)
{
    *reg(u, UARTLITE_CTRL) = CTRL_RST_TX | CTRL_RST_RX;
}

int uart_put(uio_uart_t *u, uint8_t b, unsigned timeout_us)
{
    uint64_t start = now_us();
    uint64_t spun = 0;

    while (uart_stat(u) & STAT_TX_FULL) {
        spun = now_us() - start;
        if (spun > timeout_us) {
            u->tx_stall_us += spun;
            return -1;
        }
    }
    if (spun) u->tx_stall_us += spun;

    *reg(u, UARTLITE_TX) = b;
    u->tx_bytes++;
    return 0;
}

void uart_open_sim(uio_uart_t *u, const uint8_t *buf,
                   const uint64_t *at_us, size_t n)
{
    memset(u, 0, sizeof *u);
    u->fd        = -1;
    u->sim_buf   = buf;
    u->sim_at_us = at_us;
    u->sim_len   = n;
    u->sim_t0_us = now_us();
    if (!u->sim_t0_us) u->sim_t0_us = 1;
}

int uart_get_nb(uio_uart_t *u, uint8_t *b)
{
    if (u->sim_t0_us) {
        if (u->sim_pos >= u->sim_len) return 0;
        if (now_us() - u->sim_t0_us < u->sim_at_us[u->sim_pos]) return 0;
        *b = u->sim_buf[u->sim_pos++];
        u->rx_bytes++;
        return 1;
    }

    uint32_t s = uart_stat(u);
    if (s & STAT_OVERRUN) u->overruns++;
    if (!(s & STAT_RX_VALID)) return 0;
    *b = (uint8_t)(*reg(u, UARTLITE_RX) & 0xff);
    u->rx_bytes++;
    return 1;
}

int uart_write(uio_uart_t *u, const uint8_t *buf, size_t len, unsigned timeout_us)
{
    for (size_t i = 0; i < len; ++i)
        if (uart_put(u, buf[i], timeout_us) != 0) return -1;
    return 0;
}

int uart_drain_tx(uio_uart_t *u, unsigned timeout_us)
{
    uint64_t start = now_us();
    while (!(uart_stat(u) & STAT_TX_EMPTY)) {
        if (now_us() - start > timeout_us) return -1;
    }
    return 0;
}

void uart_purge_rx(uio_uart_t *u)
{
    uint8_t b;
    while (uart_get_nb(u, &b)) { /* discard */ }
}

int uart_wait_quiet(uio_uart_t *u, unsigned idle_us, unsigned timeout_us)
{
    uint64_t start = now_us();
    uint64_t last_activity = start;
    uint8_t b;

    for (;;) {
        if (uart_get_nb(u, &b)) {
            last_activity = now_us();
        } else if (now_us() - last_activity >= idle_us) {
            return 0;
        }
        if (now_us() - start > timeout_us) return -1;
    }
}
