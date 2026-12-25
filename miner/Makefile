# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Fry Networks
# Osprey E300 Parano1d (NOID) Zynq ARM static C host miner.
#
#   make            -> noid       (32-bit ARM armhf, -static, for Osprey E300 Zynq)
#   make host       -> noid_host  (native x86_64 host build)
#   make selftest   -> build & run selftest_noid (100/100 Rust vectors + UART + Stratum)

CROSS   ?= arm-linux-gnueabihf-
CC      := $(CROSS)gcc
HOSTCC  ?= gcc
CFLAGS  := -O2 -Wall -Wextra -std=c11 -pthread
LDFLAGS := -static -pthread

CORE_SRC := noid_pow.c stratum_noid.c devfee_noid.c uio_uart.c dns.c
CORE_HDR := noid_pow.h stratum_noid.h devfee_noid.h uio_uart.h dns.h

all: noid

noid: miner_noid.c $(CORE_SRC) $(CORE_HDR)
	$(CC) $(CFLAGS) -o $@ miner_noid.c $(CORE_SRC) $(LDFLAGS)
	@file $@

host: noid_host

noid_host: miner_noid.c $(CORE_SRC) $(CORE_HDR)
	$(HOSTCC) $(CFLAGS) -o $@ miner_noid.c $(CORE_SRC) -pthread

selftest_noid: selftest_noid.c $(CORE_SRC) $(CORE_HDR)
	$(HOSTCC) $(CFLAGS) -o $@ selftest_noid.c $(CORE_SRC) -pthread

selftest: selftest_noid
	./selftest_noid

selftest_noid_devfee10: selftest_noid_devfee10.c $(CORE_SRC) $(CORE_HDR)
	$(HOSTCC) $(CFLAGS) -o $@ selftest_noid_devfee10.c $(CORE_SRC) -pthread

test-devfee10: selftest_noid_devfee10
	./selftest_noid_devfee10

clean:
	rm -f noid noid_host selftest_noid selftest_noid_devfee10

.PHONY: all host selftest test-devfee10 clean
