#!/bin/bash
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Fry Networks
# Fallback entrypoint for noid.service (overwritten by web UI START button).
# NOTE: Do NOT run loadallnoid here — run.sh performs pre-flash thermal check,
# VCCINT 850 mV restoration, and single JTAG flash cleanly before starting miner.

systemctl stop xvc_server_1 2>/dev/null
systemctl stop xvc_server_2 2>/dev/null
systemctl stop xvc_server_3 2>/dev/null

chmod 0755 /opt/noid/loadallnoid /opt/noid/run.sh /opt/noid/noid 2>/dev/null

exec /opt/noid/run.sh --pool= --wallet= --worker=bringup
