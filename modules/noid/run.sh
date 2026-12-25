#!/bin/bash
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Fry Networks
# Osprey E300 Parano1d (NOID) Poseidon2b miner entrypoint.
#
# SECURITY & THERMAL SAFETY INVARIANTS:
#   1. /var/www/html/noid/boot.log is served over unauthenticated LAN HTTP.
#      `set +x` is ALWAYS OFF (never enabled anywhere in this script), and
#      redaction reads the secret via ENVIRON["REDACT_S"] (never `awk -v`).
#   2. Check chipTemp < 85 C AND restore VCCINT=850 mV BEFORE JTAG flashing.
#   3. Abort (exit 1) if loadallnoid, --selftest vectors, or --selftest uart fails.
#   4. Supervise child `noid` with a continuous 10s thermal watchdog loop; if
#      chipTemp >= 85 C OR >= 3 consecutive unreadable reads, kill child `noid`
#      and stop `noid.service` cleanly to prevent infinite overheating restart loops!

set +x

WEB=/var/www/html/noid
LOG=$WEB/boot.log
MAX_TEMP_ABORT_C=85
VCCINT_TARGET_MV=850
VCCINT_TOL_MV=15
CGI_URL="http://127.0.0.1/cgi-bin/qcmap_web_cgi.cgi"

mkdir -p "$WEB"
chmod 777 "$WEB" 2>/dev/null

exec >"$LOG" 2>&1

POOL=
WALLET=
WORKER=
for a in "$@"; do
    case "$a" in
        --pool=*)   POOL=${a#--pool=}     ;;
        --wallet=*) WALLET=${a#--wallet=} ;;
        --worker=*) WORKER=${a#--worker=} ;;
    esac
done

# Redact literal $WALLET value using ENVIRON (never argv `-v s=...`)
redact() {
    REDACT_S="$WALLET" awk 'BEGIN { s = ENVIRON["REDACT_S"] } {
        line = $0; out = "";
        if (length(s) > 0) {
            while ((p = index(line, s)) > 0) {
                out = out substr(line, 1, p - 1) "<REDACTED>";
                line = substr(line, p + length(s));
            }
        }
        print out line;
    }'
}

cgi_post() {
    if command -v wget >/dev/null 2>&1; then
        wget -q -O - -T 8 -t 1 --post-data="$1" "$CGI_URL" 2>/dev/null
    elif command -v curl >/dev/null 2>&1; then
        curl -s -m 8 --data "$1" "$CGI_URL" 2>/dev/null
    fi
}

json_num() {
    printf '%s' "$1" | grep -oE "\"$2\"[^0-9-]{0,8}-?[0-9]+" | head -1 | grep -oE '\-?[0-9]+$'
}

read_board_telemetry() {
    local info rec
    info=$(cgi_post 'Page=getDracaenaBoxInfo')
    [ -n "$info" ] || return 1
    rec=$(printf '%s' "$info" | sed 's/},[[:space:]]*{/}\n{/g' | grep -E '"status"[^0-9]{0,4}1' | head -1)
    [ -n "$rec" ] || rec=$info
    CUR_TEMP=$(json_num "$rec" chipTemp)
    CUR_VCC=$(json_num "$rec" voltage_vccint)
    CUR_HBM=$(json_num "$rec" voltage_hbm)
    BOARD_ID=$(json_num "$rec" boardId)
    [ -n "$BOARD_ID" ] || BOARD_ID=0
    [ -n "$CUR_TEMP" ] && [ "$CUR_TEMP" -gt 0 ] && return 0
    return 1
}

MINER_PID=
park_and_stop_service() {
    local reason="$1"
    echo "$reason"
    if [ -n "$MINER_PID" ] && kill -0 "$MINER_PID" 2>/dev/null; then
        kill -TERM "$MINER_PID" 2>/dev/null
        sleep 2
        kill -KILL "$MINER_PID" 2>/dev/null
        wait "$MINER_PID" 2>/dev/null
    fi
    /opt/noid/noid --uart /dev/uio8 --park 2>&1 || true
    systemctl stop --no-block noid.service 2>/dev/null || true
}

echo "=== noid run $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
echo "pool=[$POOL] worker=[$WORKER]"
uname -a

# Verify plain VU35P bitstream (IDCODE 0x14b71093 -> bits/e335_v3.bit) + strict MD5 check
ls -l /opt/noid/ /opt/noid/bits/ 2>&1
if [ ! -f /opt/noid/bits/e335_v3.bit ] || [ ! -f /opt/noid/bits/e335_v3.bit.md5sum ]; then
    echo "FATAL: /opt/noid/bits/e335_v3.bit or e335_v3.bit.md5sum missing!"
    exit 1
fi
if ! (cd /opt/noid/bits && md5sum -c e335_v3.bit.md5sum) 2>&1; then
    echo "FATAL: /opt/noid/bits/e335_v3.bit MD5 checksum mismatch! Refusing to flash."
    exit 1
fi

# Stop ALL conflicting miner services & JTAG debug servers
for svc in blake2b siacoin tari_os tari_aft astrix ironfish wala hoohash cryptix \
           verus pyrin nexell odo_os tari_anonymous ironfish_tari_os vecno_os \
           alephium_trm alephium_wf radiant; do
    systemctl stop "$svc".service 2>/dev/null
done
systemctl stop xvc_server_1 xvc_server_2 xvc_server_3 2>/dev/null
sleep 2

chmod 0755 /opt/noid/noid /opt/noid/loadallnoid 2>/dev/null

# Publish redacted generated start script for HTTP diagnostics
redact < /opt/noid/startnoid.sh > "$WEB/generated-start.sh" 2>/dev/null
chmod 644 "$WEB/generated-start.sh" 2>/dev/null

# --- PRE-FLASH thermal check & VCCINT 850 mV restoration ----------------------
CUR_TEMP=; CUR_VCC=; CUR_HBM=; BOARD_ID=0
if ! read_board_telemetry; then
    echo "FATAL: pre-flash board telemetry unreadable! Refusing to flash."
    exit 1
fi
echo "pre-flash telemetry: board=$BOARD_ID chipTemp=${CUR_TEMP}C vccint=${CUR_VCC:-?}mV hbm=${CUR_HBM:-?}mV"
if [ "$CUR_TEMP" -ge "$MAX_TEMP_ABORT_C" ]; then
    echo "THERMAL ABORT (pre-flash): chipTemp=${CUR_TEMP}C >= ${MAX_TEMP_ABORT_C}C! Stopping noid.service."
    systemctl stop --no-block noid.service 2>/dev/null || true
    exit 1
fi

if [ -n "$CUR_VCC" ] && [ -n "$CUR_HBM" ]; then
    if [ "$CUR_VCC" -lt $((VCCINT_TARGET_MV - VCCINT_TOL_MV)) ] || [ "$CUR_VCC" -gt $((VCCINT_TARGET_MV + VCCINT_TOL_MV)) ]; then
        if [ "$CUR_HBM" -ge 1000 ] && [ "$CUR_HBM" -le 1300 ]; then
            echo "setting VCCINT=$VCCINT_TARGET_MV mV (keeping HBM=$CUR_HBM mV) before JTAG flash..."
            cgi_post "Page=setDracaenaSetvoltage&voltage_vccint=$VCCINT_TARGET_MV&voltage_hbm=$CUR_HBM&board_id=$BOARD_ID&ip_address=127.0.0.1" >/dev/null 2>&1
            sleep 25
        fi
    fi
fi

# --- Single JTAG bitstream flash (fail-closed) --------------------------------
echo "=== loader ==="
if ! /opt/noid/loadallnoid 2>&1; then
    echo "FATAL: loadallnoid failed! Aborting."
    exit 1
fi
sleep 3

# Re-check chipTemp after JTAG flash settle (park & stop service on failure to prevent infinite re-flash loop!)
if ! read_board_telemetry; then
    park_and_stop_service "FATAL: post-flash telemetry unreadable! Parking VU35P & stopping noid.service."
    exit 1
fi
echo "post-flash telemetry: board=$BOARD_ID chipTemp=${CUR_TEMP}C vccint=${CUR_VCC:-?}mV hbm=${CUR_HBM:-?}mV"
if [ "$CUR_TEMP" -ge "$MAX_TEMP_ABORT_C" ]; then
    park_and_stop_service "THERMAL ABORT (post-flash): chipTemp=${CUR_TEMP}C >= ${MAX_TEMP_ABORT_C}C! Parking VU35P & stopping noid.service."
    exit 1
fi

# --- Host binary selftests (fail-closed; park & stop service on failure) ------
if ! /opt/noid/noid --selftest vectors --status "$WEB/status.json"; then
    park_and_stop_service "FATAL: noid --selftest vectors failed! Parking VU35P & stopping noid.service."
    exit 1
fi
if ! /opt/noid/noid --uart /dev/uio8 --selftest uart --status "$WEB/status.json"; then
    park_and_stop_service "FATAL: noid --selftest uart failed! Parking VU35P & stopping noid.service."
    exit 1
fi

# Strip optional stratum scheme prefix
case "$POOL" in
    stratum+tcp://*) POOL=${POOL#stratum+tcp://} ;;
    stratum://*)     POOL=${POOL#stratum://}     ;;
    synthetic|none|-|'') POOL=                   ;;
esac

# --- Launch supervised child `noid` + continuous 10s thermal watchdog ---------
cleanup() {
    if [ -n "$MINER_PID" ] && kill -0 "$MINER_PID" 2>/dev/null; then
        kill -TERM "$MINER_PID" 2>/dev/null
        sleep 2
        kill -KILL "$MINER_PID" 2>/dev/null
        wait "$MINER_PID" 2>/dev/null
    fi
    /opt/noid/noid --uart /dev/uio8 --park 2>&1 || true
    exit 0
}
trap cleanup INT TERM

if [ -n "$POOL" ]; then
    POOL_WORKER=${WALLET%%:*}
    case "$WALLET" in
        *:*) POOL_PASS=${WALLET#*:} ;;
        *)   POOL_PASS=x ;;
    esac
    if [ -n "$WORKER" ] && [ "${POOL_WORKER#*.}" = "$POOL_WORKER" ]; then
        POOL_WORKER="${POOL_WORKER}.${WORKER}"
    fi
    echo "stratum mode: pool=$POOL (credentials redacted)"
    export OSPREY_POOL_PASS="$POOL_PASS"
    unset POOL_PASS WALLET
    /opt/noid/noid \
        --uart /dev/uio8 \
        --stratum "$POOL" \
        --worker "$POOL_WORKER" \
        --pool-pass-env OSPREY_POOL_PASS \
        --submit \
        --status "$WEB/status.json" \
        --log "$WEB/miner.log" &
    MINER_PID=$!
else
    echo "synthetic bring-up mode"
    unset WALLET
    /opt/noid/noid \
        --uart /dev/uio8 \
        --synthetic-work \
        --status "$WEB/status.json" \
        --log "$WEB/miner.log" &
    MINER_PID=$!
fi

# Continuous thermal watchdog loop (polls every 10s while child noid runs)
READ_FAILS=0
while kill -0 "$MINER_PID" 2>/dev/null; do
    sleep 10
    kill -0 "$MINER_PID" 2>/dev/null || break
    if read_board_telemetry; then
        READ_FAILS=0
        if [ "$CUR_TEMP" -ge "$MAX_TEMP_ABORT_C" ]; then
            park_and_stop_service "THERMAL WATCHDOG ABORT: chipTemp=${CUR_TEMP}C >= ${MAX_TEMP_ABORT_C}C! Parking VU35P & stopping noid.service."
            exit 1
        fi
    else
        READ_FAILS=$((READ_FAILS + 1))
        echo "WARN: thermal watchdog telemetry read failed ($READ_FAILS/3)"
        if [ "$READ_FAILS" -ge 3 ]; then
            park_and_stop_service "THERMAL WATCHDOG ABORT: 3 consecutive telemetry read failures! Parking VU35P & stopping noid.service."
            exit 1
        fi
    fi
done

wait "$MINER_PID"
exit $?
