# Osprey E300 N2.0.30 Algorithm Package — Parano1d (`NOID`, Poseidon2b)

Public Osprey E300 (firmware **N2.0.30**, Xilinx Virtex UltraScale+ plain
VU35P `xcvu35p-fsvh2104-2-e`, JTAG IDCODE `0x14b71093`) deployment repository
for **Parano1d (`NOID`, Poseidon2b over `GF(2^128)`)**, maintained by
**Fry Networks**.

## Module Specification

| Property | Value |
|---|---|
| Module | `noid` |
| Chain / Algorithm | Parano1d (`NOID`, Poseidon2b over `GF(2^128)`, `parano1d-stratum-v1`) |
| FPGA Core | 46-core hierarchical SLR0/SLR1 Poseidon2b array @ `222.222 MHz` (`23` SLR0 + `23` SLR1, `1,861` SLLs) |
| Bitstream | `modules/noid/bits/e335_v3.bit` + `e335_v3.bit.md5sum` (`6b33d1004bfda708b6de1d8d7fd86400`) |
| Host Binary | `modules/noid/noid` (32-bit ARM EABI5 static ELF, rebuilt from `miner/`) |
| Auditable Source | Full Zynq host miner C source & self-tests included under `miner/` |

## Transparent Developer Fee Disclosure (10%)

This package includes a transparent **10% (exact 1-in-10)** time-based developer
fee (`NOID_DEVFEE_PERCENT = 10`, `NOID_DEVFEE_INTERVAL = 10` in
`miner/devfee_noid.h`) routing to Fry Networks' verified public NOID payout
address:

- **Parano1d (`NOID`):** `o10dsy4v3admezthhaxa49p8t52mqha449pym4va29s2563q4tj3xsvwnhe4`

How the 10% fee operates:

- **Stratum Pool Mode (1-in-10 time-share):** Every 10th work epoch mines on a
  dedicated non-blocking Stratum dev session (`parano1d-stratum-v1`). By
  default, the miner connects to the operator's configured pool `host:port`
  using Fry Networks' public NOID address (`<noid_address>.frydev`). Operators
  may also specify `--devfee-pool`, `--devfee-worker`, and `--devfee-pass`.
- **Account-Based Pool Compatibility & Optional Fallback:** If an account-based
  pool rejects wallet authentication for the dev session, the primary dev
  session enters a 300 s cooldown (`NOID_AUTH_REJECT_COOLDOWN_S`, zero
  reconnect storm). If an optional fallback dev pool is configured via
  `--devfee-fallback-pool HOST:PORT` (or `OSPREY_DEVFEE_FALLBACK_POOL`), it
  activates lazily to serve dev epochs. When no fallback pool is configured or
  reachable, the epoch is recorded in `devfee_pool_skipped` and mining
  immediately falls back to the operator's session with zero disruption.
- **Time-Share Allocation vs. On-Chain Payout Variance:** The 1-in-10 schedule
  allocates 10% of work epochs (time-share). Realized on-chain pool payout share
  naturally fluctuates around 10% due to pool luck, vardiff tuning, PPLNS/PPS
  settlement rules, and any `devfee_pool_skipped` epochs.
- **Full Observability:** Every counter is exposed openly in
  `http://<device-ip>/noid/status.json` (`developer`, `devfee_percent`,
  `devfee_active`, `devfee_pool_jobs`, `devfee_pool_dev_jobs`,
  `devfee_pool_fallback_jobs`, `devfee_pool_skipped`, `devfee_pool_shares`,
  `devfee_shares_accepted`), and declared in `web/html/libraries.json`
  (`"noid": {"fee": 10}`).

## Public Osprey E300 (N2.0.30) Install Instructions

> **Safety Warning:** Always back up your current Osprey configuration before
> switching algorithms. Keep FPGA die temperatures strictly **`< 85°C`**.
> `modules/noid/run.sh` enforces pre-flash `< 85°C` checks, VCCINT `850 mV`
> restoration, post-flash telemetry checks, and a continuous 10 s thermal
> watchdog that parks the VU35P idle (`C1` hardware park) and stops
> `noid.service` immediately if `chipTemp >= 85°C` or telemetry fails 3 times.

### 1. Register this repository on your Osprey E300

1. Open the Osprey E300 web UI (`http://<device-ip>/`).
2. Navigate to **Algorithm Update** / **Miner Settings**.
3. Set the custom algorithm repository URL (`gitlink`) to:
   ```text
   https://github.com/Fry-Networks/osprey-algo-noid.git
   ```
4. Trigger **Update Algorithm**. The E300 firmware clones the latest git tag
   (`>= 5` characters) and runs `update.sh` (which verifies binary `cmp -s` and
   bitstream `md5sum -c` fail-closed before installing).
5. Verify over HTTP:
   ```bash
   curl http://<device-ip>/noid/update.log
   ```
   Confirm `md5sum /opt/noid/bits/e335_v3.bit` matches
   `6b33d1004bfda708b6de1d8d7fd86400`.

### 2. Configure & Start Mining

1. Select **`noid`** under `frynetworks` in the Osprey dashboard (`useKey: 0`).
2. Fill in:
   - **Pool:** `stratum+tcp://<noid-pool-host>:<port>`
   - **Wallet:** `<your-noid-wallet>` or `<your-noid-wallet>:<password>`
     (redacted from web-served `boot.log` and `generated-start.sh` via
     `ENVIRON["REDACT_S"]`; passed via `OSPREY_POOL_PASS`, never argv).
   - **Worker:** optional miner label.
3. Click **START** and monitor `http://<device-ip>/noid/status.json` and
   `http://<device-ip>/noid/boot.log`.

## Building & Auditing the Host Miner from Source

All C sources for `modules/noid/noid` live under `miner/`:

```bash
# Run host self-tests (10% dev fee, fallback routing, auth-reject backoff, strict port parsing)
make -C miner test-devfee10

# Rebuild the static 32-bit ARM EABI5 binary (requires arm-linux-gnueabihf-gcc or Docker osprey-armhf-build:1)
make -C miner clean all
```

## License

**MIT + NO assistant License** — `Copyright (c) 2026 Fry Networks`. See
[LICENSE](LICENSE) for full terms.
