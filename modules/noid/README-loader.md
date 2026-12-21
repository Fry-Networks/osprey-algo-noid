# Osprey E300 `loadallnoid` JTAG Loader Plan (Wave 3)

## Verified Binary Behavior (`loadallblake2b` Inspection)
- `loadallblake2b` is a dynamically linked 32-bit ARM EABI5 binary (`/lib/ld-linux-armhf.so.3`, `mmap` on `/dev/uio1..3` AXI JTAG).
- It reads the FPGA JTAG IDCODE (`0x14b71093` = plain VU35P on `192.168.1.218` `boardId: 0`) and opens the hardcoded path:
  - `/opt/blake2b/bits/e335_v3.bit` + `/opt/blake2b/bits/e335_v3.bit.md5sum`
- Note: `len("/opt/blake2b/bits/") == 18` bytes.

## Exact Wave 3 Packaging Procedure (Zero Offset Shift)
Because POSIX collapses consecutive slashes cleanly (`///` == `/`), `loadallnoid` can be derived cleanly from `loadallblake2b` with a **strictly length-preserving 18-byte replacement**:
- Replace every occurrence of `/opt/blake2b/bits/` (18 bytes) with `/opt/noid/bits////` (18 bytes) -> resolves to `/opt/noid/bits/e335_v3.bit` and `/opt/noid/bits/e335_v3.bit.md5sum` with ZERO ELF section or string-table offset shift!
- Verify before deploy: `strings loadallnoid | grep e335_v3.bit` shows `/opt/noid/bits////e335_v3.bit` and `/opt/noid/bits////e335_v3.bit.md5sum`, and `file loadallnoid` confirms `ELF 32-bit LSB executable, ARM, EABI5`.
- Place Vivado-built `bitstream/e335_v3.bit` + `bitstream/e335_v3.bit.md5sum` in `deploy/modules/noid/bits/` before tagging the git release (`v0.1.0`, `>= 5` chars for `update.sh` guard).
