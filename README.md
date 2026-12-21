# osprey-algo-noid

Osprey E300 (`N2.0.30`, `xcvu35p-fsvh2104-2-e`, plain VU35P JTAG IDCODE `0x14b71093`) algorithm package for Parano1d (`NOID`, Poseidon2b over `GF(2^128)`).

- **FPGA Core:** 46-core hierarchical SLR0/SLR1 Poseidon2b array at `222.222 MHz` (`23` cores SLR0 + `23` cores SLR1, `1,861` SLLs, `e335_v3.bit`).
- **Host Miner:** Static ARMv7 Zynq PS UART miner (`modules/noid/noid`) implementing `parano1d-stratum-v1` with continuous 10s thermal watchdog (`< 85 C` hard abort) and `C1` hardware idle park.
- **Deploy:** Enter `https://github.com/Fry-Networks/osprey-algo-noid.git` in the Osprey Firmware/Algorithms page (`useKey: 0`).
