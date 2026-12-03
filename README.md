# CUDA SHA-256 Stratum Miner

A lightweight SHA-256 Stratum miner written from scratch in C++ and CUDA. I built this project to see how GPU parallelization, midstate optimization, and raw Stratum socket communication actually work under the hood.

> **Note:** Built with AI assistance as a learning and benchmarking project. Mining SHA-256 on a laptop GPU obviously won't make any money against ASICs—this is purely for messing around with CUDA kernels and low-level networking.

## Files

- `client.cpp` — Handles the TCP socket connection and Stratum JSON-RPC loop (`subscribe`, `authorize`, `notify`, `set_difficulty`, `submit`).
- `mining.cu` — The CUDA kernel that does the double SHA-256 hashing on the GPU using midstate precomputation.
- `miner.h` — Shared structs, constants, and function declarations.

## Benchmark

Tested live on `dgb-sha.solopool.org` (DigiByte SHA-256):

- **GPU:** NVIDIA GeForce RTX 3050 Mobile (4GB)
- **Hashrate:** ~795 – 800 MH/s
- **Details:** Uses midstate optimization to skip hashing the static first 64-byte chunk of the block header on every nonce iteration, combined with unrolled SHA-256 compression rounds.

## Building (Windows)

Make sure you have the NVIDIA CUDA Toolkit (`nvcc`) and MSVC (`cl.exe`) installed, then run from a PowerShell (could be a pycharm terminal):

```bash
nvcc -O3 client.cpp mining.cu -o miner.exe -lws2_32
