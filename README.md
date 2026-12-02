# CUDA SHA-256 Stratum Miner (Educational)

An experimental, lightweight SHA-256 Stratum cryptocurrency miner written in C++ and CUDA. This project was built from scratch to explore GPU parallelization, cryptographic midstate optimization, byte-order (endianness) transformations, and low-level TCP networking using the Stratum mining protocol.

> **Note:** This project was developed with AI assistance for educational, benchmarking, and architectural learning purposes to deeply understand how low-level hashing mechanics and live mining pool communications operate under the hood.

---

## Architecture & Project Structure

The codebase is intentionally kept minimal, dependency-free (using standard C++ sockets and the NVIDIA CUDA Runtime API), and separated into three distinct modules:

```text
cuda-sha256-miner/
├── miner.h        # Shared data structures, endianness macros, and block header definitions
├── client.cpp     # WinSock/TCP Stratum protocol client, JSON parser, and job dispatcher
├── mining.cu      # CUDA kernel implementation with midstate precomputation and loop unrolling
└── README.md      # Project documentation and benchmarks
```

### Component Breakdown
* **`miner.h`:** Defines the 80-byte Bitcoin/DigiByte block header layout, target difficulty conversion helpers, and host-to-device memory structures.
* **`client.cpp`:** Manages the persistent TCP connection to the mining pool. Handles asynchronous JSON-RPC communication (`mining.subscribe`, `mining.authorize`, `mining.notify`, `mining.set_difficulty`, and `mining.submit`), constructs the coinbase transaction using `extranonce1` and `extranonce2`, and builds the Merkle root dynamically.
* **`mining.cu`:** Contains the `__global__` SHA-256 double-hash kernel (`SHA256d`). Distributes millions of 32-bit `nonce` candidates across CUDA thread blocks to maximize warp occupancy and arithmetic throughput.

---

## Technical Highlights & Optimizations

1. **SHA-256 Midstate Precomputation:**
   A standard block header is 80 bytes long, which pads out to two 64-byte (512-bit) SHA-256 message blocks. Since the `nonce` resides entirely within the second 64-byte chunk (bytes 76–79), the first 64-byte chunk remains identical across all `4.29 billion` ($2^{32}$) nonce attempts for a given job. By precomputing the internal state of the first chunk on the CPU (the **midstate**), the GPU skips 50% of the first SHA-256 pass on every single thread.
2. **Unrolled Compression Rounds:**
   The 64 rounds of the SHA-256 compression function are manually unrolled in the CUDA kernel to eliminate loop overhead, minimize register pressure, and keep intermediate working variables (`a` through `h`) directly inside fast GPU registers.
3. **Zero-Dependency Stratum Client:**
   Instead of relying on heavy external libraries like `libcurl` or `OpenSSL`, the networking layer communicates directly via raw OS sockets and lightweight string/JSON parsing.

---

## Live Pool Testing & Benchmarks

The miner was compiled and verified against a live SHA-256 mining pool (`dgb-sha.solopool.org` - DigiByte SHA-256) to validate protocol compliance and kernel throughput.

| Specification / Metric | Details |
| :--- | :--- |
| **Target GPU** | NVIDIA GeForce RTX 3050 Mobile (4GB GDDR6) |
| **Average Hashrate** | **~795 – 800 MH/s** |
| **Protocol** | Stratum V1 over TCP |
| **Verification** | End-to-end handshake (`subscribe`, `authorize`, `notify`), Merkle root construction, and live kernel execution |

---

## Building & Running (Windows / NVCC)

### Prerequisites
* **NVIDIA CUDA Toolkit** (v11.0 or higher)
* **MSVC C++ Compiler** (Visual Studio Build Tools)

### Compilation Example
Open the **x64 Native Tools Command Prompt for VS** and compile using `nvcc`:

```bash
nvcc -O3 -arch=sm_86 client.cpp mining.cu -o cuda_miner.exe -lws2_32
```
*(Note: Adjust `-arch=sm_86` to match your GPU's compute capability—e.g., `sm_75` for Turing, `sm_86` for Ampere, `sm_89` for Ada Lovelace).*

### Configuration
Before compiling, update your pool endpoint and wallet credentials inside `client.cpp`:

```cpp
const char* POOL_HOST = "dgb-sha.solopool.org";
const int   POOL_PORT = 8002;
const char* WALLET    = "YOUR_WALLET_ADDRESS.worker1";
```

---

## Disclaimer

**For Educational Use Only:** Solo or pool mining SHA-256 cryptocurrencies on consumer GPUs is **not financially profitable** due to the dominance of specialized ASIC hardware (which operates in the TH/s range). This repository exists strictly as a learning artifact for GPU parallel computing, C++ systems programming, and blockchain networking protocols.