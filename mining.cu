#include "miner.h"
#include <cuda_runtime.h>
#include <cstdio>

__constant__ uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

__device__ __forceinline__ uint32_t rotr(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32 - n));
}

__device__ __forceinline__ uint32_t bswap32_dev(uint32_t x) {
    return ((x & 0x000000FFu) << 24) |
           ((x & 0x0000FF00u) << 8)  |
           ((x & 0x00FF0000u) >> 8)  |
           ((x & 0xFF000000u) >> 24);
}

__device__ void sha256_transform_dev(uint32_t state[8], const uint32_t block[16]) {
    uint32_t w[64];
    #pragma unroll
    for (int i = 0; i < 16; ++i) w[i] = block[i];
    #pragma unroll
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    #pragma unroll
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

__global__ void sha256_mine_kernel(
    uint32_t m0, uint32_t m1, uint32_t m2, uint32_t m3,
    uint32_t m4, uint32_t m5, uint32_t m6, uint32_t m7,
    uint32_t tail_w0, uint32_t tail_w1, uint32_t tail_w2,
    uint32_t start_nonce,
    uint32_t num_nonces,
    uint64_t target64,
    uint32_t* out_found_nonce
) {
    uint32_t idx = blockIdx.x * blockDim.x + threadIdx.x;
    if (idx >= num_nonces) return;

    uint32_t nonce = start_nonce + idx;

    // 1. Tur: Blok başlığının son 16 baytı + SHA-256 padding (80 bayt = 640 bit = 0x280)
    uint32_t state1[8] = { m0, m1, m2, m3, m4, m5, m6, m7 };
    uint32_t block1[16] = {
        tail_w0, tail_w1, tail_w2, bswap32_dev(nonce),
        0x80000000u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00000280u
    };
    sha256_transform_dev(state1, block1);

    // 2. Tur: İlk SHA-256 çıktısının (32 bayt = 256 bit = 0x100) tekrar özetlenmesi
    uint32_t state2[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    uint32_t block2[16] = {
        state1[0], state1[1], state1[2], state1[3],
        state1[4], state1[5], state1[6], state1[7],
        0x80000000u, 0, 0, 0, 0, 0, 0, 0x00000100u
    };
    sha256_transform_dev(state2, block2);

    // Bitcoin 256-bit little-endian karşılaştırması: en anlamlı 64 bit state2[7] ve state2[6] içindedir
    uint64_t top64 = (static_cast<uint64_t>(bswap32_dev(state2[7])) << 32) |
                      static_cast<uint64_t>(bswap32_dev(state2[6]));

    if (top64 <= target64) {
        atomicMin(out_found_nonce, nonce);
    }
}

static uint32_t* d_found_nonce = nullptr;

uint32_t launch_mining_kernel(
    const uint32_t midstate[8],
    uint32_t tail_w0,
    uint32_t tail_w1,
    uint32_t tail_w2,
    uint32_t start_nonce,
    uint32_t num_nonces,
    uint64_t target64
) {
    if (!d_found_nonce) {
        cudaMalloc(&d_found_nonce, sizeof(uint32_t));
    }

    uint32_t init_val = 0xFFFFFFFFu;
    cudaMemcpy(d_found_nonce, &init_val, sizeof(uint32_t), cudaMemcpyHostToDevice);

    const int threads = 256;
    const int blocks = (num_nonces + threads - 1) / threads;

    sha256_mine_kernel<<<blocks, threads>>>(
        midstate[0], midstate[1], midstate[2], midstate[3],
        midstate[4], midstate[5], midstate[6], midstate[7],
        tail_w0, tail_w1, tail_w2,
        start_nonce, num_nonces, target64, d_found_nonce
    );
    cudaDeviceSynchronize();

    uint32_t result = 0xFFFFFFFFu;
    cudaMemcpy(&result, d_found_nonce, sizeof(uint32_t), cudaMemcpyDeviceToHost);
    return result;
}