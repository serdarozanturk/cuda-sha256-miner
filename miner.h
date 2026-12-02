#pragma once
#include <cstdint>

uint32_t launch_mining_kernel(
    const uint32_t midstate[8],
    uint32_t tail_w0,
    uint32_t tail_w1,
    uint32_t tail_w2,
    uint32_t start_nonce,
    uint32_t num_nonces,
    uint64_t target64
);