#define _WINSOCK_DEPRECATED_NO_WARNINGS
#define NOWINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iostream>
#include <string>
#include <vector>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <chrono>
#include <algorithm>
#include "miner.h"

#pragma comment(lib, "ws2_32.lib")

// --- CPU SHA-256 Yardımcıları (Midstate & Merkle Root için) ---
static const uint32_t CPU_K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

inline uint32_t cpu_rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

inline uint32_t bswap32(uint32_t x) {
    return ((x & 0x000000FFu) << 24) | ((x & 0x0000FF00u) << 8) |
           ((x & 0x00FF0000u) >> 8)  | ((x & 0xFF000000u) >> 24);
}

void sha256_transform_cpu(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = (uint32_t(block[i * 4]) << 24) | (uint32_t(block[i * 4 + 1]) << 16) |
               (uint32_t(block[i * 4 + 2]) << 8) | uint32_t(block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = cpu_rotr(w[i - 15], 7) ^ cpu_rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = cpu_rotr(w[i - 2], 17) ^ cpu_rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = cpu_rotr(e, 6) ^ cpu_rotr(e, 11) ^ cpu_rotr(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + CPU_K[i] + w[i];
        uint32_t S0 = cpu_rotr(a, 2) ^ cpu_rotr(a, 13) ^ cpu_rotr(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

std::array<uint8_t, 32> sha256_bytes(const std::vector<uint8_t>& data) {
    uint32_t state[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    std::vector<uint8_t> padded = data;
    uint64_t bit_len = uint64_t(data.size()) * 8;
    padded.push_back(0x80);
    while ((padded.size() % 64) != 56) padded.push_back(0x00);
    for (int i = 7; i >= 0; --i) padded.push_back(uint8_t((bit_len >> (i * 8)) & 0xFF));

    for (size_t offset = 0; offset < padded.size(); offset += 64) {
        sha256_transform_cpu(state, &padded[offset]);
    }
    std::array<uint8_t, 32> out{};
    for (int i = 0; i < 8; ++i) {
        out[i * 4]     = uint8_t((state[i] >> 24) & 0xFF);
        out[i * 4 + 1] = uint8_t((state[i] >> 16) & 0xFF);
        out[i * 4 + 2] = uint8_t((state[i] >> 8) & 0xFF);
        out[i * 4 + 3] = uint8_t(state[i] & 0xFF);
    }
    return out;
}

std::array<uint8_t, 32> sha256d_bytes(const std::vector<uint8_t>& data) {
    auto first = sha256_bytes(data);
    std::vector<uint8_t> v(first.begin(), first.end());
    return sha256_bytes(v);
}

std::vector<uint8_t> hex_to_bytes(const std::string& hex) {
    std::vector<uint8_t> res;
    res.reserve(hex.size() / 2);
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        uint8_t b = static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16));
        res.push_back(b);
    }
    return res;
}

std::string bytes_to_hex(const uint8_t* data, size_t len) {
    static const char* lut = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(lut[data[i] >> 4]);
        out.push_back(lut[data[i] & 0x0F]);
    }
    return out;
}

// --- Basit Stratum JSON Ayrıştırıcı ---
std::vector<std::string> extract_string_array(const std::string& s, size_t start_pos, size_t& end_pos) {
    std::vector<std::string> items;
    size_t pos = s.find('[', start_pos);
    if (pos == std::string::npos) return items;
    ++pos;
    while (pos < s.size()) {
        while (pos < s.size() && (s[pos] == ' ' || s[pos] == ',' || s[pos] == '\n' || s[pos] == '\r')) ++pos;
        if (pos < s.size() && s[pos] == ']') {
            end_pos = pos + 1;
            break;
        }
        if (pos < s.size() && s[pos] == '"') {
            size_t q2 = s.find('"', pos + 1);
            if (q2 == std::string::npos) break;
            items.push_back(s.substr(pos + 1, q2 - pos - 1));
            pos = q2 + 1;
        } else {
            ++pos;
        }
    }
    return items;
}

struct MiningJob {
    bool valid = false;
    std::string job_id;
    std::string prevhash;
    std::string coinb1;
    std::string coinb2;
    std::vector<std::string> merkle_branch;
    std::string version;
    std::string nbits;
    std::string ntime;
    uint32_t extranonce2_counter = 0;
};

int main(int argc, char* argv[]) {
    std::string host = (argc > 1) ? argv[1] : "127.0.0.1";
    int port         = (argc > 2) ? std::stoi(argv[2]) : 3333;
    std::string user = (argc > 3) ? argv[3] : "worker";
    std::string pass = (argc > 4) ? argv[4] : "x";

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::cerr << "WSAStartup failed\n";
        return 1;
    }

    addrinfo hints{}, *res = nullptr;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0) {
        std::cerr << "DNS resolve failed for " << host << "\n";
        return 1;
    }

    SOCKET sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (connect(sock, res->ai_addr, static_cast<int>(res->ai_addrlen)) != 0) {
        std::cerr << "Failed to connect to " << host << ":" << port << "\n";
        freeaddrinfo(res);
        closesocket(sock);
        WSACleanup();
        return 1;
    }
    freeaddrinfo(res);
    std::cout << "[Stratum] Connected to " << host << ":" << port << "\n";

    auto send_line = [&](const std::string& msg) {
        std::string line = msg + "\n";
        send(sock, line.c_str(), static_cast<int>(line.size()), 0);
    };

    send_line("{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"cuda-miner/1.0\"]}");
    send_line("{\"id\":2,\"method\":\"mining.authorize\",\"params\":[\"" + user + "\",\"" + pass + "\"]}");
    send_line("{\"id\":3,\"method\":\"mining.suggest_difficulty\",\"params\":[16]}");

    // Soketi non-blocking yap ki GPU döngüsü kesintisiz dönsün
    u_long mode = 1;
    ioctlsocket(sock, FIONBIO, &mode);

    std::string recv_buffer;
    std::string extranonce1 = "00000000";
    int extranonce2_size = 4;

    double current_difficulty = 1.0;
    uint64_t current_target64 = 0x00000000FFFF0000ULL;
    MiningJob current_job;
    uint32_t submit_id = 100;

    uint32_t midstate[8]{};
    uint32_t tail_w0 = 0, tail_w1 = 0, tail_w2 = 0;
    uint32_t current_nonce = 0;
    std::string active_extranonce2_hex;

    auto prepare_work = [&]() {
        if (!current_job.valid) return;
        current_job.extranonce2_counter++;
        std::vector<uint8_t> en2_bytes(extranonce2_size, 0);
        uint32_t c = current_job.extranonce2_counter;
        for (int i = 0; i < (std::min)(4, extranonce2_size); ++i) {
            en2_bytes[extranonce2_size - 1 - i] = uint8_t((c >> (i * 8)) & 0xFF);
        }
        active_extranonce2_hex = bytes_to_hex(en2_bytes.data(), en2_bytes.size());

        // Coinbase + Merkle Root hesabı
        std::string coinbase_hex = current_job.coinb1 + extranonce1 + active_extranonce2_hex + current_job.coinb2;
        auto merkle_root = sha256d_bytes(hex_to_bytes(coinbase_hex));
        for (const auto& branch_hex : current_job.merkle_branch) {
            auto branch = hex_to_bytes(branch_hex);
            std::vector<uint8_t> concat;
            concat.reserve(64);
            concat.insert(concat.end(), merkle_root.begin(), merkle_root.end());
            concat.insert(concat.end(), branch.begin(), branch.end());
            merkle_root = sha256d_bytes(concat);
        }

        // 80-bayt Bitcoin blok başlığı inşası
        uint8_t header[80]{};
        uint32_t ver_le = bswap32(static_cast<uint32_t>(std::stoul(current_job.version, nullptr, 16)));
        std::memcpy(header + 0, &ver_le, 4);

        auto prev_bytes = hex_to_bytes(current_job.prevhash);
        if (prev_bytes.size() == 32) std::memcpy(header + 4, prev_bytes.data(), 32);

        std::memcpy(header + 36, merkle_root.data(), 32);

        uint32_t ntime_le = bswap32(static_cast<uint32_t>(std::stoul(current_job.ntime, nullptr, 16)));
        uint32_t nbits_le = bswap32(static_cast<uint32_t>(std::stoul(current_job.nbits, nullptr, 16)));
        std::memcpy(header + 68, &ntime_le, 4);
        std::memcpy(header + 72, &nbits_le, 4);

        // İlk 64 bayt için Midstate hesabı
        midstate[0] = 0x6a09e667u; midstate[1] = 0xbb67ae85u;
        midstate[2] = 0x3c6ef372u; midstate[3] = 0xa54ff53au;
        midstate[4] = 0x510e527fu; midstate[5] = 0x9b05688cu;
        midstate[6] = 0x1f83d9abu; midstate[7] = 0x5be0cd19u;
        sha256_transform_cpu(midstate, header);

        // Kalan 12 bayt (merkle_root'un son 4 baytı + ntime + nbits) big-endian word olarak
        auto read_be32 = [](const uint8_t* p) -> uint32_t {
            return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
        };
        tail_w0 = read_be32(header + 64);
        tail_w1 = read_be32(header + 68);
        tail_w2 = read_be32(header + 72);
        current_nonce = 0;
    };

    const uint32_t BATCH_SIZE = 16777216u; // Her turda 16.77 milyon nonce
    uint64_t hashes_since_report = 0;
    auto last_report = std::chrono::steady_clock::now();

    while (true) {
        // 1. Havuzdan gelen mesajları oku
        char buf[4096];
        int n = recv(sock, buf, sizeof(buf) - 1, 0);
        if (n > 0) {
            buf[n] = '\0';
            recv_buffer += buf;
        } else if (n == 0) {
            std::cerr << "[Stratum] Connection closed by pool.\n";
            break;
        }

        size_t nl;
        while ((nl = recv_buffer.find('\n')) != std::string::npos) {
            std::string line = recv_buffer.substr(0, nl);
            recv_buffer.erase(0, nl + 1);
            if (line.empty()) continue;

            // Subscribe yanıtı (id: 1)
            if (line.find("\"id\":1") != std::string::npos && line.find("\"result\":") != std::string::npos) {
                size_t rpos = line.find("\"result\"");
                size_t arr1_end = 0;
                size_t inner = line.find("[[", rpos);
                if (inner != std::string::npos) {
                    size_t close_inner = line.find("]]", inner);
                    if (close_inner != std::string::npos) {
                        size_t q1 = line.find('"', close_inner + 2);
                        size_t q2 = line.find('"', q1 + 1);
                        if (q1 != std::string::npos && q2 != std::string::npos) {
                            extranonce1 = line.substr(q1 + 1, q2 - q1 - 1);
                            size_t comma = line.find(',', q2 + 1);
                            if (comma != std::string::npos) {
                                extranonce2_size = std::stoi(line.substr(comma + 1));
                            }
                        }
                    }
                }
                std::cout << "[Stratum] Subscribed | extranonce1=" << extranonce1
                          << " | extranonce2_size=" << extranonce2_size << "\n";
            }
            // Dinamik zorluk güncellemesi
            else if (line.find("\"mining.set_difficulty\"") != std::string::npos) {
                size_t p = line.find("\"params\"");
                size_t br = line.find('[', p);
                if (br != std::string::npos) {
                    double new_diff = std::stod(line.substr(br + 1));
                    if (new_diff < 1.0) new_diff = 1.0;
                    current_difficulty = new_diff;
                    current_target64 = static_cast<uint64_t>(0x00000000FFFF0000ULL / current_difficulty);
                    printf("[Stratum] Difficulty updated: %.2f (target64=0x%016llx)\n",
                           current_difficulty, static_cast<unsigned long long>(current_target64));
                }
            }
            // Yeni blok işi (mining.notify)
            else if (line.find("\"mining.notify\"") != std::string::npos) {
                size_t p = line.find("\"params\"");
                size_t br = line.find('[', p);
                if (br != std::string::npos) {
                    size_t pos = br + 1;
                    auto next_str = [&]() -> std::string {
                        size_t q1 = line.find('"', pos);
                        if (q1 == std::string::npos) return "";
                        size_t q2 = line.find('"', q1 + 1);
                        if (q2 == std::string::npos) return "";
                        pos = q2 + 1;
                        return line.substr(q1 + 1, q2 - q1 - 1);
                    };

                    current_job.job_id   = next_str();
                    current_job.prevhash = next_str();
                    current_job.coinb1   = next_str();
                    current_job.coinb2   = next_str();

                    size_t mb_end = pos;
                    current_job.merkle_branch = extract_string_array(line, pos, mb_end);
                    pos = mb_end;

                    current_job.version = next_str();
                    current_job.nbits   = next_str();
                    current_job.ntime   = next_str();
                    current_job.valid   = true;

                    bool clean = (line.find("true", pos) != std::string::npos);
                    std::cout << "[Stratum] New job=" << current_job.job_id
                              << " clean=" << (clean ? "true" : "false") << "\n";
                    prepare_work();
                }
            }
            // Share kabul / ret yanıtı
            else if (line.find("\"id\":") != std::string::npos &&
                     line.find("\"id\":1") == std::string::npos &&
                     line.find("\"id\":2") == std::string::npos) {
                if (line.find("\"result\":true") != std::string::npos) {
                    std::cout << "[Stratum] >>> SHARE ACCEPTED! (Diff " << current_difficulty << ") <<<\n";
                } else {
                    std::cout << "[Stratum] Share rejected: " << line << "\n";
                }
            }
        }

        // 2. Aktif iş varsa GPU'da tara
        if (current_job.valid) {
            uint32_t found = launch_mining_kernel(
                midstate, tail_w0, tail_w1, tail_w2,
                current_nonce, BATCH_SIZE, current_target64
            );

            if (found != 0xFFFFFFFFu) {
                char nonce_hex[16];
                std::snprintf(nonce_hex, sizeof(nonce_hex), "%08x", found);
                std::cout << "[GPU] Share found! nonce=0x" << nonce_hex
                          << " job=" << current_job.job_id << "\n";

                std::string submit_msg = "{\"id\":" + std::to_string(submit_id++) +
                    ",\"method\":\"mining.submit\",\"params\":[\"" + user + "\",\"" +
                    current_job.job_id + "\",\"" + active_extranonce2_hex + "\",\"" +
                    current_job.ntime + "\",\"" + std::string(nonce_hex) + "\"]}";
                send_line(submit_msg);
            }

            hashes_since_report += BATCH_SIZE;
            auto now = std::chrono::steady_clock::now();
            double elapsed = std::chrono::duration<double>(now - last_report).count();
            if (elapsed >= 5.0) {
                double mhs = (hashes_since_report / 1e6) / elapsed;
                printf("[GPU] Hashrate: %.2f MH/s | Diff: %.0f\n", mhs, current_difficulty);
                hashes_since_report = 0;
                last_report = now;
            }

            // 32-bit nonce uzayı dolduysa yeni extranonce2 üret
            if (0xFFFFFFFFu - current_nonce <= BATCH_SIZE) {
                prepare_work();
            } else {
                current_nonce += BATCH_SIZE;
            }
        } else {
            Sleep(50);
        }
    }

    closesocket(sock);
    WSACleanup();
    return 0;
}