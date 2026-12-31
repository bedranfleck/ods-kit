#include "odskit/crypto.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <stdexcept>

#if defined(__APPLE__)
#include <Security/SecRandom.h>
#endif

namespace odskit::crypto {

namespace {

constexpr uint32_t kSha256K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

inline uint32_t rotr32(uint32_t x, uint32_t n) noexcept {
    return (x >> n) | (x << (32U - n));
}

inline uint32_t rotl32(uint32_t x, uint32_t n) noexcept {
    return (x << n) | (x >> (32U - n));
}

inline uint32_t load_le32(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline void store_le32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xffU);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xffU);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xffU);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xffU);
}

inline void store_le64(uint8_t* p, uint64_t v) noexcept {
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xffULL);
    }
}

inline void store_be64(uint8_t* p, uint64_t v) noexcept {
    for (int i = 0; i < 8; ++i) {
        p[7 - i] = static_cast<uint8_t>((v >> (8 * i)) & 0xffULL);
    }
}

void sha256_transform(uint32_t state[8], const uint8_t block[64]) noexcept {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
               (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
               (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
               static_cast<uint32_t>(block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + kSha256K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

// --- X25519 (RFC 7748) 16-limb GF(2^255 - 19) ---
using gf = int64_t[16];

void gf_carry(gf o) noexcept {
    for (int i = 0; i < 16; ++i) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= (c << 16);
    }
}

void gf_sel25519(gf p, gf q, int b) noexcept {
    int64_t c = ~(static_cast<int64_t>(b) - 1);
    for (int i = 0; i < 16; ++i) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

void gf_pack(uint8_t o[32], const gf n) noexcept {
    gf m, t;
    for (int i = 0; i < 16; ++i) t[i] = n[i];
    gf_carry(t);
    gf_carry(t);
    gf_carry(t);
    for (int j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = static_cast<int>((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        gf_sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; ++i) {
        o[2 * i] = static_cast<uint8_t>(t[i] & 0xff);
        o[2 * i + 1] = static_cast<uint8_t>(t[i] >> 8);
    }
}

void gf_unpack(gf o, const uint8_t n[32]) noexcept {
    for (int i = 0; i < 16; ++i) {
        o[i] = static_cast<int64_t>(n[2 * i]) + (static_cast<int64_t>(n[2 * i + 1]) << 8);
    }
    o[15] &= 0x7fff;
}

void gf_add(gf o, const gf a, const gf b) noexcept {
    for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
}

void gf_sub(gf o, const gf a, const gf b) noexcept {
    for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
}

void gf_mul(gf o, const gf a, const gf b) noexcept {
    int64_t t[31] = {0};
    for (int i = 0; i < 16; ++i) {
        for (int j = 0; j < 16; ++j) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; ++i) {
        t[i] += 38 * t[i + 16];
    }
    for (int i = 0; i < 16; ++i) o[i] = t[i];
    gf_carry(o);
    gf_carry(o);
}

void gf_sqr(gf o, const gf a) noexcept {
    gf_mul(o, a, a);
}

void gf_inv(gf o, const gf inp) noexcept {
    gf c;
    for (int i = 0; i < 16; ++i) c[i] = inp[i];
    for (int a = 253; a >= 0; --a) {
        gf_sqr(c, c);
        if (a != 2 && a != 4) {
            gf_mul(c, c, inp);
        }
    }
    for (int i = 0; i < 16; ++i) o[i] = c[i];
}

// --- ChaCha20 & Poly1305 (RFC 8439) ---
inline void chacha_qr(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) noexcept {
    a += b; d ^= a; d = rotl32(d, 16);
    c += d; b ^= c; b = rotl32(b, 12);
    a += b; d ^= a; d = rotl32(d, 8);
    c += d; b ^= c; b = rotl32(b, 7);
}

void chacha20_block(
    uint8_t out[64],
    const std::array<uint8_t, 32>& key,
    uint32_t counter,
    const std::array<uint8_t, 12>& nonce
) noexcept {
    uint32_t st[16] = {
        0x61707865U, 0x3320646eU, 0x79622d32U, 0x6b206574U,
        load_le32(key.data() + 0), load_le32(key.data() + 4),
        load_le32(key.data() + 8), load_le32(key.data() + 12),
        load_le32(key.data() + 16), load_le32(key.data() + 20),
        load_le32(key.data() + 24), load_le32(key.data() + 28),
        counter,
        load_le32(nonce.data() + 0), load_le32(nonce.data() + 4), load_le32(nonce.data() + 8)
    };
    uint32_t x[16];
    std::memcpy(x, st, sizeof(st));
    for (int i = 0; i < 10; ++i) {
        chacha_qr(x[0], x[4], x[8], x[12]);
        chacha_qr(x[1], x[5], x[9], x[13]);
        chacha_qr(x[2], x[6], x[10], x[14]);
        chacha_qr(x[3], x[7], x[11], x[15]);
        chacha_qr(x[0], x[5], x[10], x[15]);
        chacha_qr(x[1], x[6], x[11], x[12]);
        chacha_qr(x[2], x[7], x[8], x[13]);
        chacha_qr(x[3], x[4], x[9], x[14]);
    }
    for (int i = 0; i < 16; ++i) {
        store_le32(out + 4 * i, x[i] + st[i]);
    }
}

void chacha20_xor(
    uint8_t* dst,
    const uint8_t* src,
    std::size_t len,
    const std::array<uint8_t, 32>& key,
    uint32_t initial_counter,
    const std::array<uint8_t, 12>& nonce
) noexcept {
    uint8_t block[64];
    uint32_t counter = initial_counter;
    std::size_t offset = 0;
    while (offset < len) {
        chacha20_block(block, key, counter++, nonce);
        std::size_t chunk = std::min<std::size_t>(64, len - offset);
        for (std::size_t i = 0; i < chunk; ++i) {
            dst[offset + i] = src[offset + i] ^ block[i];
        }
        offset += chunk;
    }
}

struct Poly1305 {
    uint32_t r[5]{};
    uint32_t h[5]{};
    uint32_t pad[4]{};

    void init(const uint8_t key[32]) noexcept {
        r[0] = (load_le32(key + 0)) & 0x3ffffffU;
        r[1] = (load_le32(key + 3) >> 2) & 0x3ffff03U;
        r[2] = (load_le32(key + 6) >> 4) & 0x3ffc0ffU;
        r[3] = (load_le32(key + 9) >> 6) & 0x3f03fffU;
        r[4] = (load_le32(key + 12) >> 8) & 0x00fffffU;

        for (int i = 0; i < 5; ++i) h[i] = 0;
        for (int i = 0; i < 4; ++i) pad[i] = load_le32(key + 16 + 4 * i);
    }

    void blocks(const uint8_t* m, std::size_t bytes, uint32_t hibit) noexcept {
        const uint32_t s1 = r[1] * 5U;
        const uint32_t s2 = r[2] * 5U;
        const uint32_t s3 = r[3] * 5U;
        const uint32_t s4 = r[4] * 5U;

        uint32_t h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4];

        while (bytes >= 16) {
            h0 += (load_le32(m + 0)) & 0x3ffffffU;
            h1 += (load_le32(m + 3) >> 2) & 0x3ffffffU;
            h2 += (load_le32(m + 6) >> 4) & 0x3ffffffU;
            h3 += (load_le32(m + 9) >> 6) & 0x3ffffffU;
            h4 += (load_le32(m + 12) >> 8) | hibit;

            uint64_t d0 = static_cast<uint64_t>(h0) * r[0] + static_cast<uint64_t>(h1) * s4 +
                          static_cast<uint64_t>(h2) * s3 + static_cast<uint64_t>(h3) * s2 +
                          static_cast<uint64_t>(h4) * s1;
            uint64_t d1 = static_cast<uint64_t>(h0) * r[1] + static_cast<uint64_t>(h1) * r[0] +
                          static_cast<uint64_t>(h2) * s4 + static_cast<uint64_t>(h3) * s3 +
                          static_cast<uint64_t>(h4) * s2;
            uint64_t d2 = static_cast<uint64_t>(h0) * r[2] + static_cast<uint64_t>(h1) * r[1] +
                          static_cast<uint64_t>(h2) * r[0] + static_cast<uint64_t>(h3) * s4 +
                          static_cast<uint64_t>(h4) * s3;
            uint64_t d3 = static_cast<uint64_t>(h0) * r[3] + static_cast<uint64_t>(h1) * r[2] +
                          static_cast<uint64_t>(h2) * r[1] + static_cast<uint64_t>(h3) * r[0] +
                          static_cast<uint64_t>(h4) * s4;
            uint64_t d4 = static_cast<uint64_t>(h0) * r[4] + static_cast<uint64_t>(h1) * r[3] +
                          static_cast<uint64_t>(h2) * r[2] + static_cast<uint64_t>(h3) * r[1] +
                          static_cast<uint64_t>(h4) * r[0];

            uint32_t c = static_cast<uint32_t>(d0 >> 26); h0 = static_cast<uint32_t>(d0) & 0x3ffffffU;
            d1 += c; c = static_cast<uint32_t>(d1 >> 26); h1 = static_cast<uint32_t>(d1) & 0x3ffffffU;
            d2 += c; c = static_cast<uint32_t>(d2 >> 26); h2 = static_cast<uint32_t>(d2) & 0x3ffffffU;
            d3 += c; c = static_cast<uint32_t>(d3 >> 26); h3 = static_cast<uint32_t>(d3) & 0x3ffffffU;
            d4 += c; c = static_cast<uint32_t>(d4 >> 26); h4 = static_cast<uint32_t>(d4) & 0x3ffffffU;
            h0 += c * 5U; c = h0 >> 26; h0 &= 0x3ffffffU;
            h1 += c;

            m += 16;
            bytes -= 16;
        }
        h[0] = h0; h[1] = h1; h[2] = h2; h[3] = h3; h[4] = h4;
    }

    void update_padded(std::span<const uint8_t> data) noexcept {
        std::size_t full = (data.size() / 16) * 16;
        if (full > 0) {
            blocks(data.data(), full, 1U << 24);
        }
        std::size_t rem = data.size() - full;
        if (rem > 0) {
            uint8_t pad_block[16] = {0};
            std::memcpy(pad_block, data.data() + full, rem);
            blocks(pad_block, 16, 1U << 24);
        }
    }

    void finish_aead_lengths(uint64_t aad_len, uint64_t ct_len, uint8_t mac[16]) noexcept {
        uint8_t lens[16];
        store_le64(lens, aad_len);
        store_le64(lens + 8, ct_len);
        blocks(lens, 16, 1U << 24);

        uint32_t h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4];
        uint32_t c = h1 >> 26; h1 &= 0x3ffffffU;
        h2 += c; c = h2 >> 26; h2 &= 0x3ffffffU;
        h3 += c; c = h3 >> 26; h3 &= 0x3ffffffU;
        h4 += c; c = h4 >> 26; h4 &= 0x3ffffffU;
        h0 += c * 5U; c = h0 >> 26; h0 &= 0x3ffffffU;
        h1 += c;

        uint32_t g0 = h0 + 5U; c = g0 >> 26; g0 &= 0x3ffffffU;
        uint32_t g1 = h1 + c;  c = g1 >> 26; g1 &= 0x3ffffffU;
        uint32_t g2 = h2 + c;  c = g2 >> 26; g2 &= 0x3ffffffU;
        uint32_t g3 = h3 + c;  c = g3 >> 26; g3 &= 0x3ffffffU;
        uint32_t g4 = h4 + c - (1U << 26);

        uint32_t mask = (g4 >> 31) - 1U;
        g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
        mask = ~mask;
        h0 = (h0 & mask) | g0;
        h1 = (h1 & mask) | g1;
        h2 = (h2 & mask) | g2;
        h3 = (h3 & mask) | g3;
        h4 = (h4 & mask) | g4;

        h0 = (h0 | (h1 << 26)) & 0xffffffffU;
        h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffffU;
        h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffffU;
        h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffffU;

        uint64_t f = static_cast<uint64_t>(h0) + pad[0]; h0 = static_cast<uint32_t>(f);
        f = static_cast<uint64_t>(h1) + pad[1] + (f >> 32); h1 = static_cast<uint32_t>(f);
        f = static_cast<uint64_t>(h2) + pad[2] + (f >> 32); h2 = static_cast<uint32_t>(f);
        f = static_cast<uint64_t>(h3) + pad[3] + (f >> 32); h3 = static_cast<uint32_t>(f);

        store_le32(mac + 0, h0);
        store_le32(mac + 4, h1);
        store_le32(mac + 8, h2);
        store_le32(mac + 12, h3);
    }
};

} // namespace

std::array<uint8_t, 32> sha256(std::span<const uint8_t> data) {
    uint32_t state[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };
    std::size_t full_blocks = (data.size() / 64) * 64;
    for (std::size_t offset = 0; offset < full_blocks; offset += 64) {
        sha256_transform(state, data.data() + offset);
    }

    uint8_t tail[128] = {0};
    std::size_t rem = data.size() - full_blocks;
    if (rem > 0) {
        std::memcpy(tail, data.data() + full_blocks, rem);
    }
    tail[rem] = 0x80;
    std::size_t pad_blocks = (rem < 56) ? 1 : 2;
    uint64_t bit_len = static_cast<uint64_t>(data.size()) * 8ULL;
    store_be64(tail + pad_blocks * 64 - 8, bit_len);

    for (std::size_t b = 0; b < pad_blocks; ++b) {
        sha256_transform(state, tail + b * 64);
    }

    std::array<uint8_t, 32> out{};
    for (int i = 0; i < 8; ++i) {
        out[i * 4 + 0] = static_cast<uint8_t>((state[i] >> 24) & 0xffU);
        out[i * 4 + 1] = static_cast<uint8_t>((state[i] >> 16) & 0xffU);
        out[i * 4 + 2] = static_cast<uint8_t>((state[i] >> 8) & 0xffU);
        out[i * 4 + 3] = static_cast<uint8_t>(state[i] & 0xffU);
    }
    return out;
}

std::array<uint8_t, 32> sha256_str(std::string_view str) {
    return sha256(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(str.data()), str.size()));
}

std::array<uint8_t, 32> hmac_sha256(std::span<const uint8_t> key, std::span<const uint8_t> data) {
    uint8_t k_block[64] = {0};
    if (key.size() > 64) {
        auto hk = sha256(key);
        std::memcpy(k_block, hk.data(), 32);
    } else if (!key.empty()) {
        std::memcpy(k_block, key.data(), key.size());
    }

    std::vector<uint8_t> inner(64 + data.size());
    uint8_t outer[64 + 32];
    for (int i = 0; i < 64; ++i) {
        inner[i] = k_block[i] ^ 0x36U;
        outer[i] = k_block[i] ^ 0x5cU;
    }
    if (!data.empty()) {
        std::memcpy(inner.data() + 64, data.data(), data.size());
    }
    auto inner_hash = sha256(inner);
    std::memcpy(outer + 64, inner_hash.data(), 32);
    return sha256(std::span<const uint8_t>(outer, sizeof(outer)));
}

std::array<uint8_t, 32> hkdf_extract_sha256(std::span<const uint8_t> salt, std::span<const uint8_t> ikm) {
    return hmac_sha256(salt, ikm);
}

std::vector<uint8_t> hkdf_expand_sha256(
    std::span<const uint8_t, 32> prk,
    std::span<const uint8_t> info,
    std::size_t length
) {
    std::vector<uint8_t> out;
    out.reserve(length);
    std::array<uint8_t, 32> prev{};
    bool has_prev = false;
    uint8_t counter = 1;

    while (out.size() < length) {
        std::vector<uint8_t> buf;
        buf.reserve((has_prev ? 32 : 0) + info.size() + 1);
        if (has_prev) {
            buf.insert(buf.end(), prev.begin(), prev.end());
        }
        buf.insert(buf.end(), info.begin(), info.end());
        buf.push_back(counter++);

        prev = hmac_sha256(prk, buf);
        has_prev = true;
        std::size_t take = std::min<std::size_t>(32, length - out.size());
        out.insert(out.end(), prev.begin(), prev.begin() + take);
    }
    return out;
}

bool x25519(
    std::array<uint8_t, 32>& out,
    const std::array<uint8_t, 32>& scalar,
    const std::array<uint8_t, 32>& point
) {
    static constexpr gf k121665 = {0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    uint8_t z[32];
    std::memcpy(z, scalar.data(), 32);
    z[0] &= 248;
    z[31] = (z[31] & 127) | 64;

    gf x, a, b, c, d, e, f;
    gf_unpack(x, point.data());
    for (int i = 0; i < 16; ++i) {
        b[i] = x[i];
        a[i] = c[i] = d[i] = 0;
    }
    a[0] = d[0] = 1;

    for (int i = 254; i >= 0; --i) {
        int r = (z[i >> 3] >> (i & 7)) & 1;
        gf_sel25519(a, b, r);
        gf_sel25519(c, d, r);
        gf_add(e, a, c);
        gf_sub(a, a, c);
        gf_add(c, b, d);
        gf_sub(b, b, d);
        gf_sqr(d, e);
        gf_sqr(f, a);
        gf_mul(a, c, a);
        gf_mul(c, b, e);
        gf_add(e, a, c);
        gf_sub(a, a, c);
        gf_sqr(b, a);
        gf_sub(c, d, f);
        gf_mul(a, c, k121665);
        gf_add(a, a, d);
        gf_mul(c, c, a);
        gf_mul(a, d, f);
        gf_mul(d, b, x);
        gf_sqr(b, e);
        gf_sel25519(a, b, r);
        gf_sel25519(c, d, r);
    }

    gf_inv(c, c);
    gf_mul(a, a, c);
    gf_pack(out.data(), a);

    uint8_t acc = 0;
    for (uint8_t byte : out) acc |= byte;
    return acc != 0;
}

std::array<uint8_t, 32> x25519_base(const std::array<uint8_t, 32>& scalar) {
    std::array<uint8_t, 32> base{};
    base[0] = 9;
    std::array<uint8_t, 32> out{};
    x25519(out, scalar, base);
    return out;
}

std::vector<uint8_t> chacha20_poly1305_seal(
    const std::array<uint8_t, 32>& key,
    const std::array<uint8_t, 12>& nonce,
    std::span<const uint8_t> plaintext,
    std::span<const uint8_t> aad
) {
    uint8_t otk[64];
    chacha20_block(otk, key, 0, nonce);

    std::vector<uint8_t> out(plaintext.size() + 16);
    if (!plaintext.empty()) {
        chacha20_xor(out.data(), plaintext.data(), plaintext.size(), key, 1, nonce);
    }

    Poly1305 poly;
    poly.init(otk);
    poly.update_padded(aad);
    poly.update_padded(std::span<const uint8_t>(out.data(), plaintext.size()));
    poly.finish_aead_lengths(aad.size(), plaintext.size(), out.data() + plaintext.size());
    return out;
}

bool chacha20_poly1305_open(
    const std::array<uint8_t, 32>& key,
    const std::array<uint8_t, 12>& nonce,
    std::span<const uint8_t> ciphertext_and_tag,
    std::span<const uint8_t> aad,
    std::vector<uint8_t>& plaintext_out
) {
    if (ciphertext_and_tag.size() < 16) return false;
    const std::size_t ct_len = ciphertext_and_tag.size() - 16;

    uint8_t otk[64];
    chacha20_block(otk, key, 0, nonce);

    Poly1305 poly;
    poly.init(otk);
    poly.update_padded(aad);
    poly.update_padded(ciphertext_and_tag.subspan(0, ct_len));
    uint8_t expected_tag[16];
    poly.finish_aead_lengths(aad.size(), ct_len, expected_tag);

    uint8_t diff = 0;
    for (std::size_t i = 0; i < 16; ++i) {
        diff |= expected_tag[i] ^ ciphertext_and_tag[ct_len + i];
    }
    if (diff != 0) return false;

    plaintext_out.resize(ct_len);
    if (ct_len > 0) {
        chacha20_xor(plaintext_out.data(), ciphertext_and_tag.data(), ct_len, key, 1, nonce);
    }
    return true;
}

bool random_bytes(std::span<uint8_t> out) {
#if defined(__APPLE__)
    return SecRandomCopyBytes(kSecRandomDefault, out.size(), out.data()) == errSecSuccess;
#else
    std::ifstream urandom("/dev/urandom", std::ios::in | std::ios::binary);
    if (!urandom.is_open()) return false;
    urandom.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size()));
    return urandom.good();
#endif
}

std::string base64url_encode_nopad(std::span<const uint8_t> data) {
    static constexpr char kAlpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    std::size_t i = 0;
    while (i + 3 <= data.size()) {
        uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                     (static_cast<uint32_t>(data[i + 1]) << 8) |
                     static_cast<uint32_t>(data[i + 2]);
        out.push_back(kAlpha[(v >> 18) & 63]);
        out.push_back(kAlpha[(v >> 12) & 63]);
        out.push_back(kAlpha[(v >> 6) & 63]);
        out.push_back(kAlpha[v & 63]);
        i += 3;
    }
    std::size_t rem = data.size() - i;
    if (rem == 1) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        out.push_back(kAlpha[(v >> 18) & 63]);
        out.push_back(kAlpha[(v >> 12) & 63]);
    } else if (rem == 2) {
        uint32_t v = (static_cast<uint32_t>(data[i]) << 16) | (static_cast<uint32_t>(data[i + 1]) << 8);
        out.push_back(kAlpha[(v >> 18) & 63]);
        out.push_back(kAlpha[(v >> 12) & 63]);
        out.push_back(kAlpha[(v >> 6) & 63]);
    }
    return out;
}

bool base64url_decode_nopad(std::string_view input, std::vector<uint8_t>& out) {
    auto val_of = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '-') return 62;
        if (c == '_') return 63;
        return -1;
    };
    if (input.size() % 4 == 1) return false;
    out.clear();
    out.reserve((input.size() * 3) / 4);

    uint32_t buf = 0;
    int bits = 0;
    for (char c : input) {
        int v = val_of(c);
        if (v < 0) return false;
        buf = (buf << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buf >> bits) & 0xffU));
        }
    }
    return true;
}

std::string hex_encode(std::span<const uint8_t> data) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (uint8_t b : data) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0f]);
    }
    return out;
}

bool hex_decode(std::string_view hex, std::vector<uint8_t>& out) {
    if (hex.size() % 2 != 0) return false;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    out.clear();
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        int hi = nib(hex[i]);
        int lo = nib(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

std::string build_canonical_aad(
    std::string_view kid,
    uint64_t timestamp_ms,
    std::string_view app_id,
    std::string_view attest_provider,
    std::string_view attest_key_id
) {
    auto forbid_ctrl = [](std::string_view s) {
        for (char c : s) {
            if (c == '\r' || c == '\n' || c == '\0') {
                throw std::invalid_argument("control character forbidden in canonical AAD");
            }
        }
    };
    forbid_ctrl(kid);
    forbid_ctrl(app_id);
    forbid_ctrl(attest_provider);
    forbid_ctrl(attest_key_id);

    std::string aad = "odskit-v1\n";
    aad += kid;
    aad.push_back('\n');
    aad += std::to_string(timestamp_ms);
    aad.push_back('\n');
    aad += app_id;
    aad.push_back('\n');
    aad += attest_provider;
    aad.push_back('\n');
    aad += attest_key_id;
    return aad;
}

std::array<uint8_t, 32> compute_probe_response(
    std::string_view nonce,
    uint64_t probe_mask,
    uint64_t integrity_flags,
    bool libc_syscall_consistent,
    const std::array<uint8_t, 16>& simhash_128
) {
    uint8_t msg[16 + 8 + 1 + 16];
    std::memcpy(msg, "odskit-probe-v1:", 16);
    store_be64(msg + 16, integrity_flags & probe_mask);
    msg[24] = libc_syscall_consistent ? 1U : 0U;
    std::memcpy(msg + 25, simhash_128.data(), 16);

    return hmac_sha256(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(nonce.data()), nonce.size()),
        std::span<const uint8_t>(msg, sizeof(msg))
    );
}

std::string seal_envelope_with_ephemeral(
    std::string_view kid,
    const std::array<uint8_t, 32>& recipient_pk,
    const std::array<uint8_t, 32>& ephemeral_sk,
    uint64_t timestamp_ms,
    std::string_view app_id,
    std::string_view attest_provider,
    std::string_view attest_key_id,
    std::span<const uint8_t> plaintext_cbor,
    std::string_view deployment_salt
) {
    if (kid.empty() || kid.size() > 32) {
        throw std::invalid_argument("kid must be 1..32 bytes");
    }
    const auto pk_e = x25519_base(ephemeral_sk);
    std::array<uint8_t, 32> dh{};
    if (!x25519(dh, ephemeral_sk, recipient_pk)) {
        throw std::runtime_error("invalid X25519 recipient public key");
    }

    uint8_t kem_context[64];
    std::memcpy(kem_context, pk_e.data(), 32);
    std::memcpy(kem_context + 32, recipient_pk.data(), 32);

    std::string effective_salt(deployment_salt);
#ifdef ODSKIT_DEPLOYMENT_SALT
    if (effective_salt.empty()) {
        effective_salt = ODSKIT_DEPLOYMENT_SALT;
    }
#endif
    std::string hkdf_salt = "odskit-v1-kem";
    if (!effective_salt.empty()) {
        hkdf_salt += ":";
        hkdf_salt += effective_salt;
    }
    auto prk = hkdf_extract_sha256(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(hkdf_salt.data()), hkdf_salt.size()),
        dh
    );

    auto make_info = [&](std::string_view prefix) {
        std::vector<uint8_t> info;
        info.reserve(prefix.size() + 64);
        info.insert(info.end(), prefix.begin(), prefix.end());
        info.insert(info.end(), kem_context, kem_context + 64);
        return info;
    };

    auto key_vec = hkdf_expand_sha256(prk, make_info("odskit-v1-key"), 32);
    auto nonce_vec = hkdf_expand_sha256(prk, make_info("odskit-v1-nonce"), 12);

    std::array<uint8_t, 32> aead_key{};
    std::array<uint8_t, 12> aead_nonce{};
    std::memcpy(aead_key.data(), key_vec.data(), 32);
    std::memcpy(aead_nonce.data(), nonce_vec.data(), 12);

    std::string aad_str = build_canonical_aad(kid, timestamp_ms, app_id, attest_provider, attest_key_id);
    auto ct = chacha20_poly1305_seal(
        aead_key,
        aead_nonce,
        plaintext_cbor,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(aad_str.data()), aad_str.size())
    );

    std::vector<uint8_t> frame;
    frame.reserve(1 + 1 + kid.size() + 8 + 32 + ct.size());
    frame.push_back(0x01);
    frame.push_back(static_cast<uint8_t>(kid.size()));
    frame.insert(frame.end(), kid.begin(), kid.end());
    uint8_t ts_be[8];
    store_be64(ts_be, timestamp_ms);
    frame.insert(frame.end(), ts_be, ts_be + 8);
    frame.insert(frame.end(), pk_e.begin(), pk_e.end());
    frame.insert(frame.end(), ct.begin(), ct.end());

    return base64url_encode_nopad(frame);
}

std::string seal_envelope(
    std::string_view kid,
    const std::array<uint8_t, 32>& recipient_pk,
    uint64_t timestamp_ms,
    std::string_view app_id,
    std::string_view attest_provider,
    std::string_view attest_key_id,
    std::span<const uint8_t> plaintext_cbor,
    std::string_view deployment_salt
) {
    std::array<uint8_t, 32> sk_e{};
    if (!random_bytes(sk_e)) {
        throw std::runtime_error("CSPRNG failure generating ephemeral X25519 key");
    }
    return seal_envelope_with_ephemeral(
        kid, recipient_pk, sk_e, timestamp_ms, app_id, attest_provider, attest_key_id, plaintext_cbor, deployment_salt
    );
}

} // namespace odskit::crypto
