#include "odskit/simhash.hpp"

#include <bit>
#include <cctype>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

#include "odskit/crypto.hpp"

namespace odskit {

namespace {

std::string trim_lower(std::string_view s) {
    std::size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    std::size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    std::string out;
    out.reserve(end - start);
    for (std::size_t i = start; i < end; ++i) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(s[i]))));
    }
    return out;
}

} // namespace

std::array<uint8_t, 16> compute_hardware_simhash128(const HardwareProfile& hw) {
    std::vector<std::tuple<std::string, std::string, int32_t>> tokens;
    tokens.reserve(9);

    if (auto v = trim_lower(hw.os_type); !v.empty()) {
        tokens.emplace_back("os", std::move(v), 3);
    }
    if (auto v = trim_lower(hw.device_model); !v.empty()) {
        tokens.emplace_back("model", std::move(v), 4);
    }
    if (hw.cpu_cores > 0) {
        tokens.emplace_back("cores", std::to_string(hw.cpu_cores), 2);
    }
    if (hw.ram_mb_bucket > 0) {
        tokens.emplace_back("ram", std::to_string(hw.ram_mb_bucket), 2);
    }
    if (hw.storage_gb_bucket > 0) {
        tokens.emplace_back("storage", std::to_string(hw.storage_gb_bucket), 2);
    }
    if (hw.screen_width > 0 && hw.screen_height > 0) {
        std::string scr = std::to_string(hw.screen_width) + "x" +
                          std::to_string(hw.screen_height) + "@" +
                          std::to_string(hw.refresh_hz);
        tokens.emplace_back("screen", std::move(scr), 3);
    }
    if (auto v = trim_lower(hw.gpu_renderer); !v.empty()) {
        tokens.emplace_back("gpu", std::move(v), 3);
    }
    tokens.emplace_back("tz", std::to_string(hw.timezone_offset_min), 1);
    if (auto v = trim_lower(hw.locale); !v.empty()) {
        tokens.emplace_back("locale", std::move(v), 1);
    }

    int32_t acc[128] = {0};
    for (const auto& [k, v, w] : tokens) {
        std::string msg = "odskit-lsh-v1:" + k + "=" + v;
        auto digest = crypto::sha256_str(msg);
        for (int i = 0; i < 128; ++i) {
            int byte_idx = i / 8;
            uint8_t bit_mask = static_cast<uint8_t>(1U << (7 - (i % 8)));
            if ((digest[byte_idx] & bit_mask) != 0) {
                acc[i] += w;
            } else {
                acc[i] -= w;
            }
        }
    }

    std::array<uint8_t, 16> out{};
    for (int i = 0; i < 128; ++i) {
        if (acc[i] > 0) {
            out[i / 8] |= static_cast<uint8_t>(1U << (7 - (i % 8)));
        }
    }
    return out;
}

uint32_t hamming_distance128(const std::array<uint8_t, 16>& a, const std::array<uint8_t, 16>& b) noexcept {
    uint32_t dist = 0;
    for (std::size_t i = 0; i < 16; ++i) {
        dist += static_cast<uint32_t>(std::popcount(static_cast<uint8_t>(a[i] ^ b[i])));
    }
    return dist;
}

} // namespace odskit
