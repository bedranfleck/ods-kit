#pragma once

#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "odskit/types.hpp"

namespace odskit::cbor {

class Encoder {
public:
    void write_uint(uint64_t val);
    void write_int(int64_t val);
    void write_bool(bool val);
    void write_float64(double val);
    void write_bytes(std::span<const uint8_t> bytes);
    void write_text(std::string_view text);
    void write_array_header(std::size_t count);
    void write_map_header(std::size_t count);

    const std::vector<uint8_t>& bytes() const noexcept { return buf_; }
    std::vector<uint8_t> take() noexcept { return std::move(buf_); }

private:
    void write_type_and_arg(uint8_t major_type, uint64_t arg);
    std::vector<uint8_t> buf_;
};

std::vector<uint8_t> encode_telemetry_payload(
    const std::array<uint8_t, 16>& frame_nonce,
    std::string_view action,
    std::string_view sdk_version,
    const HardwareProfile& hw,
    const std::array<uint8_t, 16>& simhash_128,
    const PersistenceAnchors& anchors,
    const IntegrityReport& integrity,
    const BehavioralSummary& behavioral,
    const SessionContext& ctx,
    const ProbeChallenge* probe_challenge = nullptr,
    std::span<const uint8_t> probe_response = {}
);

} // namespace odskit::cbor
