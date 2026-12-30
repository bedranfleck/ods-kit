#pragma once

#include <array>
#include <cstdint>

#include "odskit/types.hpp"

namespace odskit {

/// Computes the normative 128-bit weighted Hardware SimHash (odskit-simhash-v1).
std::array<uint8_t, 16> compute_hardware_simhash128(const HardwareProfile& hw);

/// Computes bit-level Hamming distance [0..128] between two 128-bit SimHashes.
uint32_t hamming_distance128(const std::array<uint8_t, 16>& a, const std::array<uint8_t, 16>& b) noexcept;

} // namespace odskit
