#pragma once

#include <string_view>

#include "odskit/types.hpp"

namespace odskit {

namespace detail {
uint64_t inspect_proc_status_text(std::string_view status_text) noexcept;
uint64_t inspect_proc_maps_text(std::string_view maps_text) noexcept;
uint64_t inspect_mountinfo_text(std::string_view mount_text) noexcept;
bool is_vpn_iface_name(std::string_view name) noexcept;
} // namespace detail

/// Executes non-crashing POSIX / ARM64 / Linux / Darwin runtime integrity probes.
IntegrityReport probe_runtime_integrity(uint64_t platform_extra_flags = 0);

} // namespace odskit
