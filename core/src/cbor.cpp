#include "odskit/cbor.hpp"

#include <bit>
#include <cstring>

namespace odskit::cbor {

void Encoder::write_type_and_arg(uint8_t major_type, uint64_t arg) {
    const uint8_t mt = static_cast<uint8_t>(major_type << 5);
    if (arg < 24ULL) {
        buf_.push_back(static_cast<uint8_t>(mt | arg));
    } else if (arg <= 0xffULL) {
        buf_.push_back(static_cast<uint8_t>(mt | 24U));
        buf_.push_back(static_cast<uint8_t>(arg));
    } else if (arg <= 0xffffULL) {
        buf_.push_back(static_cast<uint8_t>(mt | 25U));
        buf_.push_back(static_cast<uint8_t>((arg >> 8) & 0xffU));
        buf_.push_back(static_cast<uint8_t>(arg & 0xffU));
    } else if (arg <= 0xffffffffULL) {
        buf_.push_back(static_cast<uint8_t>(mt | 26U));
        for (int i = 3; i >= 0; --i) {
            buf_.push_back(static_cast<uint8_t>((arg >> (8 * i)) & 0xffU));
        }
    } else {
        buf_.push_back(static_cast<uint8_t>(mt | 27U));
        for (int i = 7; i >= 0; --i) {
            buf_.push_back(static_cast<uint8_t>((arg >> (8 * i)) & 0xffU));
        }
    }
}

void Encoder::write_uint(uint64_t val) {
    write_type_and_arg(0, val);
}

void Encoder::write_int(int64_t val) {
    if (val >= 0) {
        write_type_and_arg(0, static_cast<uint64_t>(val));
    } else {
        write_type_and_arg(1, static_cast<uint64_t>(-1 - val));
    }
}

void Encoder::write_bool(bool val) {
    buf_.push_back(val ? 0xf5U : 0xf4U);
}

void Encoder::write_float64(double val) {
    buf_.push_back(0xfbU);
    uint64_t bits = std::bit_cast<uint64_t>(val);
    for (int i = 7; i >= 0; --i) {
        buf_.push_back(static_cast<uint8_t>((bits >> (8 * i)) & 0xffU));
    }
}

void Encoder::write_bytes(std::span<const uint8_t> bytes) {
    write_type_and_arg(2, bytes.size());
    buf_.insert(buf_.end(), bytes.begin(), bytes.end());
}

void Encoder::write_text(std::string_view text) {
    write_type_and_arg(3, text.size());
    buf_.insert(buf_.end(), text.begin(), text.end());
}

void Encoder::write_array_header(std::size_t count) {
    write_type_and_arg(4, count);
}

void Encoder::write_map_header(std::size_t count) {
    write_type_and_arg(5, count);
}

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
    const ProbeChallenge* probe_challenge,
    std::span<const uint8_t> probe_response
) {
    const bool has_probe = (probe_challenge != nullptr && !probe_challenge->challenge_id.empty() && !probe_response.empty());
    Encoder enc;
    enc.write_map_header(has_probe ? 13 : 10);

    // 1: frame_nonce
    enc.write_uint(1);
    enc.write_bytes(frame_nonce);

    // 2: action
    enc.write_uint(2);
    enc.write_text(action);

    // 3: sdk_version
    enc.write_uint(3);
    enc.write_text(sdk_version);

    // 4: os_type
    enc.write_uint(4);
    enc.write_text(hw.os_type);

    // 5: os_version
    enc.write_uint(5);
    enc.write_text(hw.os_version);

    // 6: hardware map (11 fields)
    enc.write_uint(6);
    enc.write_map_header(11);
    enc.write_uint(1);  enc.write_bytes(simhash_128);
    enc.write_uint(2);  enc.write_text(hw.device_model);
    enc.write_uint(3);  enc.write_uint(hw.cpu_cores);
    enc.write_uint(4);  enc.write_uint(hw.ram_mb_bucket);
    enc.write_uint(5);  enc.write_uint(hw.storage_gb_bucket);
    enc.write_uint(6);  enc.write_uint(hw.screen_width);
    enc.write_uint(7);  enc.write_uint(hw.screen_height);
    enc.write_uint(8);  enc.write_uint(hw.refresh_hz);
    enc.write_uint(9);  enc.write_text(hw.gpu_renderer);
    enc.write_uint(10); enc.write_int(hw.timezone_offset_min);
    enc.write_uint(11); enc.write_text(hw.locale);

    // 7: anchors map (3 fields)
    enc.write_uint(7);
    enc.write_map_header(3);
    enc.write_uint(1); enc.write_text(anchors.keychain_or_blockstore_id);
    enc.write_uint(2); enc.write_text(anchors.drm_device_id);
    enc.write_uint(3); enc.write_text(anchors.vendor_id);

    // 8: integrity map (2 fields)
    enc.write_uint(8);
    enc.write_map_header(2);
    enc.write_uint(1); enc.write_uint(integrity.flags);
    enc.write_uint(2); enc.write_bool(integrity.libc_syscall_consistent);

    // 9: behavioral map (22 fields)
    enc.write_uint(9);
    enc.write_map_header(22);
    enc.write_uint(1);  enc.write_uint(behavioral.touch_count);
    enc.write_uint(2);  enc.write_uint(behavioral.swipe_count);
    enc.write_uint(3);  enc.write_uint(behavioral.keystroke_count);
    enc.write_uint(4);  enc.write_float64(behavioral.velocity_p50);
    enc.write_uint(5);  enc.write_float64(behavioral.velocity_p90);
    enc.write_uint(6);  enc.write_float64(behavioral.jerk_p90);
    enc.write_uint(7);  enc.write_float64(behavioral.jerk_std);
    enc.write_uint(8);  enc.write_float64(behavioral.chord_to_arc_mean);
    enc.write_uint(9);  enc.write_float64(behavioral.contact_area_std);
    enc.write_uint(10); enc.write_float64(behavioral.tap_dwell_p50_ms);
    enc.write_uint(11); enc.write_float64(behavioral.tap_dwell_std_ms);
    enc.write_uint(12); enc.write_float64(behavioral.touch_imu_correlation);
    enc.write_uint(13); enc.write_float64(behavioral.imu_noise_floor_rad_s);
    enc.write_uint(14); enc.write_float64(behavioral.tremor_energy_8_12hz);
    enc.write_uint(15); enc.write_float64(behavioral.key_hold_p50_ms);
    enc.write_uint(16); enc.write_float64(behavioral.key_flight_p50_ms);
    enc.write_uint(17); enc.write_float64(behavioral.key_flight_std_ms);
    enc.write_uint(18); enc.write_float64(behavioral.backspace_ratio);
    enc.write_uint(19); enc.write_uint(behavioral.paste_sensitive_count);
    enc.write_uint(20); enc.write_uint(behavioral.autofill_count);
    enc.write_uint(21); enc.write_uint(behavioral.programmatic_injection_count);
    enc.write_uint(22);
    enc.write_array_header(32);
    for (double v : behavioral.embedding_32) {
        enc.write_float64(v);
    }

    // 10: context map (5 fields)
    enc.write_uint(10);
    enc.write_map_header(5);
    enc.write_uint(1); enc.write_bool(ctx.voice_call_active);
    enc.write_uint(2); enc.write_bool(ctx.screen_captured);
    enc.write_uint(3); enc.write_uint(ctx.app_switch_count_60s);
    enc.write_uint(4); enc.write_uint(ctx.session_duration_ms);
    enc.write_uint(5); enc.write_uint(ctx.hesitation_ms);

    if (has_probe) {
        enc.write_uint(11); enc.write_bytes(probe_response);
        enc.write_uint(12); enc.write_text(probe_challenge->challenge_id);
        enc.write_uint(13); enc.write_text(probe_challenge->nonce);
    }

    return enc.take();
}

} // namespace odskit::cbor
