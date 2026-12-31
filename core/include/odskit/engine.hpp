#pragma once

#include <chrono>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "odskit/ring_buffer.hpp"
#include "odskit/types.hpp"

namespace odskit {

class Engine {
public:
    explicit Engine(EngineConfig config);

    /// Wait-free O(1) UI-thread safe telemetry ingestion (< 0.5 us).
    void push_touch(const TouchEvent& ev) noexcept;
    void push_imu(const ImuSample& sample) noexcept;
    void push_key(const KeyEvent& ev) noexcept;

    /// Platform collectors update static/semi-static device & session state.
    void set_hardware_profile(HardwareProfile profile);
    void set_persistence_anchors(PersistenceAnchors anchors);
    void set_platform_integrity_flags(uint64_t extra_flags);
    void set_session_context(SessionContext ctx);
    void record_app_background_switch();
    void set_probe_challenge(ProbeChallenge challenge);

    /// Snapshots current behavioral window + integrity probes, binds AttestKit key_id into AAD,
    /// and returns a BASE64URL_NOPAD odskit-hpke-v1 wire string ready for X-ODS-Telemetry.
    std::string collect_and_seal(
        std::string_view action,
        const AttestBinding& attest = {},
        uint64_t now_unix_ms = 0
    );

    /// Inspect latest computed behavioral summary (useful for local diagnostics / unit tests).
    BehavioralSummary snapshot_behavioral();

private:
    void drain_ring_buffers_locked();

    EngineConfig config_;
    uint64_t start_monotonic_ms_{0};
    uint64_t last_interaction_monotonic_ms_{0};

    SpscRingBuffer<TouchEvent, 2048> touch_ring_;
    SpscRingBuffer<ImuSample, 2048> imu_ring_;
    SpscRingBuffer<KeyEvent, 512> key_ring_;

    std::mutex state_mu_;
    std::vector<TouchEvent> touch_window_;
    std::vector<ImuSample> imu_window_;
    std::vector<KeyEvent> key_window_;

    HardwareProfile hw_;
    PersistenceAnchors anchors_;
    uint64_t platform_extra_flags_{0};
    SessionContext session_ctx_;
    std::vector<uint64_t> switch_timestamps_ms_;
    ProbeChallenge active_probe_{};
};

} // namespace odskit
