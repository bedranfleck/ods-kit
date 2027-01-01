#include "odskit/engine.hpp"

#include <algorithm>
#include <chrono>
#include <stdexcept>

#include "odskit/behavioral.hpp"
#include "odskit/cbor.hpp"
#include "odskit/crypto.hpp"
#include "odskit/integrity.hpp"
#include "odskit/simhash.hpp"

namespace odskit {

namespace {

uint64_t monotonic_ms() noexcept {
    auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(now).count());
}

uint64_t wall_unix_ms() noexcept {
    auto now = std::chrono::system_clock::now().time_since_epoch();
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(now).count());
}

} // namespace

Engine::Engine(EngineConfig config)
    : config_(std::move(config)),
      start_monotonic_ms_(monotonic_ms()),
      last_interaction_monotonic_ms_(start_monotonic_ms_) {
    if (config_.app_id.empty()) {
        throw std::invalid_argument("EngineConfig.app_id must not be empty");
    }
    if (config_.key_id.empty()) {
        throw std::invalid_argument("EngineConfig.key_id must not be empty");
    }
    touch_window_.reserve(2048);
    imu_window_.reserve(2048);
    key_window_.reserve(512);
}

void Engine::push_touch(const TouchEvent& ev) noexcept {
    touch_ring_.try_push(ev);
}

void Engine::push_imu(const ImuSample& sample) noexcept {
    imu_ring_.try_push(sample);
}

void Engine::push_key(const KeyEvent& ev) noexcept {
    key_ring_.try_push(ev);
}

void Engine::set_hardware_profile(HardwareProfile profile) {
    std::lock_guard<std::mutex> lock(state_mu_);
    hw_ = std::move(profile);
}

void Engine::set_persistence_anchors(PersistenceAnchors anchors) {
    std::lock_guard<std::mutex> lock(state_mu_);
    anchors_ = std::move(anchors);
}

void Engine::set_platform_integrity_flags(uint64_t extra_flags) {
    std::lock_guard<std::mutex> lock(state_mu_);
    platform_extra_flags_ = extra_flags;
}

void Engine::set_session_context(SessionContext ctx) {
    std::lock_guard<std::mutex> lock(state_mu_);
    session_ctx_.voice_call_active = ctx.voice_call_active;
    session_ctx_.screen_captured = ctx.screen_captured;
}

void Engine::record_app_background_switch() {
    std::lock_guard<std::mutex> lock(state_mu_);
    switch_timestamps_ms_.push_back(monotonic_ms());
}

void Engine::set_probe_challenge(ProbeChallenge challenge) {
    std::lock_guard<std::mutex> lock(state_mu_);
    active_probe_ = std::move(challenge);
}

void Engine::drain_ring_buffers_locked() {
    const std::size_t prev_touches = touch_window_.size();
    const std::size_t prev_keys = key_window_.size();

    touch_ring_.drain_to(touch_window_, 2048);
    imu_ring_.drain_to(imu_window_, 2048);
    key_ring_.drain_to(key_window_, 512);

    if (touch_window_.size() != prev_touches || key_window_.size() != prev_keys) {
        last_interaction_monotonic_ms_ = monotonic_ms();
    }
}

BehavioralSummary Engine::snapshot_behavioral() {
    std::lock_guard<std::mutex> lock(state_mu_);
    drain_ring_buffers_locked();
    return extract_behavioral_summary(touch_window_, imu_window_, key_window_);
}

std::string Engine::collect_and_seal(
    std::string_view action,
    const AttestBinding& attest,
    uint64_t now_unix_ms
) {
    if (action.empty()) {
        throw std::invalid_argument("action must not be empty");
    }
    const uint64_t ts_ms = (now_unix_ms > 0) ? now_unix_ms : wall_unix_ms();
    const uint64_t mono_now = monotonic_ms();

    HardwareProfile hw_copy;
    PersistenceAnchors anchors_copy;
    SessionContext ctx_copy;
    BehavioralSummary beh;
    ProbeChallenge probe_copy;
    uint64_t extra_flags = 0;

    {
        std::lock_guard<std::mutex> lock(state_mu_);
        drain_ring_buffers_locked();

        // Prune app switches older than 60s
        switch_timestamps_ms_.erase(
            std::remove_if(
                switch_timestamps_ms_.begin(),
                switch_timestamps_ms_.end(),
                [mono_now](uint64_t t) { return mono_now > t + 60000ULL; }
            ),
            switch_timestamps_ms_.end()
        );

        hw_copy = hw_;
        anchors_copy = anchors_;
        extra_flags = platform_extra_flags_;
        ctx_copy = session_ctx_;
        ctx_copy.app_switch_count_60s = static_cast<uint32_t>(switch_timestamps_ms_.size());
        ctx_copy.session_duration_ms = (mono_now >= start_monotonic_ms_) ? (mono_now - start_monotonic_ms_) : 0;
        ctx_copy.hesitation_ms = (mono_now >= last_interaction_monotonic_ms_) ? (mono_now - last_interaction_monotonic_ms_) : 0;

        beh = extract_behavioral_summary(touch_window_, imu_window_, key_window_);
        probe_copy = active_probe_;
        active_probe_ = {}; // Consume single-use probe challenge on seal
    }

    const auto simhash = compute_hardware_simhash128(hw_copy);
    const auto integrity = probe_runtime_integrity(extra_flags);

    std::array<uint8_t, 16> frame_nonce{};
    if (!crypto::random_bytes(frame_nonce)) {
        throw std::runtime_error("CSPRNG failure generating frame_nonce");
    }

    std::array<uint8_t, 32> probe_digest{};
    std::span<const uint8_t> probe_span{};
    const ProbeChallenge* probe_ptr = nullptr;
    if (!probe_copy.challenge_id.empty() && !probe_copy.nonce.empty()) {
        probe_digest = crypto::compute_probe_response(
            probe_copy.nonce,
            probe_copy.probe_mask,
            integrity.flags,
            integrity.libc_syscall_consistent,
            simhash
        );
        probe_span = probe_digest;
        probe_ptr = &probe_copy;
    }

    auto cbor_bytes = cbor::encode_telemetry_payload(
        frame_nonce,
        action,
        config_.sdk_version,
        hw_copy,
        simhash,
        anchors_copy,
        integrity,
        beh,
        ctx_copy,
        probe_ptr,
        probe_span
    );

    return crypto::seal_envelope(
        config_.key_id,
        config_.server_public_key,
        ts_ms,
        config_.app_id,
        attest.provider,
        attest.key_id,
        cbor_bytes,
        config_.deployment_salt
    );
}

} // namespace odskit
