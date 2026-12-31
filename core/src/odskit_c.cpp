#include "odskit/odskit_c.h"

#include <cstdlib>
#include <cstring>
#include <memory>

#include "odskit/engine.hpp"

struct odskit_engine_t {
    std::unique_ptr<odskit::Engine> impl;
};

namespace {

std::string safe_str(const char* s) {
    return (s != nullptr) ? std::string(s) : std::string();
}

} // namespace

extern "C" {

odskit_engine_t* odskit_engine_create(const odskit_config_t* cfg) {
    if (cfg == nullptr || cfg->app_id == nullptr || cfg->key_id == nullptr || cfg->server_public_key == nullptr) {
        return nullptr;
    }
    try {
        odskit::EngineConfig cpp_cfg;
        cpp_cfg.app_id = cfg->app_id;
        cpp_cfg.key_id = cfg->key_id;
        std::memcpy(cpp_cfg.server_public_key.data(), cfg->server_public_key, 32);
        if (cfg->sdk_version != nullptr && cfg->sdk_version[0] != '\0') {
            cpp_cfg.sdk_version = cfg->sdk_version;
        }
        auto* handle = new odskit_engine_t();
        handle->impl = std::make_unique<odskit::Engine>(std::move(cpp_cfg));
        return handle;
    } catch (...) {
        return nullptr;
    }
}

void odskit_engine_destroy(odskit_engine_t* engine) {
    delete engine;
}

void odskit_engine_set_hardware(odskit_engine_t* engine, const odskit_hardware_t* hw) {
    if (engine == nullptr || hw == nullptr) return;
    odskit::HardwareProfile p;
    p.os_type = safe_str(hw->os_type);
    p.os_version = safe_str(hw->os_version);
    p.device_model = safe_str(hw->device_model);
    p.cpu_cores = hw->cpu_cores;
    p.ram_mb_bucket = hw->ram_mb_bucket;
    p.storage_gb_bucket = hw->storage_gb_bucket;
    p.screen_width = hw->screen_width;
    p.screen_height = hw->screen_height;
    p.refresh_hz = hw->refresh_hz;
    p.gpu_renderer = safe_str(hw->gpu_renderer);
    p.timezone_offset_min = hw->timezone_offset_min;
    p.locale = safe_str(hw->locale);
    engine->impl->set_hardware_profile(std::move(p));
}

void odskit_engine_set_anchors(odskit_engine_t* engine, const odskit_anchors_t* anchors) {
    if (engine == nullptr || anchors == nullptr) return;
    odskit::PersistenceAnchors a;
    a.keychain_or_blockstore_id = safe_str(anchors->keychain_or_blockstore_id);
    a.drm_device_id = safe_str(anchors->drm_device_id);
    a.vendor_id = safe_str(anchors->vendor_id);
    engine->impl->set_persistence_anchors(std::move(a));
}

void odskit_engine_set_platform_flags(odskit_engine_t* engine, uint64_t extra_flags) {
    if (engine == nullptr) return;
    engine->impl->set_platform_integrity_flags(extra_flags);
}

void odskit_engine_set_context(odskit_engine_t* engine, bool voice_call_active, bool screen_captured) {
    if (engine == nullptr) return;
    odskit::SessionContext ctx;
    ctx.voice_call_active = voice_call_active;
    ctx.screen_captured = screen_captured;
    engine->impl->set_session_context(ctx);
}

void odskit_engine_record_app_switch(odskit_engine_t* engine) {
    if (engine == nullptr) return;
    engine->impl->record_app_background_switch();
}

void odskit_engine_push_touch(
    odskit_engine_t* engine,
    int32_t pointer_id,
    uint8_t phase,
    float x,
    float y,
    float pressure,
    float major_axis,
    float minor_axis,
    uint64_t timestamp_us
) {
    if (engine == nullptr || phase > 3) return;
    odskit::TouchEvent ev;
    ev.pointer_id = pointer_id;
    ev.phase = static_cast<odskit::TouchPhase>(phase);
    ev.x = x;
    ev.y = y;
    ev.pressure = pressure;
    ev.major_axis = major_axis;
    ev.minor_axis = minor_axis;
    ev.timestamp_us = timestamp_us;
    engine->impl->push_touch(ev);
}

void odskit_engine_push_imu(
    odskit_engine_t* engine,
    float ax,
    float ay,
    float az,
    float gx,
    float gy,
    float gz,
    uint64_t timestamp_us
) {
    if (engine == nullptr) return;
    odskit::ImuSample s{ax, ay, az, gx, gy, gz, timestamp_us};
    engine->impl->push_imu(s);
}

void odskit_engine_push_key(
    odskit_engine_t* engine,
    uint8_t char_class,
    uint8_t provenance,
    bool sensitive_field,
    uint64_t down_timestamp_us,
    uint64_t up_timestamp_us
) {
    if (engine == nullptr || char_class > 5 || provenance > 3) return;
    odskit::KeyEvent k;
    k.char_class = static_cast<odskit::CharClass>(char_class);
    k.provenance = static_cast<odskit::InputProvenance>(provenance);
    k.sensitive_field = sensitive_field;
    k.down_timestamp_us = down_timestamp_us;
    k.up_timestamp_us = up_timestamp_us;
    engine->impl->push_key(k);
}

void odskit_engine_set_probe_challenge(
    odskit_engine_t* engine,
    const char* challenge_id,
    const char* nonce,
    uint64_t probe_mask
) {
    if (engine == nullptr) return;
    odskit::ProbeChallenge ch;
    ch.challenge_id = safe_str(challenge_id);
    ch.nonce = safe_str(nonce);
    ch.probe_mask = probe_mask;
    engine->impl->set_probe_challenge(std::move(ch));
}

char* odskit_engine_collect_and_seal(
    odskit_engine_t* engine,
    const char* action,
    const char* attest_provider,
    const char* attest_key_id,
    uint64_t now_unix_ms
) {
    if (engine == nullptr || action == nullptr) return nullptr;
    try {
        odskit::AttestBinding binding;
        binding.provider = safe_str(attest_provider);
        binding.key_id = safe_str(attest_key_id);
        std::string sealed = engine->impl->collect_and_seal(action, binding, now_unix_ms);
        char* out = static_cast<char*>(std::malloc(sealed.size() + 1));
        if (out == nullptr) return nullptr;
        std::memcpy(out, sealed.data(), sealed.size() + 1);
        return out;
    } catch (...) {
        return nullptr;
    }
}

void odskit_string_free(char* str) {
    std::free(str);
}

} // extern "C"
