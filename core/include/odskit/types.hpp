#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace odskit {

enum class TouchPhase : uint8_t {
    Down = 0,
    Move = 1,
    Up = 2,
    Cancel = 3,
};

struct TouchEvent {
    int32_t pointer_id{0};
    TouchPhase phase{TouchPhase::Down};
    float x{0.0f};
    float y{0.0f};
    float pressure{0.0f};
    float major_axis{0.0f};
    float minor_axis{0.0f};
    uint64_t timestamp_us{0};
};

struct ImuSample {
    float ax{0.0f};
    float ay{0.0f};
    float az{0.0f};
    float gx{0.0f};
    float gy{0.0f};
    float gz{0.0f};
    uint64_t timestamp_us{0};
};

enum class CharClass : uint8_t {
    Alpha = 0,
    Digit = 1,
    Symbol = 2,
    Backspace = 3,
    Enter = 4,
    Other = 5,
};

enum class InputProvenance : uint8_t {
    Typed = 0,
    Paste = 1,
    Autofill = 2,
    Programmatic = 3,
};

struct KeyEvent {
    CharClass char_class{CharClass::Alpha};
    InputProvenance provenance{InputProvenance::Typed};
    bool sensitive_field{false};
    uint64_t down_timestamp_us{0};
    uint64_t up_timestamp_us{0};
};

struct HardwareProfile {
    std::string os_type;       // "ios", "android", "harmonyos"
    std::string os_version;    // e.g. "18.2", "16"
    std::string device_model;  // e.g. "Pixel 9 Pro"
    uint32_t cpu_cores{0};
    uint32_t ram_mb_bucket{0};
    uint32_t storage_gb_bucket{0};
    uint32_t screen_width{0};
    uint32_t screen_height{0};
    uint32_t refresh_hz{0};
    std::string gpu_renderer;
    int32_t timezone_offset_min{0};
    std::string locale;
};

struct PersistenceAnchors {
    std::string keychain_or_blockstore_id;
    std::string drm_device_id;
    std::string vendor_id;
};

namespace IntegrityFlag {
constexpr uint64_t RootOrJailbreak                 = 1ULL << 0;
constexpr uint64_t EmulatorOrSimulator             = 1ULL << 1;
constexpr uint64_t DebuggerAttached                = 1ULL << 2;
constexpr uint64_t FridaOrInstrumentation          = 1ULL << 3;
constexpr uint64_t InlineHookOrSyscallDiff         = 1ULL << 4;
constexpr uint64_t AppClonerOrVirtualContainer     = 1ULL << 5;
constexpr uint64_t AppSignatureTampered            = 1ULL << 6;
constexpr uint64_t VpnActive                       = 1ULL << 7;
constexpr uint64_t ProxyOrUserCaDetected           = 1ULL << 8;
constexpr uint64_t MockLocationDetected            = 1ULL << 9;
constexpr uint64_t AccessibilityGestureService     = 1ULL << 10;
constexpr uint64_t BinaryTranslationDetected       = 1ULL << 11;
} // namespace IntegrityFlag

struct IntegrityReport {
    uint64_t flags{0};
    bool libc_syscall_consistent{true};
};

struct BehavioralSummary {
    uint32_t touch_count{0};
    uint32_t swipe_count{0};
    uint32_t keystroke_count{0};
    double velocity_p50{0.0};
    double velocity_p90{0.0};
    double jerk_p90{0.0};
    double jerk_std{0.0};
    double chord_to_arc_mean{0.0};
    double contact_area_std{0.0};
    double tap_dwell_p50_ms{0.0};
    double tap_dwell_std_ms{0.0};
    double touch_imu_correlation{0.0};
    double imu_noise_floor_rad_s{0.0};
    double tremor_energy_8_12hz{0.0};
    double key_hold_p50_ms{0.0};
    double key_flight_p50_ms{0.0};
    double key_flight_std_ms{0.0};
    double backspace_ratio{0.0};
    uint32_t paste_sensitive_count{0};
    uint32_t autofill_count{0};
    uint32_t programmatic_injection_count{0};
    std::array<double, 32> embedding_32{};
};

struct SessionContext {
    bool voice_call_active{false};
    bool screen_captured{false};
    uint32_t app_switch_count_60s{0};
    uint64_t session_duration_ms{0};
    uint64_t hesitation_ms{0};
};

struct AttestBinding {
    std::string provider; // e.g., "ios_app_attest", "android_key_attestation", ""
    std::string key_id;   // Base64url-unpadded AttestKit key_id or ""
};

struct ProbeChallenge {
    std::string challenge_id;
    std::string nonce;
    uint64_t probe_mask{0};
};

struct EngineConfig {
    std::string app_id;
    std::string key_id; // Server HPKE recipient kid, e.g. "k1"
    std::array<uint8_t, 32> server_public_key{};
    std::string sdk_version{"0.1.0"};
    std::string deployment_salt{};
};

} // namespace odskit
