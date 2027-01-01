#include <cassert>
#include <cmath>
#include <cstring>
#include <fstream>
#include <iostream>
#include <numbers>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "odskit/behavioral.hpp"
#include "odskit/cbor.hpp"
#include "odskit/crypto.hpp"
#include "odskit/engine.hpp"
#include "odskit/integrity.hpp"
#include "odskit/odskit_c.h"
#include "odskit/ring_buffer.hpp"
#include "odskit/simhash.hpp"

namespace {

#define REQUIRE(cond)                                                                      \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            std::cerr << "FAILED: " #cond " at " << __FILE__ << ":" << __LINE__ << "\n";  \
            std::exit(1);                                                                  \
        }                                                                                  \
    } while (0)

std::array<uint8_t, 32> hex_to_arr32(std::string_view hex) {
    std::vector<uint8_t> v;
    REQUIRE(odskit::crypto::hex_decode(hex, v) && v.size() == 32);
    std::array<uint8_t, 32> out{};
    std::memcpy(out.data(), v.data(), 32);
    return out;
}

std::string read_file(const char* path) {
    std::ifstream ifs(path);
    REQUIRE(ifs.is_open());
    std::ostringstream ss;
    ss << ifs.rdbuf();
    return ss.str();
}

std::string extract_json_str(const std::string& json, const std::string& key, std::size_t start_pos = 0) {
    std::string needle = "\"" + key + "\": \"";
    auto p = json.find(needle, start_pos);
    REQUIRE(p != std::string::npos);
    p += needle.size();
    auto end = json.find('"', p);
    REQUIRE(end != std::string::npos);
    return json.substr(p, end - p);
}

void test_crypto_and_golden_vectors() {
    // SHA-256 & large-key HMAC (> 64 bytes) + multi-block SHA-256
    auto abc = odskit::crypto::sha256_str("abc");
    REQUIRE(odskit::crypto::hex_encode(abc) ==
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    std::string long_msg(200, 'x');
    auto long_hash = odskit::crypto::sha256_str(long_msg);
    REQUIRE(long_hash[0] != 0 || long_hash[1] != 0);

    std::vector<uint8_t> long_key(80, 0x42);
    auto mac = odskit::crypto::hmac_sha256(long_key, std::span<const uint8_t>(long_key));
    REQUIRE(mac.size() == 32);

    // Base64url & hex edge cases (0, 1, 2, 3, 4 bytes + invalid)
    for (std::size_t len = 0; len <= 7; ++len) {
        std::vector<uint8_t> src(len);
        for (std::size_t i = 0; i < len; ++i) src[i] = static_cast<uint8_t>(i * 37 + 11);
        std::string b64 = odskit::crypto::base64url_encode_nopad(src);
        std::vector<uint8_t> dec;
        REQUIRE(odskit::crypto::base64url_decode_nopad(b64, dec));
        REQUIRE(dec == src);
    }
    std::vector<uint8_t> bad_out;
    REQUIRE(!odskit::crypto::base64url_decode_nopad("a", bad_out));
    REQUIRE(!odskit::crypto::base64url_decode_nopad("ab$d", bad_out));
    REQUIRE(!odskit::crypto::hex_decode("abc", bad_out));
    REQUIRE(!odskit::crypto::hex_decode("zz", bad_out));

    // ChaCha20-Poly1305 roundtrip + tamper rejection
    std::array<uint8_t, 32> key{};
    std::array<uint8_t, 12> nonce{};
    key[0] = 7; nonce[0] = 3;
    std::vector<uint8_t> pt(100, 0x5a);
    std::vector<uint8_t> aad = {1, 2, 3, 4, 5};
    auto ct = odskit::crypto::chacha20_poly1305_seal(key, nonce, pt, aad);
    std::vector<uint8_t> opened;
    REQUIRE(odskit::crypto::chacha20_poly1305_open(key, nonce, ct, aad, opened));
    REQUIRE(opened == pt);

    ct[10] ^= 0x01;
    REQUIRE(!odskit::crypto::chacha20_poly1305_open(key, nonce, ct, aad, opened));
    REQUIRE(!odskit::crypto::chacha20_poly1305_open(key, nonce, std::span<const uint8_t>(ct.data(), 8), aad, opened));

    // AAD control-character rejection
    bool threw_ctrl = false;
    try {
        (void)odskit::crypto::build_canonical_aad("k1\nbad", 100, "app", "mock", "id");
    } catch (const std::invalid_argument&) {
        threw_ctrl = true;
    }
    REQUIRE(threw_ctrl);

    // Golden Vectors from spec/vectors/golden-vectors.json
    std::string gv = read_file(ODSKIT_GOLDEN_VECTORS_PATH);
    auto pk_r = hex_to_arr32(extract_json_str(gv, "recipient_pk_hex"));
    auto sk_e = hex_to_arr32(extract_json_str(gv, "ephemeral_sk_hex"));
    auto expected_pk_e = hex_to_arr32(extract_json_str(gv, "ephemeral_pk_hex"));
    auto expected_dh = hex_to_arr32(extract_json_str(gv, "shared_secret_hex"));
    std::string kid = extract_json_str(gv, "kid");
    std::string app_id = extract_json_str(gv, "app_id");
    std::string provider = extract_json_str(gv, "attest_provider");
    std::string attest_kid = extract_json_str(gv, "attest_key_id");
    std::string pt_hex = extract_json_str(gv, "plaintext_cbor_hex");
    std::string expected_wire = extract_json_str(gv, "wire_b64url");

    REQUIRE(odskit::crypto::x25519_base(sk_e) == expected_pk_e);
    std::array<uint8_t, 32> dh{};
    REQUIRE(odskit::crypto::x25519(dh, sk_e, pk_r));
    REQUIRE(dh == expected_dh);

    // Low-order all-zero point rejection
    std::array<uint8_t, 32> zero_pt{};
    REQUIRE(!odskit::crypto::x25519(dh, sk_e, zero_pt));

    std::vector<uint8_t> pt_cbor;
    REQUIRE(odskit::crypto::hex_decode(pt_hex, pt_cbor));

    std::string actual_wire = odskit::crypto::seal_envelope_with_ephemeral(
        kid, pk_r, sk_e, 1767106800123ULL, app_id, provider, attest_kid, pt_cbor
    );
    REQUIRE(actual_wire == expected_wire);

    // SimHash 128 golden vectors
    odskit::HardwareProfile pixel{
        "android", "16", "Pixel 9 Pro", 8, 16384, 256, 1344, 2992, 120, "Mali-G715", -180, "pt-BR"
    };
    odskit::HardwareProfile pixel_reset{
        "android", "16", "Pixel 9 Pro", 8, 16384, 256, 1344, 2992, 120, "Mali-G715", 0, "en-US"
    };
    odskit::HardwareProfile iphone{
        "ios", "18.2", "iPhone17,1", 6, 8192, 256, 1206, 2622, 120, "Apple GPU Family 9", -180, "pt-BR"
    };

    auto sh_pixel = odskit::compute_hardware_simhash128(pixel);
    auto sh_pixel_reset = odskit::compute_hardware_simhash128(pixel_reset);
    auto sh_iphone = odskit::compute_hardware_simhash128(iphone);

    auto p1 = gv.find("pixel9pro_br");
    auto p2 = gv.find("pixel9pro_factory_reset_tz_locale_changed");
    auto p3 = gv.find("iphone16pro_br");
    REQUIRE(odskit::crypto::hex_encode(sh_pixel) == extract_json_str(gv, "expected_hex", p1));
    REQUIRE(odskit::crypto::hex_encode(sh_pixel_reset) == extract_json_str(gv, "expected_hex", p2));
    REQUIRE(odskit::crypto::hex_encode(sh_iphone) == extract_json_str(gv, "expected_hex", p3));

    // Same hardware after factory reset + timezone/locale change has tiny Hamming distance (<= 14)
    REQUIRE(odskit::hamming_distance128(sh_pixel, sh_pixel_reset) <= 14);
    // Distinct device family has large Hamming distance (> 30)
    REQUIRE(odskit::hamming_distance128(sh_pixel, sh_iphone) > 30);
}

void test_ring_buffer_and_cbor() {
    odskit::SpscRingBuffer<int, 8> rb;
    REQUIRE(rb.size_approx() == 0);
    for (int i = 0; i < 7; ++i) {
        REQUIRE(rb.try_push(i));
    }
    REQUIRE(!rb.try_push(99)); // Full (Capacity - 1 usable slots)
    REQUIRE(rb.size_approx() == 7);

    std::vector<int> out;
    rb.drain_to(out, 4);
    REQUIRE(out.size() == 4);
    REQUIRE(out.front() == 3 && out.back() == 6);

    // CBOR integer boundary branches (24, 255, 65535, >65535, negative)
    odskit::cbor::Encoder enc;
    enc.write_uint(10);
    enc.write_uint(200);
    enc.write_uint(50000);
    enc.write_uint(3000000000ULL);
    enc.write_uint(9000000000000ULL);
    enc.write_int(-180);
    enc.write_int(60);
    enc.write_bool(true);
    enc.write_bool(false);
    REQUIRE(enc.bytes().size() > 20);
}

void test_behavioral_human_vs_bot() {
    // 1. Genuine handheld human swipe + tap + natural typing with 60Hz IMU impulse & 10Hz micro-tremor
    std::vector<odskit::TouchEvent> human_touches;
    std::vector<odskit::ImuSample> human_imu;
    std::vector<odskit::KeyEvent> human_keys;

    uint64_t t0 = 1'000'000ULL;
    // Generate 1.5 seconds of 60Hz IMU (~90 samples, dt = 16667 us)
    for (int k = 0; k < 90; ++k) {
        uint64_t ts = t0 + static_cast<uint64_t>(k) * 16667ULL;
        float tremor = 0.025f * std::sin(2.0f * static_cast<float>(std::numbers::pi) * 10.0f * (static_cast<float>(k) / 60.0f));
        float impulse = 0.0f;
        // Inject rotational recoil right after touch down at t0 + 100ms and t0 + 700ms
        if ((ts >= t0 + 100000ULL && ts <= t0 + 135000ULL) ||
            (ts >= t0 + 700000ULL && ts <= t0 + 735000ULL)) {
            impulse = 0.24f;
        }
        human_imu.push_back({0.1f, 0.2f, 9.78f, 0.02f + tremor + impulse, 0.015f, -0.01f, ts});
    }

    // Human curved thumb swipe starting at t0 + 100ms
    for (int i = 0; i < 12; ++i) {
        odskit::TouchPhase phase = (i == 0) ? odskit::TouchPhase::Down : ((i == 11) ? odskit::TouchPhase::Up : odskit::TouchPhase::Move);
        float prog = static_cast<float>(i) / 11.0f;
        // Ease-in-out curve + arc
        float s = prog * prog * (3.0f - 2.0f * prog);
        float x = 120.0f + 260.0f * s;
        float y = 600.0f - 180.0f * s + 35.0f * std::sin(prog * static_cast<float>(std::numbers::pi));
        human_touches.push_back({
            1, phase, x, y, 0.45f + 0.2f * std::sin(prog * 3.1f),
            14.0f + 2.5f * prog, 11.0f + 1.8f * std::cos(prog),
            t0 + 100000ULL + static_cast<uint64_t>(i) * 14000ULL
        });
    }
    // Human tap at t0 + 700ms (dwell ~78ms)
    human_touches.push_back({2, odskit::TouchPhase::Down, 250.0f, 410.0f, 0.52f, 15.2f, 12.1f, t0 + 700000ULL});
    human_touches.push_back({2, odskit::TouchPhase::Up,   251.5f, 411.0f, 0.30f, 13.8f, 11.0f, t0 + 778000ULL});

    // Human typing (6 keys + 1 backspace)
    uint64_t kt = t0 + 800000ULL;
    const uint64_t holds[] = {72000, 85000, 64000, 91000, 77000, 69000};
    const uint64_t flights[] = {115000, 92000, 148000, 103000, 131000, 88000};
    for (int i = 0; i < 6; ++i) {
        odskit::CharClass cc = (i == 3) ? odskit::CharClass::Backspace : odskit::CharClass::Alpha;
        human_keys.push_back({cc, odskit::InputProvenance::Typed, false, kt, kt + holds[i]});
        kt += holds[i] + flights[i];
    }

    auto human_summary = odskit::extract_behavioral_summary(human_touches, human_imu, human_keys);
    REQUIRE(human_summary.swipe_count == 1);
    REQUIRE(human_summary.touch_imu_correlation > 0.60);
    REQUIRE(human_summary.chord_to_arc_mean < 0.995);
    REQUIRE(human_summary.contact_area_std > 1.0);
    REQUIRE(human_summary.tremor_energy_8_12hz > 0.25);
    REQUIRE(human_summary.key_hold_p50_ms > 60.0);
    REQUIRE(human_summary.key_flight_std_ms > 10.0);

    // Check L2 norm of 32-d embedding is ~1.0
    double emb_norm = 0.0;
    for (double v : human_summary.embedding_32) emb_norm += v * v;
    REQUIRE(std::abs(emb_norm - 1.0) < 1e-6);

    // 2. Synthetic ADB / Bot linear swipe + flat zero IMU + sensitive clipboard paste & programmatic injection
    std::vector<odskit::TouchEvent> bot_touches;
    std::vector<odskit::ImuSample> bot_imu;
    std::vector<odskit::KeyEvent> bot_keys;

    for (int k = 0; k < 40; ++k) {
        bot_imu.push_back({0.0f, 0.0f, 9.81f, 0.0f, 0.0f, 0.0f, t0 + static_cast<uint64_t>(k) * 16667ULL});
    }
    for (int i = 0; i < 10; ++i) {
        odskit::TouchPhase phase = (i == 0) ? odskit::TouchPhase::Down : ((i == 9) ? odskit::TouchPhase::Up : odskit::TouchPhase::Move);
        bot_touches.push_back({
            1, phase, 100.0f + 20.0f * static_cast<float>(i), 500.0f, 1.0f, 5.0f, 5.0f,
            t0 + 50000ULL + static_cast<uint64_t>(i) * 10000ULL
        });
    }
    bot_keys.push_back({odskit::CharClass::Digit, odskit::InputProvenance::Paste, true, t0, t0 + 1000});
    bot_keys.push_back({odskit::CharClass::Alpha, odskit::InputProvenance::Autofill, false, t0, t0 + 1000});
    bot_keys.push_back({odskit::CharClass::Alpha, odskit::InputProvenance::Programmatic, true, t0, t0 + 1000});

    auto bot_summary = odskit::extract_behavioral_summary(bot_touches, bot_imu, bot_keys);
    REQUIRE(bot_summary.touch_imu_correlation <= 0.01);
    REQUIRE(bot_summary.imu_noise_floor_rad_s == 0.0);
    REQUIRE(std::abs(bot_summary.chord_to_arc_mean - 1.0) < 1e-6);
    REQUIRE(bot_summary.contact_area_std < 1e-6);
    REQUIRE(bot_summary.paste_sensitive_count == 1);
    REQUIRE(bot_summary.autofill_count == 1);
    REQUIRE(bot_summary.programmatic_injection_count == 1);
}

void test_integrity_parsers_and_engine_ffi() {
    // Test all deterministic threat parsers
    REQUIRE((odskit::detail::inspect_proc_status_text("Name:\tapp\nTracerPid:\t4192\n") &
             odskit::IntegrityFlag::DebuggerAttached) != 0);
    REQUIRE(odskit::detail::inspect_proc_status_text("Name:\tapp\nTracerPid:\t0\n") == 0);

    uint64_t map_flags = odskit::detail::inspect_proc_maps_text(
        "7f001000-7f005000 r-xp 00000000 08:01 123 /data/local/tmp/frida-agent-64.so\n"
        "7f100000-7f101000 rwxp 00000000 00:00 0 \n"
        "7f200000-7f205000 r-xp 00000000 08:01 456 /system/lib64/libhoudini.so\n"
        "7f300000-7f305000 r-xp 00000000 08:01 789 /data/data/com.lbe.parallel/lib.so\n"
    );
    REQUIRE((map_flags & odskit::IntegrityFlag::FridaOrInstrumentation) != 0);
    REQUIRE((map_flags & odskit::IntegrityFlag::InlineHookOrSyscallDiff) != 0);
    REQUIRE((map_flags & odskit::IntegrityFlag::BinaryTranslationDetected) != 0);
    REQUIRE((map_flags & odskit::IntegrityFlag::AppClonerOrVirtualContainer) != 0);

    uint64_t mount_flags = odskit::detail::inspect_mountinfo_text(
        "42 21 0:33 / /sbin rw - tmpfs magisk rw\n"
        "43 21 0:34 / /mnt rw - vboxsf vboxsf rw\n"
    );
    REQUIRE((mount_flags & odskit::IntegrityFlag::RootOrJailbreak) != 0);
    REQUIRE((mount_flags & odskit::IntegrityFlag::EmulatorOrSimulator) != 0);

    REQUIRE(odskit::detail::is_vpn_iface_name("tun0"));
    REQUIRE(odskit::detail::is_vpn_iface_name("wg0"));
    REQUIRE(odskit::detail::is_vpn_iface_name("utun3"));
    REQUIRE(!odskit::detail::is_vpn_iface_name("wlan0"));

    auto live_rep = odskit::probe_runtime_integrity(odskit::IntegrityFlag::MockLocationDetected);
    REQUIRE((live_rep.flags & odskit::IntegrityFlag::MockLocationDetected) != 0);
    REQUIRE(live_rep.libc_syscall_consistent);

    // Test pure C99 FFI end-to-end
    REQUIRE(odskit_engine_create(nullptr) == nullptr);

    std::array<uint8_t, 32> sk_r{};
    sk_r[0] = 0x55;
    auto pk_r = odskit::crypto::x25519_base(sk_r);

    odskit_config_t cfg{
        "com.acme.bank",
        "k1",
        pk_r.data(),
        "0.1.0"
    };
    odskit_engine_t* eng = odskit_engine_create(&cfg);
    REQUIRE(eng != nullptr);

    odskit_hardware_t hw{
        "android", "16", "Pixel 9 Pro", 8, 16384, 256, 1344, 2992, 120, "Mali-G715", -180, "pt-BR"
    };
    odskit_anchors_t anchors{
        "a1b2c3d4", "e5f60718", "99887766"
    };
    odskit_engine_set_hardware(eng, &hw);
    odskit_engine_set_anchors(eng, &anchors);
    odskit_engine_set_platform_flags(eng, 0);
    odskit_engine_set_context(eng, true, false);
    odskit_engine_record_app_switch(eng);

    odskit_engine_push_touch(eng, 0, 0, 120.0f, 300.0f, 0.5f, 12.0f, 10.0f, 100000ULL);
    odskit_engine_push_touch(eng, 0, 1, 160.0f, 340.0f, 0.6f, 13.0f, 11.0f, 120000ULL);
    odskit_engine_push_touch(eng, 0, 2, 200.0f, 380.0f, 0.4f, 11.0f, 9.5f,  140000ULL);
    odskit_engine_push_imu(eng, 0.0f, 0.0f, 9.8f, 0.18f, 0.02f, 0.01f, 110000ULL);
    odskit_engine_push_key(eng, 1, 1, true, 150000ULL, 155000ULL);

    odskit_engine_set_probe_challenge(eng, "ch_id_123.sig_abc", "nonce_xyz", 0x0fffULL);

    char* sealed = odskit_engine_collect_and_seal(
        eng, "wire_transfer_submit", "android_key_attestation", "key_abc123", 1767106800999ULL
    );
    REQUIRE(sealed != nullptr);
    REQUIRE(std::strlen(sealed) > 160);
    odskit_string_free(sealed);

    // Deployment salt polymorphism test
    odskit::EngineConfig salted_cfg;
    salted_cfg.app_id = "com.acme.bank";
    salted_cfg.key_id = "k1";
    salted_cfg.server_public_key = pk_r;
    salted_cfg.deployment_salt = "tenant-salt-2026";
    odskit::Engine salted_eng(salted_cfg);
    REQUIRE(!salted_eng.collect_and_seal("login").empty());

    // Null/invalid guard branches
    REQUIRE(odskit_engine_collect_and_seal(eng, nullptr, nullptr, nullptr, 0) == nullptr);
    odskit_engine_push_touch(eng, 0, 99, 0, 0, 0, 0, 0, 0);
    odskit_engine_push_key(eng, 99, 0, false, 0, 0);

    odskit_engine_destroy(eng);
}

} // namespace

int main() {
    test_crypto_and_golden_vectors();
    test_ring_buffer_and_cbor();
    test_behavioral_human_vs_bot();
    test_integrity_parsers_and_engine_ffi();
    std::cout << "All ODS-Kit C++20 core tests & golden vectors PASSED!\n";
    return 0;
}
