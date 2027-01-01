#!/usr/bin/env python3
"""
End-to-end live integration test:
1. Loads the compiled C++20 shared library (core/build/libodskit_ffi.so) via ctypes.
2. Starts the compiled Go OpenAPI 3.1 risk server (engine-go/cmd/odskit).
3. Verifies genuine human interaction, APP social-engineering scam coercion,
   Frida/emulator bot blocking, and AttestKit AAD cryptographic key-binding enforcement.
"""
import ctypes
import json
import math
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

SK_HEX = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
PK_HEX = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"


class ODSConfigC(ctypes.Structure):
    _fields_ = [
        ("app_id", ctypes.c_char_p),
        ("key_id", ctypes.c_char_p),
        ("server_public_key", ctypes.POINTER(ctypes.c_uint8)),
        ("sdk_version", ctypes.c_char_p),
    ]


class ODSHardwareC(ctypes.Structure):
    _fields_ = [
        ("os_type", ctypes.c_char_p),
        ("os_version", ctypes.c_char_p),
        ("device_model", ctypes.c_char_p),
        ("cpu_cores", ctypes.c_uint32),
        ("ram_mb_bucket", ctypes.c_uint32),
        ("storage_gb_bucket", ctypes.c_uint32),
        ("screen_width", ctypes.c_uint32),
        ("screen_height", ctypes.c_uint32),
        ("refresh_hz", ctypes.c_uint32),
        ("gpu_renderer", ctypes.c_char_p),
        ("timezone_offset_min", ctypes.c_int32),
        ("locale", ctypes.c_char_p),
    ]


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def post_json(url: str, payload: dict) -> tuple[int, dict]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


def main() -> int:
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    so_path = os.path.join(repo, "core", "build", "libodskit_ffi.so")
    lib = ctypes.CDLL(so_path)

    lib.odskit_engine_create.argtypes = [ctypes.POINTER(ODSConfigC)]
    lib.odskit_engine_create.restype = ctypes.c_void_p
    lib.odskit_engine_destroy.argtypes = [ctypes.c_void_p]
    lib.odskit_engine_set_hardware.argtypes = [ctypes.c_void_p, ctypes.POINTER(ODSHardwareC)]
    lib.odskit_engine_set_platform_flags.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
    lib.odskit_engine_set_context.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_bool]
    lib.odskit_engine_record_app_switch.argtypes = [ctypes.c_void_p]
    lib.odskit_engine_push_touch.argtypes = [
        ctypes.c_void_p, ctypes.c_int32, ctypes.c_uint8,
        ctypes.c_float, ctypes.c_float, ctypes.c_float,
        ctypes.c_float, ctypes.c_float, ctypes.c_uint64,
    ]
    lib.odskit_engine_push_imu.argtypes = [
        ctypes.c_void_p, ctypes.c_float, ctypes.c_float, ctypes.c_float,
        ctypes.c_float, ctypes.c_float, ctypes.c_float, ctypes.c_uint64,
    ]
    lib.odskit_engine_push_key.argtypes = [
        ctypes.c_void_p, ctypes.c_uint8, ctypes.c_uint8,
        ctypes.c_bool, ctypes.c_uint64, ctypes.c_uint64,
    ]
    lib.odskit_engine_set_probe_challenge.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint64,
    ]
    lib.odskit_engine_collect_and_seal.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint64,
    ]
    lib.odskit_engine_collect_and_seal.restype = ctypes.c_void_p
    lib.odskit_string_free.argtypes = [ctypes.c_void_p]

    # Build & launch Go odskit server
    bin_path = os.path.join(repo, "engine-go", "odskit-test-bin")
    subprocess.check_call(["go", "build", "-o", bin_path, "./cmd/odskit"], cwd=os.path.join(repo, "engine-go"))

    port = free_port()
    base_url = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen([
        bin_path, "serve",
        "--listen", f"127.0.0.1:{port}",
        "--kid", "k1",
        "--private-key-hex", SK_HEX,
        "--policy", os.path.join(repo, "examples", "policy.yaml"),
    ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    try:
        # Wait for /healthz
        for _ in range(40):
            try:
                with urllib.request.urlopen(f"{base_url}/healthz", timeout=1) as r:
                    if r.status == 200:
                        break
            except Exception:
                time.sleep(0.1)

        pk_bytes = bytes.fromhex(PK_HEX)
        pk_arr = (ctypes.c_uint8 * 32)(*pk_bytes)
        cfg = ODSConfigC(b"com.acme.fintech", b"k1", pk_arr, b"0.1.0")
        hw = ODSHardwareC(b"android", b"16", b"Pixel 9 Pro", 8, 16384, 256, 1344, 2992, 120, b"Mali-G715", -180, b"pt-BR")

        # --- Scenario 1: Genuine Handheld Human + AttestKit VERIFIED ---
        eng = lib.odskit_engine_create(ctypes.byref(cfg))
        lib.odskit_engine_set_hardware(eng, ctypes.byref(hw))
        t0 = 1_000_000
        for k in range(60):
            ts = t0 + k * 16667
            tremor = 0.025 * math.sin(2.0 * math.pi * 10.0 * (k / 60.0))
            impulse = 0.25 if (t0 + 100000 <= ts <= t0 + 135000) else 0.0
            lib.odskit_engine_push_imu(eng, 0.1, 0.2, 9.8, 0.02 + tremor + impulse, 0.01, -0.01, ts)
        for i in range(10):
            phase = 0 if i == 0 else (2 if i == 9 else 1)
            prog = i / 9.0
            lib.odskit_engine_push_touch(
                eng, 1, phase,
                100.0 + 220.0 * prog,
                500.0 - 140.0 * prog + 30.0 * math.sin(prog * math.pi),
                0.5 + 0.15 * prog, 13.0 + 2.0 * prog, 11.0 + 1.5 * prog,
                t0 + 100000 + i * 15000,
            )

        ptr = lib.odskit_engine_collect_and_seal(eng, b"login", b"android_key_attestation", b"ak_pixel_01", 0)
        wire_human = ctypes.cast(ptr, ctypes.c_char_p).value.decode("ascii")
        lib.odskit_string_free(ptr)

        code, body = post_json(f"{base_url}/v1/evaluate", {
            "telemetry": wire_human,
            "app_id": "com.acme.fintech",
            "subject_hash": "subj_human_1",
            "attest_verdict": {
                "tier": "VERIFIED",
                "provider": "android_key_attestation",
                "key_id": "ak_pixel_01",
                "hardware_backed": True,
                "device_integrity": "STRONG",
            },
        })
        assert code == 200, f"Expected 200, got {code}: {body}"
        assert body["risk_tier"] == "LOW" and body["action_hint"] == "ALLOW", f"Unexpected human verdict: {body}"
        print(f"  [PASS] Scenario 1 (Genuine Human + AttestKit StrongBox): tier={body['risk_tier']} action={body['action_hint']} physicality={body['behavioral']['human_physicality_score']}")

        # --- Scenario 2: APP Social-Engineering Scam on Genuine Device ---
        lib.odskit_engine_set_context(eng, True, True)  # Active call + Screen share!
        lib.odskit_engine_record_app_switch(eng)
        lib.odskit_engine_record_app_switch(eng)
        lib.odskit_engine_push_key(eng, 1, 1, True, t0 + 500000, t0 + 505000)  # Clipboard paste into payee IBAN!

        ptr2 = lib.odskit_engine_collect_and_seal(eng, b"wire_transfer_submit", b"android_key_attestation", b"ak_pixel_01", 0)
        wire_scam = ctypes.cast(ptr2, ctypes.c_char_p).value.decode("ascii")
        lib.odskit_string_free(ptr2)

        code, body_scam = post_json(f"{base_url}/v1/evaluate", {
            "telemetry": wire_scam,
            "app_id": "com.acme.fintech",
            "subject_hash": "subj_human_1",
            "attest_verdict": {
                "tier": "VERIFIED",
                "provider": "android_key_attestation",
                "key_id": "ak_pixel_01",
                "hardware_backed": True,
                "device_integrity": "STRONG",
            },
        })
        assert code == 200 and body_scam["action_hint"] == "STEP_UP_SCAM_WARNING", f"Expected STEP_UP_SCAM_WARNING: {body_scam}"
        print(f"  [PASS] Scenario 2 (APP Scam Coercion Detected):          tier={body_scam['risk_tier']} action={body_scam['action_hint']} scam_score={body_scam['behavioral']['scam_coercion_score']}")

        # --- Scenario 3: AttestKit Key-Transplant Attack (AAD Mismatch) ---
        ptr3 = lib.odskit_engine_collect_and_seal(eng, b"wire_transfer_submit", b"android_key_attestation", b"ak_pixel_01", 0)
        wire_transplant = ctypes.cast(ptr3, ctypes.c_char_p).value.decode("ascii")
        lib.odskit_string_free(ptr3)
        lib.odskit_engine_destroy(eng)

        code, body_aad = post_json(f"{base_url}/v1/evaluate", {
            "telemetry": wire_transplant,
            "app_id": "com.acme.fintech",
            "attest_verdict": {
                "tier": "VERIFIED",
                "provider": "android_key_attestation",
                "key_id": "attacker_different_key_id",
            },
        })
        assert code == 401 and body_aad["error"] == "AAD_BINDING_MISMATCH", f"Expected 401 AAD_BINDING_MISMATCH: {code} {body_aad}"
        print(f"  [PASS] Scenario 3 (AttestKit AAD Key-Transplant Blocked): status={code} error={body_aad['error']}")

        # --- Scenario 4: Frida + Rooted Emulator Bot Farm ---
        eng_bot = lib.odskit_engine_create(ctypes.byref(cfg))
        lib.odskit_engine_set_hardware(eng_bot, ctypes.byref(hw))
        lib.odskit_engine_set_platform_flags(eng_bot, (1 << 0) | (1 << 1) | (1 << 3))  # Root + Emulator + Frida
        ptr4 = lib.odskit_engine_collect_and_seal(eng_bot, b"promo_claim", b"", b"", 0)
        wire_bot = ctypes.cast(ptr4, ctypes.c_char_p).value.decode("ascii")
        lib.odskit_string_free(ptr4)
        lib.odskit_engine_destroy(eng_bot)

        code, body_bot = post_json(f"{base_url}/v1/evaluate", {
            "telemetry": wire_bot,
            "app_id": "com.acme.fintech",
        })
        assert code == 200 and body_bot["action_hint"] == "BLOCK" and body_bot["risk_tier"] == "CRITICAL", f"Expected BLOCK: {body_bot}"
        print(f"  [PASS] Scenario 4 (Frida + Rooted Emulator Bot Blocked): tier={body_bot['risk_tier']} action={body_bot['action_hint']} score={body_bot['risk_score']}")

        # --- Scenario 5: Server-Driven Dynamic Probe Challenge Roundtrip ---
        p_code, probe_ch = post_json(f"{base_url}/v1/challenges/probes", {})
        assert p_code == 200 and "challenge_id" in probe_ch, f"Probe challenge failed: {p_code} {probe_ch}"

        eng_probe = lib.odskit_engine_create(ctypes.byref(cfg))
        lib.odskit_engine_set_hardware(eng_probe, ctypes.byref(hw))
        lib.odskit_engine_set_probe_challenge(
            eng_probe,
            probe_ch["challenge_id"].encode("utf-8"),
            probe_ch["nonce"].encode("utf-8"),
            int(probe_ch["probe_mask"]),
        )
        ptr5 = lib.odskit_engine_collect_and_seal(eng_probe, b"login", b"", b"", 0)
        wire_probe = ctypes.cast(ptr5, ctypes.c_char_p).value.decode("ascii")
        lib.odskit_string_free(ptr5)
        lib.odskit_engine_destroy(eng_probe)

        code5, body5 = post_json(f"{base_url}/v1/evaluate", {
            "telemetry": wire_probe,
            "app_id": "com.acme.fintech",
        })
        assert code5 == 200 and "DYNAMIC_PROBE_INVALID" not in body5["reason_codes"] and body5["action_hint"] == "ALLOW", f"Probe verification failed: {body5}"
        print(f"  [PASS] Scenario 5 (Dynamic Probe Challenge Roundtrip):   tier={body5['risk_tier']} action={body5['action_hint']} mask={hex(probe_ch['probe_mask'])}")

        print("\n=== ALL 5 C++20 FFI -> GO OPENAPI 3.1 E2E SCENARIOS PASSED ===")
        return 0
    finally:
        proc.terminate()
        proc.wait(timeout=5)
        if os.path.exists(bin_path):
            os.remove(bin_path)


if __name__ == "__main__":
    sys.exit(main())
