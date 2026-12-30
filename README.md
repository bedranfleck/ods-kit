# ODS-Kit (Open Device Signal Kit)

**Open-source, self-hostable mobile device intelligence, cross-reinstall identity graph, and passive behavioral biometrics for Fintech, Consumer/E-Commerce, and Social platforms.**

ODS-Kit is designed as a standalone sister project to [**`bedranfleck/attest-kit`**](https://github.com/bedranfleck/attest-kit): while `attest-kit` verifies hardware roots of trust (iOS App Attest, Android Hardware Key Attestation, Play Integrity Standard) and per-request cryptographic signatures, **ODS-Kit** layers **persistent & fuzzy LSH device recognition, runtime tamper/hook/cloner detection, multi-account velocity, passive Touch–IMU behavioral biometrics, and APP social-engineering scam detection** directly on top.

---

## Key Capabilities

- **Zero-Toolchain-Friction C++20 Shared Core (`core/`):**
  - Lock-free `SPSC` event ring buffers (`< 0.5 μs` UI-thread latency), zero third-party C++ dependencies (`< 300 KB` compiled footprint).
  - Self-contained **RFC 7748 X25519 + HKDF-SHA256 + RFC 8439 ChaCha20-Poly1305** (`odskit-hpke-v1`) envelope encryption & **RFC 8949 CBOR** telemetry serialization.
  - Cryptographically binds `AttestKit`'s hardware `key_id` into HPKE Additional Authenticated Data (`AAD`), preventing cross-device telemetry transplant and header-stripping downgrade attacks.
- **Passive Behavioral Biometrics & APP Scam Detection (Privacy-First, Zero-PII):**
  - **Touch–IMU Physicality Proof:** Correlates screen touch impact events against touch-gated `60 Hz` gyroscope angular recoil + `8–12 Hz` physiological micro-tremor (Goertzel DFT), separating genuine handheld users from emulators, ADB scripts, and Accessibility RATs (`0%` idle battery drain).
  - **Zero-PII Typing Cadence & Provenance:** Maps keystrokes strictly to coarse character classes (`ALPHA`, `DIGIT`, `SYMBOL`, `BACKSPACE`) and detects clipboard pastes vs. OS Autofill vs. rapid programmatic injection on sensitive fields (IBAN, OTP, payee).
  - **Longitudinal 128-d Multi-Posture Profiles (`pgvector`):** Tracks up to `K=3` L2-normalized posture centroids per account, updated via Exponential Moving Average **only** on clean attested sessions or confirmed `STEP_UP_PASSED` feedback.
  - **APP Social-Engineering Coercion Signals:** Detects active voice/VoIP call + screen mirroring/capture + rapid app-switching + sensitive clipboard paste during high-risk transfers.
- **3-Tier Device Identity Graph & Multi-Account Velocity (`engine-go/`):**
  1. **Tier 1 (`ATTESTED_KEY_ID`):** Exact hardware key match via `AttestKit`.
  2. **Tier 2 (`PERSISTENT_ANCHOR`):** App-scoped SHA-256 Keychain / BlockStore / Widevine DRM anchors linking rotated keys across app reinstalls (`reinstall_count_30d`).
  3. **Tier 3 (`FUZZY_HARDWARE_LSH`):** 128-bit weighted Hardware SimHash (`HammingDistance <= 14`) linking factory-reset device-farm phones.
- **All Major Mobile OSs & Frameworks (Phase 1 Included):**
  - **iOS 15+ (`sdks/ios`):** SwiftPM `ODSKitCore` + `PrivacyInfo.xcprivacy` + `AttestKitCore` integration.
  - **Android API 24+ (`sdks/android`):** Kotlin + CMake NDK `.aar` + non-invasive `Window.Callback` + JaCoCo `>= 80%` coverage gate.
  - **React Native (`sdks/react-native`):** Direct C++20 JSI `HostObject` TurboModule + unified `AttestKit` header builder.
  - **Flutter (`sdks/flutter`):** Direct `dart:ffi` binding to `odskit_c.h` + `ODSBehavioralListener` widget.

---

## Repository Layout

```text
ods-kit/
├── spec/                  # OpenAPI 3.1.0, wire format spec, JSON Schemas, golden test vectors
├── core/                  # Zero-dependency C++20 shared engine + pure C99 FFI (odskit_c.h)
├── engine-go/             # Go embeddable library (pkg/) + unified CLI (cmd/odskit)
├── sdks/
│   ├── ios/               # SwiftPM: ODSKitCore + ODSKitCCore + PrivacyInfo.xcprivacy
│   ├── android/           # Gradle Kotlin + CMake JNI + Window.Callback + touch-gated IMU
│   ├── react-native/      # C++20 JSI HostObject + zero-PII TextInput hooks
│   └── flutter/           # dart:ffi bindings + ODSBehavioralListener widget
├── examples/policy.yaml   # Declarative risk thresholds (wire_transfer_submit, login, promo_claim)
├── scripts/               # Strict >=80% coverage gates (C++20, Go) & live FFI->Go E2E test
└── docker-compose.yml     # Turnkey stack: AttestKit + ODS-Kit + PostgreSQL (pgvector) + Redis
```

---

## Quickstart & Verification (Strict `>= 80%` Coverage Gates)

```bash
# 1. Build C++20 Core & Enforce >= 80% Per-File & Total Coverage Gate
cmake -S core -B core/build -DODSKIT_ENABLE_COVERAGE=ON
cmake --build core/build -j
ctest --test-dir core/build --output-on-failure
python3 scripts/check-cpp-coverage.py

# 2. Run Go Risk Engine Race Tests & Enforce >= 80% Per-Package Coverage Gate
python3 scripts/check-go-coverage.py

# 3. Run React Native SDK Tests & Enforce >= 80% Line/Branch/Function Gate
npm --prefix sdks/react-native test

# 4. Run Live End-to-End C++20 FFI -> Go OpenAPI 3.1 Server Verification
python3 scripts/e2e-ffi-to-go-test.py
```

## Composing Directly with `AttestKit` in Go

```go
mux := http.NewServeMux()
mux.HandleFunc("POST /v1/transfers", handleTransfer)

// 1. AttestKit verifies hardware proof/session -> attaches *verdict.TrustVerdict to context
// 2. ODS-Kit unseals X-ODS-Telemetry, verifies AAD.key_id == TrustVerdict.KeyID,
//    scores Device Graph + Behavioral Biometrics + APP Scam risk -> attaches *model.IntelligenceVerdict
protected := attestmw.PolicyMiddleware(
    attestEngine,
    attestPolicy,
    odserver.Middleware(odsEngine, "com.acme.fintech", mux),
)
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
