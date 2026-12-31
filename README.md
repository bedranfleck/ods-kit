# ODS-Kit (Open Device Signal Kit)

**Open-source, self-hostable mobile device intelligence, cross-reinstall identity graph, and passive behavioral biometrics for Fintech, Consumer/E-Commerce, and Social platforms.**

ODS-Kit is designed as a standalone sister project to [**`bedranfleck/attest-kit`**](https://github.com/bedranfleck/attest-kit): while `attest-kit` verifies hardware roots of trust (iOS App Attest, Android Hardware Key Attestation, Play Integrity Standard) and per-request cryptographic signatures, **ODS-Kit** layers **persistent & fuzzy LSH device recognition, runtime tamper/hook/cloner detection, multi-account velocity, passive Touch–IMU behavioral biometrics, and APP social-engineering scam detection** directly on top.

---

## Key Capabilities

- **Zero-Toolchain-Friction C++20 Shared Core (`core/`):**
  - Lock-free `SPSC` event ring buffers (`< 0.5 μs` UI-thread latency), zero third-party C++ dependencies (`< 300 KB` compiled footprint).
  - Self-contained **RFC 7748 X25519 + HKDF-SHA256 + RFC 8439 ChaCha20-Poly1305** (`odskit-hpke-v1`) envelope encryption, optional compile-time `ODSKIT_DEPLOYMENT_SALT` polymorphism, server-driven dynamic probe challenge responses (`POST /v1/challenges/probes`), and **RFC 8949 CBOR** telemetry serialization.
  - Cryptographically binds `AttestKit`'s hardware `key_id` into HPKE Additional Authenticated Data (`AAD`), preventing cross-device telemetry transplant and header-stripping downgrade attacks.
- **Passive Behavioral Biometrics & APP Scam Detection (Privacy-First, Zero-PII):**
  - **Touch–IMU Physicality Proof:** Correlates screen touch impact events against touch-gated `60 Hz` gyroscope angular recoil + `8–12 Hz` physiological micro-tremor (Goertzel DFT), separating genuine handheld users from emulators, ADB scripts, and Accessibility RATs (`0%` idle battery drain).
  - **Zero-PII Typing Cadence & Provenance:** Maps keystrokes strictly to coarse character classes (`ALPHA`, `DIGIT`, `SYMBOL`, `BACKSPACE`) and detects clipboard pastes vs. OS Autofill vs. rapid programmatic injection on sensitive fields (IBAN, OTP, payee).
  - **Longitudinal 128-d Multi-Posture Profiles (`pgvector`):** Tracks up to `K=3` L2-normalized posture centroids per account (`vector(128)` HNSW cosine index), updated via Exponential Moving Average **only** on clean attested sessions or confirmed `STEP_UP_PASSED` feedback.
  - **APP Social-Engineering Coercion Signals:** Detects active voice/VoIP call + screen mirroring/capture + rapid app-switching + sensitive clipboard paste during high-risk transfers.
- **Durable Split Storage & Envoy `ext_authz` v3 Chaining (`engine-go/`):**
  - **`adapters/postgres` (`pgx/v5` + `pgvector`):** 3-Tier Device Identity Graph (`ATTESTED_KEY_ID` $\rightarrow$ `PERSISTENT_ANCHOR` $\rightarrow$ native PostgreSQL 16 `bit_count()` 128-bit SimHash `FUZZY_HARDWARE_LSH`), evaluations, and `vector(128)` HNSW posture store.
  - **`adapters/redis` (`go-redis/v9`):** Atomic `SETNX` single-use frame-nonce cache and single-RTT Lua sliding-window (`24h` / `7d`) multi-account velocity counters.
  - **`pkg/extauthz` & `deploy/envoy/envoy.yaml`:** Hardened Envoy `ext_authz` v3 gRPC server chaining directly behind `attest-kit` (`attestkit_grpc` `:9090` $\rightarrow$ `odskit_grpc` `:9091`).
- **Mobile OS & Cross-Platform Framework SDKs (`sdks/`):**
  - **iOS 15+ (`sdks/ios`):** SwiftPM `ODSKitCore` (`KeychainAnchorStore`, `PrivacyInfo.xcprivacy`) + drop-in `ODSKitURLSession` (pairing `AttestKit` Mode A + `REATTEST_REQUIRED` single-retry re-sealing).
  - **Android API 24+ (`sdks/android`):** `:core` (Kotlin + CMake NDK, `Window.Callback`, Widevine `MediaDrm` & Accessibility threat collectors) + `:okhttp` (`ODSKitInterceptor` with automatic `REATTEST_REQUIRED` re-sealing) + JaCoCo `>= 80%` gates.
  - **React Native (`sdks/react-native`):** Direct C++20 JSI `HostObject` TurboModule + unified `AttestKit` header builder.
  - **Flutter (`sdks/flutter`):** Direct `dart:ffi` binding to `odskit_c.h` + `ODSBehavioralListener` widget.

---

## Repository Layout

```text
ods-kit/
├── spec/                  # OpenAPI 3.1.0, wire format spec, JSON Schemas, golden test vectors
├── core/                  # Zero-dependency C++20 shared engine + pure C99 FFI (odskit_c.h)
├── engine-go/             # Go embeddable library (pkg/) + unified CLI (cmd/odskit)
│   ├── adapters/postgres/ # PostgreSQL 16 (bit_count LSH) + pgvector(128) durable store
│   ├── adapters/redis/    # Redis SETNX frame-nonce + Lua sliding-window velocity store
│   └── pkg/extauthz/      # Envoy ext_authz v3 gRPC server chaining behind AttestKit
├── sdks/
│   ├── ios/               # SwiftPM: ODSKitCore, ODSKitURLSession, PrivacyInfo.xcprivacy
│   ├── android/           # Gradle: :core (JNI + Widevine + IMU) & :okhttp (ODSKitInterceptor)
│   ├── react-native/      # C++20 JSI HostObject + zero-PII TextInput hooks
│   └── flutter/           # dart:ffi bindings + ODSBehavioralListener widget
├── deploy/                # Hardened Envoy dual-filter YAML, Prometheus scrape, Grafana dashboard
├── examples/policy.yaml   # Declarative risk thresholds (wire_transfer_submit, login, promo_claim)
├── scripts/               # Strict >=80% coverage gates (C++20, Go) & 5-scenario FFI->Go E2E test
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

# 2. Run Go Risk Engine + Adapters Race Tests & Enforce >= 80% Per-Package Coverage Gate
python3 scripts/check-go-coverage.py

# 3. Run React Native SDK Tests & Enforce >= 80% Line/Branch/Function Gate
npm --prefix sdks/react-native test

# 4. Run 5-Scenario Live End-to-End C++20 FFI -> Go OpenAPI 3.1 Verification
python3 scripts/e2e-ffi-to-go-test.py
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
