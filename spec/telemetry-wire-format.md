# ODS-Kit v1 — Normative Telemetry Wire Format & Cryptographic Specification

This specification defines the exact byte-level cryptographic envelope, CBOR payload layout, `AttestKit` Additional Authenticated Data (`AAD`) binding, and 128-bit Hardware SimHash algorithm implemented across the C++20 core (`core/`), Go risk engine (`engine-go/`), and mobile SDKs (`sdks/`).

---

## 1. Envelope Encryption (`odskit-hpke-v1`)

ODS-Kit encrypts every client telemetry frame using **DHKEM(X25519, HKDF-SHA256) + ChaCha20-Poly1305** (RFC 7748, RFC 5869, RFC 8439), encoded on the wire as unpadded RFC 4648 Section 5 Base64url (`BASE64URL_NOPAD`) in the `X-ODS-Telemetry` HTTP header or `telemetry` JSON field.

### 1.1 Binary Frame Layout

```text
+---------------+---------------+-------------------+--------------------+-----------------+------------------------------------+
| version (1 B) | kid_len (1 B) | kid (kid_len B)   | timestamp_ms (8 B) | pkE (32 B)      | ciphertext || poly1305_tag (N+16 B)|
+---------------+---------------+-------------------+--------------------+-----------------+------------------------------------+
```

- `version`: `0x01` (`uint8`). Verifiers MUST reject unknown versions.
- `kid_len`: `uint8` in `[1, 32]`. Length of the recipient key identifier.
- `kid`: UTF-8 ASCII key identifier matching an active server X25519 keypair (e.g., `"k1"`). MUST NOT contain `\r`, `\n`, or `0x00`.
- `timestamp_ms`: Big-endian `uint64` client Unix epoch timestamp in milliseconds.
- `pkE`: 32-byte ephemeral X25519 public key generated fresh per telemetry frame from a CSPRNG.
- `ciphertext || poly1305_tag`: RFC 8439 ChaCha20-Poly1305 AEAD output over the CBOR telemetry payload (`N` bytes ciphertext + `16` bytes authentication tag).

### 1.2 Key Schedule

Given ephemeral client keypair `(skE, pkE)` and server static public key `pkR` (32 bytes):

1. `dh = X25519(skE, pkR)` (32 bytes). Both client and server MUST reject an all-zero shared secret (`0x00 * 32`).
2. `kem_context = pkE || pkR` (64 bytes).
3. `prk = HKDF-Extract-SHA256(salt = UTF8("odskit-v1-kem"), ikm = dh)` (32 bytes).
4. `aead_key = HKDF-Expand-SHA256(prk, info = UTF8("odskit-v1-key") || kem_context, L = 32)`.
5. `aead_nonce = HKDF-Expand-SHA256(prk, info = UTF8("odskit-v1-nonce") || kem_context, L = 12)`.

### 1.3 Canonical `AttestKit` AAD Binding

To cryptographically bind the encrypted telemetry frame to an accompanying [`AttestKit`](https://github.com/bedranfleck/attest-kit) hardware proof or session (preventing cross-device telemetry transplant and header-stripping downgrade attacks), both client and server construct the exact 6-line UTF-8 AAD string (`\n` = `0x0A`, no trailing newline):

```text
odskit-v1\n
<KID>\n
<TIMESTAMP_MS_DEC>\n
<APP_ID>\n
<ATTEST_PROVIDER>\n
<ATTEST_KEY_ID>
```

- `<KID>`: Exact UTF-8 `kid` from the binary frame header.
- `<TIMESTAMP_MS_DEC>`: Base-10 unsigned decimal representation of `timestamp_ms`.
- `<APP_ID>`: Application identifier (`TEAMID.bundleID` on iOS, `packageName` on Android).
- `<ATTEST_PROVIDER>`: Active AttestKit provider (`ios_app_attest`, `android_key_attestation`, `android_play_integrity`, `mock`), or `""` when unattested.
- `<ATTEST_KEY_ID>`: Base64url-unpadded hardware key identifier from `AttestKit` (`X-Attest-Key-Id` / `TrustVerdict.KeyID`), or `""` for keyless/unattested flows.

---

## 2. CBOR Telemetry Payload (`RFC 8949`)

The plaintext sealed inside ChaCha20-Poly1305 is a CBOR map using compact integer keys (minimizing mobile payload size to `~450–900 bytes` uncompressed):

| CBOR Key | Field Name | CBOR Type | Description |
| :---: | :--- | :--- | :--- |
| `1` | `frame_nonce` | `bstr` (16 B) | 128-bit CSPRNG nonce for single-use Redis `SETNX` anti-replay |
| `2` | `action` | `tstr` | Logical checkpoint name (e.g., `"login"`, `"wire_transfer_submit"`, `"signup"`) |
| `3` | `sdk_version` | `tstr` | Semantic SDK version (e.g., `"0.1.0"`) |
| `4` | `os_type` | `tstr` | `"ios"`, `"android"`, `"harmonyos"` |
| `5` | `os_version` | `tstr` | OS release version (e.g., `"18.2"`, `"16"`) |
| `6` | `hardware` | `map` | Hardware invariant signals & 128-bit LSH digest (see §2.1) |
| `7` | `anchors` | `map` | Policy-compliant cross-reinstall persistence hashes (see §2.2) |
| `8` | `integrity` | `map` | Runtime tamper, root/jailbreak, hook, cloner & network bitmask/signals (see §2.3) |
| `9` | `behavioral` | `map` | Aggregated zero-PII touch kinematics, Touch-IMU fusion & typing stats (see §2.4) |
| `10` | `context` | `map` | Session coercion & APP scam telemetry (call state, screen capture, app switches) |
| `11` | `probe_response` | `bstr` (32 B) | Optional HMAC/SHA-256 digest answering a dynamic `/v1/challenges/probes` manifest |

### 2.1 `hardware` Map (Key `6`)
- `1`: `simhash_128` (`bstr`, 16 B) — 128-bit Hardware SimHash computed per §3.
- `2`: `device_model` (`tstr`) — e.g., `"Pixel 9 Pro"`, `"iPhone17,1"`.
- `3`: `cpu_cores` (`uint`) — Physical logical core count.
- `4`: `ram_mb_bucket` (`uint`) — Total RAM quantized to 512 MB buckets.
- `5`: `storage_gb_bucket` (`uint`) — Total partition size quantized to power-of-two / 16 GB buckets.
- `6`: `screen_width` (`uint`), `7`: `screen_height` (`uint`), `8`: `refresh_hz` (`uint`).
- `9`: `gpu_renderer` (`tstr`) — Metal feature set / Vulkan or GLES renderer string.
- `10`: `timezone_offset_min` (`int`), `11`: `locale` (`tstr`).

### 2.2 `anchors` Map (Key `7`)
All persistent identifiers are SHA-256 hashed with an app-scoped domain separator on-device before transmission:
- `1`: `keychain_or_blockstore_id` (`tstr`, hex SHA-256) — Survives app reinstall (excluded from cloud device-to-device migration).
- `2`: `drm_device_id` (`tstr`, hex SHA-256) — Android Widevine `MediaDrm` app-scoped device unique ID.
- `3`: `vendor_id` (`tstr`, hex SHA-256) — iOS `IDFV` / Android `AppSetId`.

### 2.3 `integrity` Map (Key `8`)
- `1`: `flags` (`uint64` bitmask):
  - Bit `0` (`0x0001`): `ROOT_OR_JAILBREAK`
  - Bit `1` (`0x0002`): `EMULATOR_OR_SIMULATOR`
  - Bit `2` (`0x0004`): `DEBUGGER_ATTACHED`
  - Bit `3` (`0x0008`): `FRIDA_OR_INSTRUMENTATION`
  - Bit `4` (`0x0010`): `INLINE_HOOK_OR_SYSCALL_DIFF`
  - Bit `5` (`0x0020`): `APP_CLONER_OR_VIRTUAL_CONTAINER`
  - Bit `6` (`0x0040`): `APP_SIGNATURE_TAMPERED`
  - Bit `7` (`0x0080`): `VPN_ACTIVE`
  - Bit `8` (`0x0100`): `PROXY_OR_USER_CA_DETECTED`
  - Bit `9` (`0x0200`): `MOCK_LOCATION_DETECTED`
  - Bit `10` (`0x0400`): `ACCESSIBILITY_GESTURE_SERVICE_ACTIVE`
  - Bit `11` (`0x0800`): `BINARY_TRANSLATION_DETECTED` (`libhoudini` / `ndk_translation` / Rosetta)
- `2`: `libc_syscall_consistent` (`bool`) — `false` when direct syscall probes disagree with `libc` wrappers.

### 2.4 `behavioral` Map (Key `9`)
Zero raw coordinates or typed characters are ever serialized:
- `1`: `touch_count` (`uint`), `2`: `swipe_count` (`uint`), `3`: `keystroke_count` (`uint`).
- `4`: `velocity_p50` (`float64`), `5`: `velocity_p90` (`float64`), `6`: `jerk_p90` (`float64`), `7`: `jerk_std` (`float64`).
- `8`: `chord_to_arc_mean` (`float64`, `[0.0, 1.0]` path straightness; `1.000` with `0` variance indicates synthetic linear swipe).
- `9`: `contact_area_std` (`float64`) — Variance of `touchMajor * touchMinor` (`0.0` for ADB/macro taps).
- `10`: `tap_dwell_p50_ms` (`float64`), `11`: `tap_dwell_std_ms` (`float64`).
- `12`: `touch_imu_correlation` (`float64`, `[-1.0, 1.0]`) — Normalized cross-correlation between touch down impulse and `60 Hz` gyroscope angular acceleration magnitude.
- `13`: `imu_noise_floor_rad_s` (`float64`) — Gyroscope stationary noise floor (`0.0` in unspoofed emulators).
- `14`: `tremor_energy_8_12hz` (`float64`) — Relative physiological micro-tremor spectral energy during holds/swipes.
- `15`: `key_hold_p50_ms` (`float64`), `16`: `key_flight_p50_ms` (`float64`), `17`: `key_flight_std_ms` (`float64`), `18`: `backspace_ratio` (`float64`).
- `19`: `paste_sensitive_count` (`uint`), `20`: `autofill_count` (`uint`), `21`: `programmatic_injection_count` (`uint`).
- `22`: `embedding_32` (`array` of 32 `float64`) — Normalized biomechanical feature vector projected into the subject familiarity space.

### 2.5 `context` Map (Key `10`) — APP Scam & Coercion Signals
- `1`: `voice_call_active` (`bool`) — Cellular or VoIP call active during sensitive flow.
- `2`: `screen_captured` (`bool`) — Screen recording, mirroring, or remote-desktop projection active.
- `3`: `app_switch_count_60s` (`uint`) — Background/foreground switches in the last 60 seconds.
- `4`: `session_duration_ms` (`uint64`), `5`: `hesitation_ms` (`uint64`) — Idle pause prior to final checkpoint trigger.

---

## 3. 128-Bit Hardware SimHash (`odskit-simhash-v1`)

To link devices across factory resets or app cloners without relying on single brittle identifiers, both C++20 and Go compute a weighted 128-bit SimHash over canonical `key=value` feature tokens:

1. Construct the ordered weighted token list (omitting empty values):
   - `("os", lowercase(os_type), weight=3)`
   - `("model", lowercase(trim(device_model)), weight=4)`
   - `("cores", decimal(cpu_cores), weight=2)`
   - `("ram", decimal(ram_mb_bucket), weight=2)`
   - `("storage", decimal(storage_gb_bucket), weight=2)`
   - `("screen", decimal(screen_width) + "x" + decimal(screen_height) + "@" + decimal(refresh_hz), weight=3)`
   - `("gpu", lowercase(trim(gpu_renderer)), weight=3)`
   - `("tz", decimal(timezone_offset_min), weight=1)`
   - `("locale", lowercase(trim(locale)), weight=1)`
2. Initialize accumulator `int32 acc[128] = {0}`.
3. For each `(k, v, w)`:
   - Compute `digest = SHA256(UTF8("odskit-lsh-v1:" + k + "=" + v))` (32 bytes; use first 16 bytes = 128 bits).
   - For bit index `i` from `0` to `127` (`byte_idx = i / 8`, `bit_mask = 1 << (7 - (i % 8))`):
     - If `(digest[byte_idx] & bit_mask) != 0`, `acc[i] += w`; else `acc[i] -= w`.
4. Output 16-byte `out[16]` initialized to `0`:
   - For `i` in `0..127`: if `acc[i] > 0`, set bit `i` (`out[i / 8] |= (1 << (7 - (i % 8)))`).
5. Two hardware profiles match fuzzily when `HammingDistance(a, b) <= max_hamming_distance` (default `14` of `128` bits, `>= 89%` similarity).
