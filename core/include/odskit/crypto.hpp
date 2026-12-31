#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace odskit::crypto {

std::array<uint8_t, 32> sha256(std::span<const uint8_t> data);
std::array<uint8_t, 32> sha256_str(std::string_view str);

std::array<uint8_t, 32> hmac_sha256(std::span<const uint8_t> key, std::span<const uint8_t> data);

std::array<uint8_t, 32> hkdf_extract_sha256(std::span<const uint8_t> salt, std::span<const uint8_t> ikm);
std::vector<uint8_t> hkdf_expand_sha256(std::span<const uint8_t, 32> prk, std::span<const uint8_t> info, std::size_t length);

/// RFC 7748 X25519 scalar multiplication. Returns false if shared secret is all-zero.
bool x25519(std::array<uint8_t, 32>& out, const std::array<uint8_t, 32>& scalar, const std::array<uint8_t, 32>& point);
std::array<uint8_t, 32> x25519_base(const std::array<uint8_t, 32>& scalar);

/// RFC 8439 ChaCha20-Poly1305 AEAD encryption (returns ciphertext || 16-byte tag) and decryption.
std::vector<uint8_t> chacha20_poly1305_seal(
    const std::array<uint8_t, 32>& key,
    const std::array<uint8_t, 12>& nonce,
    std::span<const uint8_t> plaintext,
    std::span<const uint8_t> aad
);

bool chacha20_poly1305_open(
    const std::array<uint8_t, 32>& key,
    const std::array<uint8_t, 12>& nonce,
    std::span<const uint8_t> ciphertext_and_tag,
    std::span<const uint8_t> aad,
    std::vector<uint8_t>& plaintext_out
);

bool random_bytes(std::span<uint8_t> out);

std::string base64url_encode_nopad(std::span<const uint8_t> data);
bool base64url_decode_nopad(std::string_view input, std::vector<uint8_t>& out);
std::string hex_encode(std::span<const uint8_t> data);
bool hex_decode(std::string_view hex, std::vector<uint8_t>& out);

std::string build_canonical_aad(
    std::string_view kid,
    uint64_t timestamp_ms,
    std::string_view app_id,
    std::string_view attest_provider,
    std::string_view attest_key_id
);

/// Computes the 32-byte HMAC-SHA256 dynamic probe challenge response digest.
std::array<uint8_t, 32> compute_probe_response(
    std::string_view nonce,
    uint64_t probe_mask,
    uint64_t integrity_flags,
    bool libc_syscall_consistent,
    const std::array<uint8_t, 16>& simhash_128
);

/// Seals CBOR telemetry bytes into an odskit-hpke-v1 BASE64URL_NOPAD wire string.
std::string seal_envelope_with_ephemeral(
    std::string_view kid,
    const std::array<uint8_t, 32>& recipient_pk,
    const std::array<uint8_t, 32>& ephemeral_sk,
    uint64_t timestamp_ms,
    std::string_view app_id,
    std::string_view attest_provider,
    std::string_view attest_key_id,
    std::span<const uint8_t> plaintext_cbor,
    std::string_view deployment_salt = ""
);

std::string seal_envelope(
    std::string_view kid,
    const std::array<uint8_t, 32>& recipient_pk,
    uint64_t timestamp_ms,
    std::string_view app_id,
    std::string_view attest_provider,
    std::string_view attest_key_id,
    std::span<const uint8_t> plaintext_cbor,
    std::string_view deployment_salt = ""
);

} // namespace odskit::crypto
