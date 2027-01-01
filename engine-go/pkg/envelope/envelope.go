// Package envelope implements odskit-hpke-v1 (X25519 + HKDF-SHA256 + ChaCha20-Poly1305)
// telemetry unsealing/sealing with AttestKit AAD binding and ES256 JWKS token minting.
package envelope

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"

	"github.com/bedranfleck/ods-kit/engine-go/pkg/model"
)

var (
	ErrUnsupportedVersion = errors.New("unsupported envelope version")
	ErrUnknownKeyID       = errors.New("unknown envelope recipient key id")
	ErrMalformedFrame     = errors.New("malformed envelope binary frame")
	ErrAEADAuthFailed     = errors.New("envelope AEAD authentication or AttestKit AAD binding mismatch")
)

// KeyRing manages one or more server static X25519 keypairs indexed by kid,
// plus an optional per-deployment build-time HKDF salt (ODSKIT_DEPLOYMENT_SALT).
type KeyRing struct {
	privKeys       map[string][32]byte
	pubKeys        map[string][32]byte
	deploymentSalt string
}

func NewKeyRing() *KeyRing {
	return &KeyRing{
		privKeys: make(map[string][32]byte),
		pubKeys:  make(map[string][32]byte),
	}
}

func (kr *KeyRing) SetDeploymentSalt(salt string) {
	kr.deploymentSalt = salt
}

func (kr *KeyRing) AddPrivateKey(kid string, sk [32]byte) error {
	if kid == "" || len(kid) > 32 || hasControlChars(kid) {
		return errors.New("invalid kid")
	}
	pkSlice, err := curve25519.X25519(sk[:], curve25519.Basepoint)
	if err != nil {
		return err
	}
	var pk [32]byte
	copy(pk[:], pkSlice)
	kr.privKeys[kid] = sk
	kr.pubKeys[kid] = pk
	return nil
}

func (kr *KeyRing) GenerateKey(kid string) ([32]byte, error) {
	var sk [32]byte
	if _, err := io.ReadFull(rand.Reader, sk[:]); err != nil {
		return [32]byte{}, err
	}
	if err := kr.AddPrivateKey(kid, sk); err != nil {
		return [32]byte{}, err
	}
	return kr.pubKeys[kid], nil
}

func (kr *KeyRing) PublicKey(kid string) ([32]byte, bool) {
	pk, ok := kr.pubKeys[kid]
	return pk, ok
}

func hasControlChars(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

// BuildCanonicalAAD constructs the 6-line UTF-8 AAD defined in spec/telemetry-wire-format.md §1.3.
func BuildCanonicalAAD(kid string, timestampMs uint64, appID, attestProvider, attestKeyID string) ([]byte, error) {
	if hasControlChars(kid) || hasControlChars(appID) || hasControlChars(attestProvider) || hasControlChars(attestKeyID) {
		return nil, errors.New("forbidden control character in canonical AAD")
	}
	var b strings.Builder
	b.WriteString("odskit-v1\n")
	b.WriteString(kid)
	b.WriteByte('\n')
	b.WriteString(strconv.FormatUint(timestampMs, 10))
	b.WriteByte('\n')
	b.WriteString(appID)
	b.WriteByte('\n')
	b.WriteString(attestProvider)
	b.WriteByte('\n')
	b.WriteString(attestKeyID)
	return []byte(b.String()), nil
}

func deriveAEADKeyAndNonce(dh, pkE, pkR [32]byte, deploymentSalt string) ([]byte, []byte, error) {
	var kemCtx [64]byte
	copy(kemCtx[0:32], pkE[:])
	copy(kemCtx[32:64], pkR[:])

	hkdfSalt := "odskit-v1-kem"
	if deploymentSalt != "" {
		hkdfSalt += ":" + deploymentSalt
	}
	prk := hkdf.Extract(sha256.New, dh[:], []byte(hkdfSalt))

	keyInfo := append([]byte("odskit-v1-key"), kemCtx[:]...)
	nonceInfo := append([]byte("odskit-v1-nonce"), kemCtx[:]...)

	aeadKey := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, prk, keyInfo), aeadKey); err != nil {
		return nil, nil, err
	}
	aeadNonce := make([]byte, chacha20poly1305.NonceSize)
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, prk, nonceInfo), aeadNonce); err != nil {
		return nil, nil, err
	}
	return aeadKey, aeadNonce, nil
}

type UnsealedFrame struct {
	KID         string
	TimestampMs uint64
	RawCBOR     []byte
	Payload     model.TelemetryPayload
}

// UnsealRaw decrypts and authenticates a BASE64URL_NOPAD odskit-hpke-v1 wire string without CBOR decoding.
func (kr *KeyRing) UnsealRaw(wireB64URL, appID, attestProvider, attestKeyID string) (kid string, tsMs uint64, plaintext []byte, err error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(wireB64URL))
	if err != nil {
		return "", 0, nil, fmt.Errorf("%w: base64url decode: %v", ErrMalformedFrame, err)
	}
	// Minimum size: 1 (ver) + 1 (kid_len) + 1 (min kid) + 8 (ts) + 32 (pkE) + 16 (poly1305 tag) = 59
	if len(raw) < 59 {
		return "", 0, nil, ErrMalformedFrame
	}
	if raw[0] != 0x01 {
		return "", 0, nil, ErrUnsupportedVersion
	}
	kidLen := int(raw[1])
	if kidLen < 1 || kidLen > 32 || len(raw) < 2+kidLen+8+32+16 {
		return "", 0, nil, ErrMalformedFrame
	}
	kid = string(raw[2 : 2+kidLen])
	skR, ok := kr.privKeys[kid]
	if !ok {
		return "", 0, nil, ErrUnknownKeyID
	}
	pkR := kr.pubKeys[kid]

	offset := 2 + kidLen
	tsMs = binary.BigEndian.Uint64(raw[offset : offset+8])
	offset += 8

	var pkE [32]byte
	copy(pkE[:], raw[offset:offset+32])
	offset += 32

	ciphertext := raw[offset:]

	dhSlice, err := curve25519.X25519(skR[:], pkE[:])
	if err != nil {
		return "", 0, nil, fmt.Errorf("%w: x25519: %v", ErrAEADAuthFailed, err)
	}
	var dh [32]byte
	copy(dh[:], dhSlice)

	aeadKey, aeadNonce, err := deriveAEADKeyAndNonce(dh, pkE, pkR, kr.deploymentSalt)
	if err != nil {
		return "", 0, nil, err
	}
	aead, err := chacha20poly1305.New(aeadKey)
	if err != nil {
		return "", 0, nil, err
	}

	aad, err := BuildCanonicalAAD(kid, tsMs, appID, attestProvider, attestKeyID)
	if err != nil {
		return "", 0, nil, err
	}

	pt, err := aead.Open(nil, aeadNonce, ciphertext, aad)
	if err != nil {
		return "", 0, nil, ErrAEADAuthFailed
	}
	return kid, tsMs, pt, nil
}

// Unseal decrypts an odskit-hpke-v1 frame and decodes the RFC 8949 CBOR TelemetryPayload.
func (kr *KeyRing) Unseal(wireB64URL, appID, attestProvider, attestKeyID string) (*UnsealedFrame, error) {
	kid, tsMs, pt, err := kr.UnsealRaw(wireB64URL, appID, attestProvider, attestKeyID)
	if err != nil {
		return nil, err
	}
	var payload model.TelemetryPayload
	if err := cbor.Unmarshal(pt, &payload); err != nil {
		return nil, fmt.Errorf("%w: cbor decode: %v", ErrMalformedFrame, err)
	}
	if len(payload.FrameNonce) != 16 || payload.Action == "" {
		return nil, fmt.Errorf("%w: missing required frame_nonce or action", ErrMalformedFrame)
	}
	return &UnsealedFrame{
		KID:         kid,
		TimestampMs: tsMs,
		RawCBOR:     pt,
		Payload:     payload,
	}, nil
}

// Seal encrypts a TelemetryPayload into a BASE64URL_NOPAD odskit-hpke-v1 frame (for tests & SDK simulators).
func Seal(kid string, recipientPK [32]byte, timestampMs uint64, appID, attestProvider, attestKeyID string, payload model.TelemetryPayload) (string, error) {
	return SealWithSalt(kid, recipientPK, timestampMs, appID, attestProvider, attestKeyID, "", payload)
}

func SealWithSalt(kid string, recipientPK [32]byte, timestampMs uint64, appID, attestProvider, attestKeyID, deploymentSalt string, payload model.TelemetryPayload) (string, error) {
	pt, err := cbor.Marshal(payload)
	if err != nil {
		return "", err
	}
	var skE [32]byte
	if _, err := io.ReadFull(rand.Reader, skE[:]); err != nil {
		return "", err
	}
	return sealRawWithEphemeralAndSalt(kid, recipientPK, skE, timestampMs, appID, attestProvider, attestKeyID, deploymentSalt, pt)
}

func SealRawWithEphemeral(kid string, recipientPK, ephemeralSK [32]byte, timestampMs uint64, appID, attestProvider, attestKeyID string, plaintext []byte) (string, error) {
	return sealRawWithEphemeralAndSalt(kid, recipientPK, ephemeralSK, timestampMs, appID, attestProvider, attestKeyID, "", plaintext)
}

func sealRawWithEphemeralAndSalt(kid string, recipientPK, ephemeralSK [32]byte, timestampMs uint64, appID, attestProvider, attestKeyID, deploymentSalt string, plaintext []byte) (string, error) {
	if len(kid) < 1 || len(kid) > 32 {
		return "", errors.New("kid must be 1..32 bytes")
	}
	pkESlice, err := curve25519.X25519(ephemeralSK[:], curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	dhSlice, err := curve25519.X25519(ephemeralSK[:], recipientPK[:])
	if err != nil {
		return "", err
	}
	var pkE, dh [32]byte
	copy(pkE[:], pkESlice)
	copy(dh[:], dhSlice)

	aeadKey, aeadNonce, err := deriveAEADKeyAndNonce(dh, pkE, recipientPK, deploymentSalt)
	if err != nil {
		return "", err
	}
	aead, err := chacha20poly1305.New(aeadKey)
	if err != nil {
		return "", err
	}
	aad, err := BuildCanonicalAAD(kid, timestampMs, appID, attestProvider, attestKeyID)
	if err != nil {
		return "", err
	}
	ct := aead.Seal(nil, aeadNonce, plaintext, aad)

	frame := make([]byte, 0, 2+len(kid)+8+32+len(ct))
	frame = append(frame, 0x01, byte(len(kid)))
	frame = append(frame, []byte(kid)...)
	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], timestampMs)
	frame = append(frame, tsBuf[:]...)
	frame = append(frame, pkE[:]...)
	frame = append(frame, ct...)
	return base64.RawURLEncoding.EncodeToString(frame), nil
}

// TokenSigner mints and verifies stateless ES256 signal verdict JWTs (/.well-known/jwks.json).
type TokenSigner struct {
	kid  string
	priv *ecdsa.PrivateKey
	ttl  time.Duration
}

func NewTokenSigner(kid string, ttl time.Duration) (*TokenSigner, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	if kid == "" {
		kid = "ods-es256-1"
	}
	if ttl <= 0 {
		ttl = 2 * time.Minute
	}
	return &TokenSigner{kid: kid, priv: priv, ttl: ttl}, nil
}

type SignalClaims struct {
	Issuer       string           `json:"iss"`
	EvaluationID string           `json:"evl"`
	DeviceID     string           `json:"dev"`
	Action       string           `json:"act"`
	RiskScore    int              `json:"scr"`
	RiskTier     model.RiskTier   `json:"tir"`
	ActionHint   model.ActionHint `json:"hnt"`
	IssuedAt     int64            `json:"iat"`
	ExpiresAt    int64            `json:"exp"`
}

func (ts *TokenSigner) Mint(v *model.IntelligenceVerdict, now time.Time) (token string, exp int64, err error) {
	exp = now.Add(ts.ttl).Unix()
	hdrJSON, _ := json.Marshal(map[string]string{
		"alg": "ES256",
		"typ": "ods-verdict+jwt",
		"kid": ts.kid,
	})
	claimsJSON, err := json.Marshal(SignalClaims{
		Issuer:       "ods-kit",
		EvaluationID: v.EvaluationID,
		DeviceID:     v.Device.DeviceID,
		Action:       v.Action,
		RiskScore:    v.RiskScore,
		RiskTier:     v.RiskTier,
		ActionHint:   v.ActionHint,
		IssuedAt:     now.Unix(),
		ExpiresAt:    exp,
	})
	if err != nil {
		return "", 0, err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, ts.priv, digest[:])
	if err != nil {
		return "", 0, err
	}
	var sig [64]byte
	r.FillBytes(sig[0:32])
	s.FillBytes(sig[32:64])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig[:]), exp, nil
}

func (ts *TokenSigner) Verify(jwtStr string, now time.Time) (*SignalClaims, error) {
	parts := strings.Split(jwtStr, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed jwt")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return nil, errors.New("invalid jwt signature encoding")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r := new(big.Int).SetBytes(sig[0:32])
	s := new(big.Int).SetBytes(sig[32:64])
	if !ecdsa.Verify(&ts.priv.PublicKey, digest[:], r, s) {
		return nil, errors.New("jwt signature verification failed")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var claims SignalClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, err
	}
	if now.Unix() > claims.ExpiresAt {
		return nil, errors.New("jwt expired")
	}
	return &claims, nil
}

func (ts *TokenSigner) JWKSJSON() ([]byte, error) {
	var xBuf, yBuf [32]byte
	ts.priv.PublicKey.X.FillBytes(xBuf[:])
	ts.priv.PublicKey.Y.FillBytes(yBuf[:])
	doc := map[string]any{
		"keys": []map[string]string{
			{
				"kty": "EC",
				"crv": "P-256",
				"kid": ts.kid,
				"use": "sig",
				"alg": "ES256",
				"x":   base64.RawURLEncoding.EncodeToString(xBuf[:]),
				"y":   base64.RawURLEncoding.EncodeToString(yBuf[:]),
			},
		},
	}
	return json.Marshal(doc)
}

// ConstantTimeEqual compares two strings in constant time.
func ConstantTimeEqual(a, b string) bool {
	return hmac.Equal([]byte(a), []byte(b))
}
