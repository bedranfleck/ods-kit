// Package probe issues and verifies stateless HMAC-signed dynamic runtime probe
// challenges so static replay scripts cannot precompute client telemetry payloads.
package probe

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
)

var (
	ErrInvalidChallenge = errors.New("invalid probe challenge token")
	ErrExpiredChallenge = errors.New("probe challenge expired")
	ErrMismatchResponse = errors.New("probe response digest mismatch")
)

type IssuedChallenge struct {
	ChallengeID string `json:"challenge_id"`
	Nonce       string `json:"nonce"`
	ProbeMask   uint64 `json:"probe_mask"`
	ExpiresAt   int64  `json:"expires_at"`
}

type tokenPayload struct {
	NonceHash []byte `json:"nh"`
	Mask      uint64 `json:"m"`
	Exp       int64  `json:"exp"`
}

type Manager struct {
	secret []byte
	ttl    time.Duration
}

func NewManager(secret []byte, ttl time.Duration) (*Manager, error) {
	if len(secret) == 0 {
		var rnd [32]byte
		if _, err := io.ReadFull(rand.Reader, rnd[:]); err != nil {
			return nil, err
		}
		secret = rnd[:]
	}
	if ttl <= 0 {
		ttl = 2 * time.Minute
	}
	cp := make([]byte, len(secret))
	copy(cp, secret)
	return &Manager{secret: cp, ttl: ttl}, nil
}

func (m *Manager) Issue(now time.Time) (*IssuedChallenge, error) {
	var nonceRaw [24]byte
	if _, err := io.ReadFull(rand.Reader, nonceRaw[:]); err != nil {
		return nil, err
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceRaw[:])

	var maskBuf [8]byte
	_, _ = io.ReadFull(rand.Reader, maskBuf[:])
	// Select a non-zero dynamic subset of bits [0..11]
	probeMask := (binary.BigEndian.Uint64(maskBuf[:]) & 0x0fff) | 0x0019

	exp := now.Add(m.ttl).Unix()
	nh := sha256.Sum256([]byte(nonce))
	bodyJSON, err := json.Marshal(tokenPayload{
		NonceHash: nh[:],
		Mask:      probeMask,
		Exp:       exp,
	})
	if err != nil {
		return nil, err
	}
	b64Body := base64.RawURLEncoding.EncodeToString(bodyJSON)
	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte("odskit-probe-tok-v1." + b64Body))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	return &IssuedChallenge{
		ChallengeID: b64Body + "." + sig,
		Nonce:       nonce,
		ProbeMask:   probeMask,
		ExpiresAt:   exp,
	}, nil
}

// ComputeExpectedResponse computes the normative 32-byte client probe digest:
// HMAC-SHA256(key = UTF8(nonce), data = "odskit-probe-v1:" || BE64(flags & mask) || consistent_byte || simhash_128)
func ComputeExpectedResponse(nonce string, probeMask, integrityFlags uint64, libcSyscallConsistent bool, simHash [16]byte) [32]byte {
	var msg [16 + 8 + 1 + 16]byte
	copy(msg[0:16], []byte("odskit-probe-v1:"))
	binary.BigEndian.PutUint64(msg[16:24], integrityFlags&probeMask)
	if libcSyscallConsistent {
		msg[24] = 1
	} else {
		msg[24] = 0
	}
	copy(msg[25:41], simHash[:])

	mac := hmac.New(sha256.New, []byte(nonce))
	mac.Write(msg[:])
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// Verify checks the stateless HMAC challenge token, expiration, nonce binding, and client response digest.
func (m *Manager) Verify(challengeID, nonce string, response []byte, integrityFlags uint64, libcSyscallConsistent bool, simHash [16]byte, now time.Time) error {
	parts := strings.Split(challengeID, ".")
	if len(parts) != 2 || len(response) != 32 || nonce == "" {
		return ErrInvalidChallenge
	}
	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte("odskit-probe-tok-v1." + parts[0]))
	expectedSig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !hmac.Equal(mac.Sum(nil), expectedSig) {
		return ErrInvalidChallenge
	}

	rawBody, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return ErrInvalidChallenge
	}
	var tok tokenPayload
	if err := json.Unmarshal(rawBody, &tok); err != nil {
		return ErrInvalidChallenge
	}
	if now.Unix() > tok.Exp {
		return ErrExpiredChallenge
	}
	nh := sha256.Sum256([]byte(nonce))
	if !hmac.Equal(nh[:], tok.NonceHash) {
		return ErrInvalidChallenge
	}

	expectedResp := ComputeExpectedResponse(nonce, tok.Mask, integrityFlags, libcSyscallConsistent, simHash)
	if !hmac.Equal(expectedResp[:], response) {
		return ErrMismatchResponse
	}
	return nil
}
