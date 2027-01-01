package envelope_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/bedranfleck/ods-kit/engine-go/pkg/envelope"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/model"
)

type hpkeGoldenFile struct {
	HPKE struct {
		RecipientSKHex   string `json:"recipient_sk_hex"`
		RecipientPKHex   string `json:"recipient_pk_hex"`
		EphemeralSKHex   string `json:"ephemeral_sk_hex"`
		KID              string `json:"kid"`
		TimestampMs      uint64 `json:"timestamp_ms"`
		AppID            string `json:"app_id"`
		AttestProvider   string `json:"attest_provider"`
		AttestKeyID      string `json:"attest_key_id"`
		PlaintextCBORHex string `json:"plaintext_cbor_hex"`
		WireB64URL       string `json:"wire_b64url"`
	} `json:"hpke_envelope"`
}

func TestHPKEGoldenVectorsAndRoundtrip(t *testing.T) {
	raw, err := os.ReadFile("../../../spec/vectors/golden-vectors.json")
	if err != nil {
		t.Fatalf("read golden vectors: %v", err)
	}
	var gv hpkeGoldenFile
	if err := json.Unmarshal(raw, &gv); err != nil {
		t.Fatalf("parse golden vectors: %v", err)
	}

	skBytes, _ := hex.DecodeString(gv.HPKE.RecipientSKHex)
	var skR [32]byte
	copy(skR[:], skBytes)

	skEBytes, _ := hex.DecodeString(gv.HPKE.EphemeralSKHex)
	var skE [32]byte
	copy(skE[:], skEBytes)

	ptExpected, _ := hex.DecodeString(gv.HPKE.PlaintextCBORHex)

	kr := envelope.NewKeyRing()
	if err := kr.AddPrivateKey(gv.HPKE.KID, skR); err != nil {
		t.Fatalf("add private key: %v", err)
	}
	pkR, ok := kr.PublicKey(gv.HPKE.KID)
	if !ok || hex.EncodeToString(pkR[:]) != gv.HPKE.RecipientPKHex {
		t.Fatalf("public key mismatch: got %x, want %s", pkR, gv.HPKE.RecipientPKHex)
	}

	// Verify byte-exact seal matches Python & C++20 golden wire string
	sealedWire, err := envelope.SealRawWithEphemeral(
		gv.HPKE.KID, pkR, skE, gv.HPKE.TimestampMs,
		gv.HPKE.AppID, gv.HPKE.AttestProvider, gv.HPKE.AttestKeyID, ptExpected,
	)
	if err != nil {
		t.Fatalf("seal raw: %v", err)
	}
	if sealedWire != gv.HPKE.WireB64URL {
		t.Fatalf("wire mismatch:\ngot:  %s\nwant: %s", sealedWire, gv.HPKE.WireB64URL)
	}

	// Verify unseal matches plaintext and decodes CBOR
	frame, err := kr.Unseal(gv.HPKE.WireB64URL, gv.HPKE.AppID, gv.HPKE.AttestProvider, gv.HPKE.AttestKeyID)
	if err != nil {
		t.Fatalf("unseal golden vector: %v", err)
	}
	if !bytes.Equal(frame.RawCBOR, ptExpected) || frame.Payload.Action != "login" {
		t.Fatalf("unexpected decoded payload: %+v", frame.Payload)
	}

	// Verify AttestKit AAD downgrade / key transplant fails with ErrAEADAuthFailed
	if _, err := kr.Unseal(gv.HPKE.WireB64URL, gv.HPKE.AppID, gv.HPKE.AttestProvider, "tampered_key_id"); !errors.Is(err, envelope.ErrAEADAuthFailed) {
		t.Fatalf("expected ErrAEADAuthFailed on AAD mismatch, got %v", err)
	}
	if _, err := kr.Unseal(gv.HPKE.WireB64URL, gv.HPKE.AppID, "", ""); !errors.Is(err, envelope.ErrAEADAuthFailed) {
		t.Fatalf("expected ErrAEADAuthFailed on header-stripping downgrade, got %v", err)
	}

	// Full Seal -> Unseal roundtrip with fresh generated key
	genPK, err := kr.GenerateKey("k2")
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	fullPayload := model.TelemetryPayload{
		FrameNonce: []byte("0123456789abcdef"),
		Action:     "checkout",
		SDKVersion: "0.1.0",
		OSType:     "ios",
	}
	wire2, err := envelope.Seal("k2", genPK, 1767106900000, "TEAM.com.shop", "ios_app_attest", "ios_key_1", fullPayload)
	if err != nil {
		t.Fatalf("seal full: %v", err)
	}
	f2, err := kr.Unseal(wire2, "TEAM.com.shop", "ios_app_attest", "ios_key_1")
	if err != nil || f2.Payload.Action != "checkout" {
		t.Fatalf("unseal full failed: %v", err)
	}

	// Deployment salt polymorphism test
	saltedWire, err := envelope.SealWithSalt("k2", genPK, 1767106900000, "TEAM.com.shop", "", "", "acme-salt-v1", fullPayload)
	if err != nil {
		t.Fatalf("seal with salt: %v", err)
	}
	if _, err := kr.Unseal(saltedWire, "TEAM.com.shop", "", ""); !errors.Is(err, envelope.ErrAEADAuthFailed) {
		t.Fatalf("expected unsalted keyring to reject salted envelope, got %v", err)
	}
	kr.SetDeploymentSalt("acme-salt-v1")
	if _, err := kr.Unseal(saltedWire, "TEAM.com.shop", "", ""); err != nil {
		t.Fatalf("expected matching salt keyring to unseal: %v", err)
	}
	kr.SetDeploymentSalt("")

	// Error edge cases
	if err := kr.AddPrivateKey("bad\nkid", skR); err == nil {
		t.Fatal("expected invalid kid error")
	}
	if _, err := envelope.BuildCanonicalAAD("k1", 1, "app\n", "", ""); err == nil {
		t.Fatal("expected control char rejection in AAD")
	}
	if _, err := kr.Unseal("not-valid-b64$$$", "app", "", ""); !errors.Is(err, envelope.ErrMalformedFrame) {
		t.Fatalf("expected malformed frame, got %v", err)
	}
	if _, err := kr.Unseal("short", "app", "", ""); !errors.Is(err, envelope.ErrMalformedFrame) {
		t.Fatalf("expected malformed short frame, got %v", err)
	}
	otherKR := envelope.NewKeyRing()
	if _, err := otherKR.Unseal(wire2, "TEAM.com.shop", "ios_app_attest", "ios_key_1"); !errors.Is(err, envelope.ErrUnknownKeyID) {
		t.Fatalf("expected unknown key id, got %v", err)
	}
}

func TestTokenSignerMintVerifyAndJWKS(t *testing.T) {
	ts, err := envelope.NewTokenSigner("", 0)
	if err != nil {
		t.Fatalf("new token signer: %v", err)
	}
	now := time.Unix(1767107000, 0).UTC()
	v := &model.IntelligenceVerdict{
		EvaluationID: "evl_123",
		Action:       "transfer",
		RiskScore:    18,
		RiskTier:     model.RiskLow,
		ActionHint:   model.ActionAllow,
		Device:       model.DeviceSummary{DeviceID: "dev_abc"},
	}

	tok, exp, err := ts.Mint(v, now)
	if err != nil || exp <= now.Unix() {
		t.Fatalf("mint token: %v", err)
	}

	claims, err := ts.Verify(tok, now.Add(30*time.Second))
	if err != nil || claims.DeviceID != "dev_abc" || claims.EvaluationID != "evl_123" {
		t.Fatalf("verify valid token: %v %+v", err, claims)
	}

	// Expired token
	if _, err := ts.Verify(tok, now.Add(10*time.Minute)); err == nil {
		t.Fatal("expected expired jwt error")
	}
	// Tampered token
	if _, err := ts.Verify(tok+"a", now); err == nil {
		t.Fatal("expected signature failure")
	}
	if _, err := ts.Verify("bad.jwt", now); err == nil {
		t.Fatal("expected malformed jwt failure")
	}

	jwks, err := ts.JWKSJSON()
	if err != nil || !bytes.Contains(jwks, []byte(`"alg":"ES256"`)) {
		t.Fatalf("jwks failed: %v %s", err, string(jwks))
	}
	if !envelope.ConstantTimeEqual("abc", "abc") || envelope.ConstantTimeEqual("abc", "def") {
		t.Fatal("constant time equal failed")
	}
}
