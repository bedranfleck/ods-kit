package engine_test

import (
	"context"
	"crypto/rand"
	"math"
	"testing"
	"time"

	attestverdict "github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"

	"github.com/bedranfleck/ods-kit/engine-go/pkg/engine"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/envelope"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/model"
)

func makeNonce() []byte {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return b
}

func makeEmb(seed float64, sign float64) []float64 {
	out := make([]float64, 32)
	var n float64
	for i := range 32 {
		v := sign * math.Cos(seed*float64(i+1)+0.2)
		out[i] = v
		n += v * v
	}
	for i := range 32 {
		out[i] /= math.Sqrt(n)
	}
	return out
}

func TestEngineEvaluateAttestKitFusionScamATOAndFeedback(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1767108000, 0).UTC()

	if _, err := engine.New(engine.Config{}); err == nil {
		t.Fatal("expected error when KeyRing is nil")
	}

	kr := envelope.NewKeyRing()
	pk, err := kr.GenerateKey("k1")
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}

	pol := model.DefaultPolicy()
	reqBind := true
	pol.Actions = append(pol.Actions, model.ActionPolicy{
		Name:                 "strict_attest_route",
		RequireAttestBinding: &reqBind,
		StepUpAtScore:        40,
		BlockAtScore:         75,
	})

	eng, err := engine.New(engine.Config{
		Keys:   kr,
		Policy: pol,
		Now:    func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	if eng.TokenSigner() == nil || eng.Policy() == nil {
		t.Fatal("expected non-nil TokenSigner and Policy")
	}

	// Input validation error branches
	if _, err := eng.Evaluate(ctx, engine.EvaluateInput{}); err == nil {
		t.Fatal("expected missing telemetry error")
	}
	if _, err := eng.Evaluate(ctx, engine.EvaluateInput{TelemetryB64URL: "abc"}); err == nil {
		t.Fatal("expected missing app_id error")
	}
	if _, err := eng.Evaluate(ctx, engine.EvaluateInput{TelemetryB64URL: "bad$$$", AppID: "com.acme.bank"}); err == nil {
		t.Fatal("expected malformed envelope error")
	}

	av := &attestverdict.TrustVerdict{
		Tier:            attestverdict.TierVerified,
		Provider:        attestverdict.ProviderAndroidKeyAttestation,
		KeyID:           "hw_key_pixel_1",
		AppID:           "com.acme.bank",
		HardwareBacked:  true,
		DeviceIntegrity: attestverdict.DeviceIntegrityStrong,
	}

	basePayload := model.TelemetryPayload{
		Action:     "login",
		SDKVersion: "0.1.0",
		OSType:     "android",
		OSVersion:  "16",
		Anchors:    model.AnchorSignals{DRMDeviceID: "wv_anchor_shared"},
		Hardware: model.HardwareSignals{
			DeviceModel: "Pixel 9 Pro",
			CPUCores:    8,
			RAMMBBucket: 16384,
		},
		Integrity: model.IntegritySignals{
			Flags:                 0,
			LibcSyscallConsistent: true,
		},
		Behavioral: model.BehavioralSignals{
			TouchCount:          14,
			SwipeCount:          2,
			KeystrokeCount:      6,
			ChordToArcMean:      0.92,
			JerkStd:             32000,
			ContactAreaStd:      2.1,
			TouchIMUCorrelation: 0.85,
			IMUNoiseFloorRadS:   0.02,
			TremorEnergy8To12Hz: 0.28,
			KeyHoldP50Ms:        75,
			KeyFlightStdMs:      22,
			Embedding32:         makeEmb(1.5, 1.0),
		},
	}

	// AAD binding mismatch check
	pMismatch := basePayload
	pMismatch.FrameNonce = makeNonce()
	wireBound, _ := envelope.Seal("k1", pk, uint64(now.UnixMilli()), "com.acme.bank", string(av.Provider), av.KeyID, pMismatch)
	if _, err := eng.Evaluate(ctx, engine.EvaluateInput{
		TelemetryB64URL: wireBound,
		AppID:           "com.acme.bank", // missing AttestVerdict -> AAD mismatch!
	}); err != nil {
		if err.Error() == "" {
			t.Fatal("expected non-empty error string")
		}
	} else {
		t.Fatal("expected AAD mismatch when AttestVerdict omitted")
	}

	// RequireAttestBinding policy enforcement
	pStrict := basePayload
	pStrict.FrameNonce = makeNonce()
	pStrict.Action = "strict_attest_route"
	wireUnbound, _ := envelope.Seal("k1", pk, uint64(now.UnixMilli()), "com.acme.bank", "", "", pStrict)
	if _, err := eng.Evaluate(ctx, engine.EvaluateInput{
		TelemetryB64URL: wireUnbound,
		AppID:           "com.acme.bank",
	}); err == nil {
		t.Fatal("expected RequireAttestBinding failure")
	}

	// Enroll subject_alice across 3 verified low-risk sessions
	var lastEvalID, devID string
	for range 3 {
		p := basePayload
		p.FrameNonce = makeNonce()
		wire, _ := envelope.Seal("k1", pk, uint64(now.UnixMilli()), "com.acme.bank", string(av.Provider), av.KeyID, p)
		v, err := eng.Evaluate(ctx, engine.EvaluateInput{
			TelemetryB64URL: wire,
			AppID:           "com.acme.bank",
			SubjectHash:     "subject_alice",
			AttestVerdict:   av,
		})
		if err != nil || v.RiskTier != model.RiskLow || v.ActionHint != model.ActionAllow {
			t.Fatalf("expected LOW/ALLOW, got %+v err=%v", v, err)
		}
		lastEvalID = v.EvaluationID
		devID = v.Device.DeviceID
	}

	// Mark Alice's device TRUSTED via feedback, then test Trusted bonus + Multi-Account + Reinstall + Impostor ATO + Degraded attestation
	fb1, err := eng.ApplyFeedback(ctx, lastEvalID, model.OutcomeStepUpPassed)
	if err != nil || fb1.DeviceReputation != model.ReputationTrusted {
		t.Fatalf("feedback step_up_passed: %v %+v", err, fb1)
	}

	// Simulate 3 reinstalls + 3 distinct accounts on same Widevine anchor + DEGRADED attestation + VPN + MockLocation -> MEDIUM/HIGH STEP_UP_AUTH
	for idx, subj := range []string{"mule_1", "mule_2", "subject_alice"} {
		pRe := basePayload
		pRe.FrameNonce = makeNonce()
		if subj == "subject_alice" {
			// Invert embedding to trigger biometric familiarity mismatch + bot/RAT signals
			pRe.Behavioral.Embedding32 = makeEmb(1.5, -1.0)
			pRe.Integrity.Flags = model.FlagVpnActive | model.FlagMockLocationDetected
		}
		degAV := &attestverdict.TrustVerdict{
			Tier:            attestverdict.TierDegraded,
			Provider:        attestverdict.ProviderAndroidKeyAttestation,
			KeyID:           "rotated_key_" + string(rune('a'+idx)),
			DeviceIntegrity: attestverdict.DeviceIntegrityBasic,
		}
		wRe, _ := envelope.Seal("k1", pk, uint64(now.UnixMilli()), "com.acme.bank", string(degAV.Provider), degAV.KeyID, pRe)
		vRe, err := eng.Evaluate(ctx, engine.EvaluateInput{
			TelemetryB64URL: wRe,
			AppID:           "com.acme.bank",
			SubjectHash:     subj,
			AttestVerdict:   degAV,
		})
		if err != nil {
			t.Fatalf("reinstall eval %d failed: %v", idx, err)
		}
		if subj == "subject_alice" && vRe.RiskScore < 45 {
			t.Fatalf("expected elevated multi-account + reinstall + ATO risk score, got %+v", vRe)
		}
	}

	// APP Social Engineering Scam -> STEP_UP_SCAM_WARNING
	scamPayload := basePayload
	scamPayload.FrameNonce = makeNonce()
	scamPayload.Action = "wire_transfer_submit"
	scamPayload.Behavioral.PasteSensitiveCount = 1
	scamPayload.Context = model.ContextSignals{
		VoiceCallActive:   true,
		ScreenCaptured:    true,
		AppSwitchCount60s: 4,
		HesitationMs:      5000,
	}
	wireScam, _ := envelope.Seal("k1", pk, uint64(now.UnixMilli()), "com.acme.bank", string(av.Provider), av.KeyID, scamPayload)
	vScam, err := eng.Evaluate(ctx, engine.EvaluateInput{
		TelemetryB64URL: wireScam,
		AppID:           "com.acme.bank",
		SubjectHash:     "subject_alice",
		AttestVerdict:   av,
	})
	if err != nil || vScam.ActionHint != model.ActionStepUpScamWarning {
		t.Fatalf("expected STEP_UP_SCAM_WARNING, got %+v err=%v", vScam, err)
	}

	// Replay & Expired checks
	if _, err := eng.Evaluate(ctx, engine.EvaluateInput{TelemetryB64URL: wireScam, AppID: "com.acme.bank", AttestVerdict: av}); err == nil {
		t.Fatal("expected replay rejection")
	}
	oldP := basePayload
	oldP.FrameNonce = makeNonce()
	wireExpired, _ := envelope.Seal("k1", pk, uint64(now.Add(-10*time.Minute).UnixMilli()), "com.acme.bank", "", "", oldP)
	if _, err := eng.Evaluate(ctx, engine.EvaluateInput{TelemetryB64URL: wireExpired, AppID: "com.acme.bank"}); err == nil {
		t.Fatal("expected expired telemetry error")
	}

	// Invalid Attestation + Bot behavioral + Frida -> CRITICAL / BLOCK
	compromisedP := basePayload
	compromisedP.FrameNonce = makeNonce()
	compromisedP.Integrity.Flags = model.FlagFridaOrInstrumentation | model.FlagRootOrJailbreak
	compromisedP.Behavioral.TouchIMUCorrelation = 0
	compromisedP.Behavioral.IMUNoiseFloorRadS = 0
	compromisedP.Behavioral.ContactAreaStd = 0
	badAV := &attestverdict.TrustVerdict{
		Tier:            attestverdict.TierInvalid,
		Provider:        attestverdict.ProviderAndroidPlayIntegrity,
		DeviceIntegrity: attestverdict.DeviceIntegrityVirtual,
	}
	wireComp, _ := envelope.Seal("k1", pk, uint64(now.UnixMilli()), "com.acme.bank", string(badAV.Provider), "", compromisedP)
	vComp, err := eng.Evaluate(ctx, engine.EvaluateInput{
		TelemetryB64URL: wireComp,
		AppID:           "com.acme.bank",
		AttestVerdict:   badAV,
	})
	if err != nil || vComp.ActionHint != model.ActionBlock {
		t.Fatalf("expected CRITICAL/BLOCK, got %+v err=%v", vComp, err)
	}

	// Feedback outcomes & subsequent blocklisted evaluation
	fb2, err := eng.ApplyFeedback(ctx, vScam.EvaluationID, model.OutcomeConfirmedAPPScam)
	if err != nil || fb2.DeviceReputation != model.ReputationSuspicious {
		t.Fatalf("feedback app scam: %v %+v", err, fb2)
	}
	// Re-evaluate suspicious device
	pSusp := basePayload
	pSusp.FrameNonce = makeNonce()
	wSusp, _ := envelope.Seal("k1", pk, uint64(now.UnixMilli()), "com.acme.bank", string(av.Provider), av.KeyID, pSusp)
	_, _ = eng.Evaluate(ctx, engine.EvaluateInput{TelemetryB64URL: wSusp, AppID: "com.acme.bank", AttestVerdict: av})

	fb3, err := eng.ApplyFeedback(ctx, vScam.EvaluationID, model.OutcomeConfirmedATO)
	if err != nil || fb3.DeviceReputation != model.ReputationBlocklisted {
		t.Fatalf("feedback confirmed ato: %v %+v", err, fb3)
	}
	// Re-evaluate blocklisted device -> BLOCK
	pBlk := basePayload
	pBlk.FrameNonce = makeNonce()
	wBlk, _ := envelope.Seal("k1", pk, uint64(now.UnixMilli()), "com.acme.bank", string(av.Provider), av.KeyID, pBlk)
	vBlk, err := eng.Evaluate(ctx, engine.EvaluateInput{TelemetryB64URL: wBlk, AppID: "com.acme.bank", AttestVerdict: av})
	if err != nil || vBlk.ActionHint != model.ActionBlock {
		t.Fatalf("expected blocklisted device to be BLOCKED, got %+v err=%v", vBlk, err)
	}

	if _, err := eng.ApplyFeedback(ctx, vScam.EvaluationID, "UNKNOWN_OUTCOME"); err == nil {
		t.Fatal("expected unsupported outcome error")
	}
	if _, err := eng.ApplyFeedback(ctx, "evl_unknown", model.OutcomeStepUpPassed); err == nil {
		t.Fatal("expected 404 on unknown evaluation")
	}
	if _, err := eng.GetDevice(ctx, devID); err != nil {
		t.Fatalf("get device: %v", err)
	}
	if _, err := eng.GetDevice(ctx, "dev_missing"); err == nil {
		t.Fatal("expected 404 on missing device")
	}
	if err := eng.DeleteSubject(ctx, "subject_alice"); err != nil {
		t.Fatalf("delete subject: %v", err)
	}
}
