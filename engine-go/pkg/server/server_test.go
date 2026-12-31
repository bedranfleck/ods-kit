package server_test

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	attestmw "github.com/bedranfleck/attest-kit/verifier-go/pkg/middleware/http"
	attestverdict "github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"

	"github.com/bedranfleck/ods-kit/engine-go/pkg/engine"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/envelope"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/model"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/server"
)

func randNonce() []byte {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return b
}

func TestOpenAPI31EndpointsErrorBranchesAndMiddleware(t *testing.T) {
	kr := envelope.NewKeyRing()
	pk, _ := kr.GenerateKey("k1")
	eng, err := engine.New(engine.Config{Keys: kr})
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	srv := server.New(eng)
	if srv.Metrics() == nil {
		t.Fatal("expected non-nil metrics")
	}

	// 1. GET /healthz & GET /.well-known/jwks.json
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != 200 {
		t.Fatalf("healthz failed: %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/.well-known/jwks.json", nil))
	if rec.Code != 200 {
		t.Fatalf("jwks failed: %d", rec.Code)
	}

	// Error branches on /v1/evaluate, /v1/tokens, /v1/feedback, /v1/devices/{id}
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/evaluate", strings.NewReader("{bad-json")))
	if rec.Code != 400 {
		t.Fatalf("expected 400 on bad evaluate json, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/evaluate", strings.NewReader(`{"telemetry":"","app_id":"a"}`)))
	if rec.Code != 400 {
		t.Fatalf("expected 400 on empty telemetry, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/tokens", strings.NewReader(`{"telemetry":"","app_id":"a"}`)))
	if rec.Code != 400 {
		t.Fatalf("expected 400 on invalid /v1/tokens, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/feedback", strings.NewReader("{bad")))
	if rec.Code != 400 {
		t.Fatalf("expected 400 on bad feedback json, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/feedback", strings.NewReader(`{"evaluation_id":"missing","outcome":"STEP_UP_PASSED"}`)))
	if rec.Code != 404 {
		t.Fatalf("expected 404 on missing feedback eval, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/devices/dev_missing", nil))
	if rec.Code != 404 {
		t.Fatalf("expected 404 on missing device, got %d", rec.Code)
	}

	// 2. Issue dynamic probe challenge via POST /v1/challenges/probes & evaluate
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/challenges/probes", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"challenge_id"`) {
		t.Fatalf("probe challenge endpoint failed: %d %s", rec.Code, rec.Body.String())
	}

	nowMs := uint64(time.Now().UTC().UnixMilli())
	p := model.TelemetryPayload{
		FrameNonce:       randNonce(),
		Action:           "signup",
		SDKVersion:       "0.1.0",
		OSType:           "ios",
		Hardware:         model.HardwareSignals{DeviceModel: "iPhone17,1", CPUCores: 6},
		Integrity:        model.IntegritySignals{LibcSyscallConsistent: true},
		Behavioral:       model.BehavioralSignals{TouchCount: 10, ContactAreaStd: 1.5, TouchIMUCorrelation: 0.8},
		ProbeChallengeID: "invalid_probe_to_exercise_penalty",
	}
	wire, _ := envelope.Seal("k1", pk, nowMs, "TEAM.com.social", "ios_app_attest", "ios_k1", p)
	evalBody, _ := json.Marshal(map[string]any{
		"telemetry":    wire,
		"app_id":       "TEAM.com.social",
		"subject_hash": "subj_1",
	})
	reqEval := httptest.NewRequest("POST", "/v1/evaluate", bytes.NewReader(evalBody))
	reqEval = reqEval.WithContext(attestmw.WithVerdict(reqEval.Context(), &attestverdict.TrustVerdict{
		Tier:     attestverdict.TierVerified,
		Provider: attestverdict.ProviderIOSAppAttest,
		KeyID:    "ios_k1",
		AppID:    "TEAM.com.social",
	}))
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, reqEval)
	if rec.Code != 200 {
		t.Fatalf("evaluate failed: %d %s", rec.Code, rec.Body.String())
	}
	var verdictOut model.IntelligenceVerdict
	_ = json.Unmarshal(rec.Body.Bytes(), &verdictOut)

	// 3. POST /v1/tokens with AttestKit context + JSON body
	p2 := p
	p2.FrameNonce = randNonce()
	wire2, _ := envelope.Seal("k1", pk, nowMs, "TEAM.com.social", "ios_app_attest", "ios_k1", p2)
	tokBody, _ := json.Marshal(map[string]string{"telemetry": wire2})
	reqTok := httptest.NewRequest("POST", "/v1/tokens", bytes.NewReader(tokBody))
	reqTok = reqTok.WithContext(attestmw.WithVerdict(reqTok.Context(), &attestverdict.TrustVerdict{
		Tier:     attestverdict.TierVerified,
		Provider: attestverdict.ProviderIOSAppAttest,
		KeyID:    "ios_k1",
		AppID:    "TEAM.com.social",
	}))
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, reqTok)
	if rec.Code != 200 {
		t.Fatalf("mint token failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Feedback, GetDevice, DeleteSubject, Metrics (verifies both evals & errors rendered)
	fbBody, _ := json.Marshal(map[string]string{
		"evaluation_id": verdictOut.EvaluationID,
		"outcome":       "LEGITIMATE_CONFIRMED",
	})
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/feedback", bytes.NewReader(fbBody)))
	if rec.Code != 200 {
		t.Fatalf("feedback failed: %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/devices/"+verdictOut.Device.DeviceID, nil))
	if rec.Code != 200 {
		t.Fatalf("get device failed: %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("DELETE", "/v1/subjects/subj_1", nil))
	if rec.Code != 204 {
		t.Fatalf("delete subject failed: %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "odskit_errors_total") {
		t.Fatalf("metrics failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Middleware enforce vs shadow mode
	protected := server.Middleware(eng, "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Invalid telemetry in enforce mode -> 400
	reqBadEnv := httptest.NewRequest("POST", "/v1/checkout", nil)
	reqBadEnv.Header.Set("X-ODS-Telemetry", "corrupt$$$")
	reqBadEnv.Header.Set("X-ODS-App-Id", "TEAM.com.social")
	rec = httptest.NewRecorder()
	protected.ServeHTTP(rec, reqBadEnv)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on corrupt telemetry in enforce mode, got %d", rec.Code)
	}

	// Valid AttestKit context + X-ODS-Telemetry -> 200
	p3 := p
	p3.FrameNonce = randNonce()
	wire3, _ := envelope.Seal("k1", pk, nowMs, "TEAM.com.social", "ios_app_attest", "ios_k1", p3)
	reqChain := httptest.NewRequest("POST", "/v1/checkout", nil)
	reqChain.Header.Set("X-ODS-Telemetry", wire3)
	reqChain.Header.Set("X-ODS-Verdict-Spoofed", "evil")
	reqChain = reqChain.WithContext(attestmw.WithVerdict(reqChain.Context(), &attestverdict.TrustVerdict{
		Tier:     attestverdict.TierVerified,
		Provider: attestverdict.ProviderIOSAppAttest,
		KeyID:    "ios_k1",
		AppID:    "TEAM.com.social",
	}))
	rec = httptest.NewRecorder()
	protected.ServeHTTP(rec, reqChain)
	if rec.Code != http.StatusOK {
		t.Fatalf("chained middleware failed: %d", rec.Code)
	}

	// Shadow mode pass-through on missing and corrupt telemetry
	shadowPol := model.DefaultPolicy()
	shadowPol.Defaults.Enforcement = "shadow"
	shadowEng, _ := engine.New(engine.Config{Keys: kr, Policy: shadowPol})
	shadowMW := server.Middleware(shadowEng, "TEAM.com.social", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec = httptest.NewRecorder()
	shadowMW.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/feed", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected shadow pass-through on missing header, got %d", rec.Code)
	}
	reqShadowBad := httptest.NewRequest("GET", "/v1/feed", nil)
	reqShadowBad.Header.Set("X-ODS-Telemetry", "bad$$$")
	rec = httptest.NewRecorder()
	shadowMW.ServeHTTP(rec, reqShadowBad)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected shadow pass-through on bad header, got %d", rec.Code)
	}
}
