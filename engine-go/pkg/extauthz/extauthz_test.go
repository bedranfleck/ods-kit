package extauthz_test

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"

	"github.com/bedranfleck/ods-kit/engine-go/pkg/engine"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/envelope"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/extauthz"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/model"
)

func randNonce16() []byte {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return b
}

func makeCheckReq(method, path string, headers map[string]string) *authv3.CheckRequest {
	return &authv3.CheckRequest{
		Attributes: &authv3.AttributeContext{
			Request: &authv3.AttributeContext_Request{
				Http: &authv3.AttributeContext_HttpRequest{
					Method:  method,
					Path:    path,
					Headers: headers,
				},
			},
		},
	}
}

func TestEnvoyExtAuthzChainingAndEnforcement(t *testing.T) {
	ctx := context.Background()
	kr := envelope.NewKeyRing()
	pk, _ := kr.GenerateKey("k1")
	eng, _ := engine.New(engine.Config{Keys: kr})

	srv := extauthz.New(eng, "com.acme.fintech", true)
	gs := grpc.NewServer()
	srv.Register(gs)
	gs.Stop()

	// 1. Nil HTTP request attributes -> PermissionDenied 400
	respNil, err := srv.Check(ctx, &authv3.CheckRequest{})
	if err != nil || respNil.GetStatus().GetCode() != int32(codes.PermissionDenied) {
		t.Fatalf("expected denied on nil http attrs, got %+v", respNil)
	}

	// 2. Missing X-ODS-Telemetry in enforce mode -> PermissionDenied 403
	respMiss, _ := srv.Check(ctx, makeCheckReq("POST", "/v1/transfers", map[string]string{}))
	if respMiss.GetStatus().GetCode() != int32(codes.PermissionDenied) {
		t.Fatalf("expected denied on missing telemetry, got %+v", respMiss)
	}

	// 3. Valid chained request (AttestKit filter 1 injected x-attest-verdict-* + client sent x-ods-telemetry)
	nowMs := uint64(time.Now().UTC().UnixMilli())
	p := model.TelemetryPayload{
		FrameNonce: randNonce16(),
		Action:     "wire_transfer_submit",
		SDKVersion: "0.1.0",
		OSType:     "android",
		Hardware:   model.HardwareSignals{DeviceModel: "Pixel 9 Pro", CPUCores: 8},
		Integrity:  model.IntegritySignals{LibcSyscallConsistent: true},
		Behavioral: model.BehavioralSignals{TouchCount: 10, ContactAreaStd: 1.5, TouchIMUCorrelation: 0.8},
	}
	wire, _ := envelope.Seal("k1", pk, nowMs, "com.acme.fintech", "android_key_attestation", "ak_1", p)

	respOK, err := srv.Check(ctx, makeCheckReq("POST", "/v1/transfers", map[string]string{
		"x-attest-verdict-tier":     "VERIFIED",
		"x-attest-verdict-provider": "android_key_attestation",
		"x-attest-key-id":           "ak_1",
		"x-attest-correlation-id":   "corr_99",
		"x-ods-telemetry":           wire,
		"x-ods-verdict-spoofed":     "malicious",
	}))
	if err != nil || respOK.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("expected OK on valid chained ext_authz, got %+v err=%v", respOK, err)
	}
	okHttp := respOK.GetOkResponse()
	if len(okHttp.GetHeadersToRemove()) != 1 || okHttp.GetHeadersToRemove()[0] != "x-ods-verdict-spoofed" {
		t.Fatalf("expected spoofed header stripped, got %v", okHttp.GetHeadersToRemove())
	}
	if len(okHttp.GetHeaders()) < 5 {
		t.Fatalf("expected upstream x-ods-verdict-* headers injected, got %v", okHttp.GetHeaders())
	}

	// 4. AAD Mismatch (client forged x-ods-telemetry for different key_id) -> PermissionDenied 401
	pMismatch := p
	pMismatch.FrameNonce = randNonce16()
	wireWrongKey, _ := envelope.Seal("k1", pk, nowMs, "com.acme.fintech", "android_key_attestation", "different_key", pMismatch)
	respAAD, _ := srv.Check(ctx, makeCheckReq("POST", "/v1/transfers", map[string]string{
		"x-attest-verdict-tier":     "VERIFIED",
		"x-attest-verdict-provider": "android_key_attestation",
		"x-attest-key-id":           "ak_1",
		"x-attest-correlation-id":   "corr_100",
		"x-ods-telemetry":           wireWrongKey,
	}))
	if respAAD.GetStatus().GetCode() != int32(codes.PermissionDenied) {
		t.Fatalf("expected PermissionDenied on AAD key mismatch, got %+v", respAAD)
	}

	// 5. Frida + Rooted payload -> PermissionDenied 403 POLICY_BLOCKED
	pBad := p
	pBad.FrameNonce = randNonce16()
	pBad.Integrity.Flags = model.FlagFridaOrInstrumentation | model.FlagRootOrJailbreak
	wireBad, _ := envelope.Seal("k1", pk, nowMs, "com.acme.fintech", "", "", pBad)
	respBlock, _ := srv.Check(ctx, makeCheckReq("POST", "/v1/transfers", map[string]string{
		"x-ods-telemetry": wireBad,
	}))
	if respBlock.GetStatus().GetCode() != int32(codes.PermissionDenied) {
		t.Fatalf("expected PermissionDenied on Frida+Root, got %+v", respBlock)
	}

	// 6. Shadow mode pass-through on missing & invalid telemetry
	shadowPol := model.DefaultPolicy()
	shadowPol.Defaults.Enforcement = "shadow"
	shadowEng, _ := engine.New(engine.Config{Keys: kr, Policy: shadowPol})
	shadowSrv := extauthz.New(shadowEng, "com.acme.fintech", true)

	rS1, _ := shadowSrv.Check(ctx, makeCheckReq("GET", "/v1/feed", map[string]string{}))
	if rS1.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatal("expected shadow pass-through on missing header")
	}
	rS2, _ := shadowSrv.Check(ctx, makeCheckReq("GET", "/v1/feed", map[string]string{"x-ods-telemetry": "bad$$$"}))
	if rS2.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatal("expected shadow pass-through on invalid header")
	}
}
