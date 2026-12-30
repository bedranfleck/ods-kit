package model_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/bedranfleck/ods-kit/engine-go/pkg/model"
)

type goldenVectors struct {
	SimHash128 []struct {
		Name  string `json:"name"`
		Input struct {
			OSType            string `json:"os_type"`
			DeviceModel       string `json:"device_model"`
			CPUCores          uint32 `json:"cpu_cores"`
			RAMMBBucket       uint32 `json:"ram_mb_bucket"`
			StorageGBBucket   uint32 `json:"storage_gb_bucket"`
			ScreenWidth       uint32 `json:"screen_width"`
			ScreenHeight      uint32 `json:"screen_height"`
			RefreshHz         uint32 `json:"refresh_hz"`
			GPURenderer       string `json:"gpu_renderer"`
			TimezoneOffsetMin int32  `json:"timezone_offset_min"`
			Locale            string `json:"locale"`
		} `json:"input"`
		ExpectedHex string `json:"expected_hex"`
	} `json:"simhash_128"`
}

func TestSimHashGoldenVectorsAndHamming(t *testing.T) {
	raw, err := os.ReadFile("../../../spec/vectors/golden-vectors.json")
	if err != nil {
		t.Fatalf("read golden vectors: %v", err)
	}
	var gv goldenVectors
	if err := json.Unmarshal(raw, &gv); err != nil {
		t.Fatalf("unmarshal golden vectors: %v", err)
	}

	var hashes [][16]byte
	for _, tc := range gv.SimHash128 {
		got := model.ComputeHardwareSimHash128(tc.Input.OSType, model.HardwareSignals{
			DeviceModel:       tc.Input.DeviceModel,
			CPUCores:          tc.Input.CPUCores,
			RAMMBBucket:       tc.Input.RAMMBBucket,
			StorageGBBucket:   tc.Input.StorageGBBucket,
			ScreenWidth:       tc.Input.ScreenWidth,
			ScreenHeight:      tc.Input.ScreenHeight,
			RefreshHz:         tc.Input.RefreshHz,
			GPURenderer:       tc.Input.GPURenderer,
			TimezoneOffsetMin: tc.Input.TimezoneOffsetMin,
			Locale:            tc.Input.Locale,
		})
		if hex.EncodeToString(got[:]) != tc.ExpectedHex {
			t.Fatalf("%s: got %x, want %s", tc.Name, got, tc.ExpectedHex)
		}
		hashes = append(hashes, got)
	}

	if d := model.HammingDistance128(hashes[0], hashes[1]); d > 14 {
		t.Fatalf("expected factory reset Pixel Hamming distance <= 14, got %d", d)
	}
	if d := model.HammingDistance128(hashes[0], hashes[2]); d <= 30 {
		t.Fatalf("expected Pixel vs iPhone Hamming distance > 30, got %d", d)
	}
}

func TestDecodeIntegrityThreatsAndVerdictReasons(t *testing.T) {
	clean := model.DecodeIntegrityThreats(0, true)
	if len(clean) != 0 {
		t.Fatalf("expected empty threats, got %v", clean)
	}

	allMask := uint64(0x0fff)
	threats := model.DecodeIntegrityThreats(allMask, false)
	if len(threats) != 12 {
		t.Fatalf("expected all 12 distinct threat codes, got %d: %v", len(threats), threats)
	}

	v := &model.IntelligenceVerdict{}
	v.AddReason("")
	v.AddReason("ROOT_OR_JAILBREAK")
	v.AddReason("ROOT_OR_JAILBREAK")
	if len(v.ReasonCodes) != 1 {
		t.Fatalf("expected deduplicated reason codes, got %v", v.ReasonCodes)
	}
}

func TestPolicyParsingAndMatching(t *testing.T) {
	yamlDoc := `
version: 1
defaults:
  enforcement: shadow
  missing_telemetry: allow_legacy
  require_attest_binding: true
  max_telemetry_age_seconds: 90
actions:
  - name: wire_transfer_submit
    method: POST
    path_prefix: /v1/transfers
    enforcement: enforce
    step_up_at_score: 40
    scam_warning_threshold: 0.55
    block_at_score: 75
`
	pol, err := model.ParsePolicyYAML([]byte(yamlDoc))
	if err != nil {
		t.Fatalf("parse valid yaml: %v", err)
	}

	byName := pol.MatchAction("wire_transfer_submit", "GET", "/other")
	if byName.Enforcement != "enforce" || byName.BlockAtScore != 75 || !*byName.RequireAttestBinding {
		t.Fatalf("unexpected action match by name: %+v", byName)
	}

	byPath := pol.MatchAction("unknown_action", "POST", "/v1/transfers/tx-1")
	if byPath.BlockAtScore != 75 {
		t.Fatalf("unexpected action match by path: %+v", byPath)
	}

	fallback := pol.MatchAction("read_feed", "GET", "/v1/feed")
	if fallback.Enforcement != "shadow" || fallback.BlockAtScore != 80 {
		t.Fatalf("unexpected fallback action: %+v", fallback)
	}

	// Error cases
	if _, err := model.ParsePolicyYAML([]byte(":::bad_yaml")); err == nil {
		t.Fatal("expected yaml syntax error")
	}
	if _, err := model.ParsePolicyYAML([]byte("version: 2\n")); err == nil {
		t.Fatal("expected version error")
	}
	badThresholds := `
version: 1
defaults:
  enforcement: enforce
  max_telemetry_age_seconds: 60
actions:
  - name: broken
    step_up_at_score: 90
    block_at_score: 50
`
	if _, err := model.ParsePolicyYAML([]byte(badThresholds)); err == nil {
		t.Fatal("expected threshold ordering error")
	}
}
