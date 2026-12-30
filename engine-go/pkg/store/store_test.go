package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bedranfleck/ods-kit/engine-go/pkg/behavioral"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/model"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/store"
)

func TestDeviceGraphTieredResolutionVelocityAndProfiles(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	now := time.Unix(1767107000, 0).UTC()

	// Nonce spending & TTL expiry
	ok, err := st.SpendFrameNonce(ctx, "nonce1", time.Minute, now)
	if err != nil || !ok {
		t.Fatalf("first spend should succeed: %v %v", ok, err)
	}
	ok, _ = st.SpendFrameNonce(ctx, "nonce1", time.Minute, now.Add(10*time.Second))
	if ok {
		t.Fatal("replay within TTL must be rejected")
	}
	ok, _ = st.SpendFrameNonce(ctx, "nonce1", time.Minute, now.Add(2*time.Minute))
	if !ok {
		t.Fatal("nonce after TTL should be pruned and spendable")
	}

	hw := model.HardwareSignals{
		DeviceModel:       "Pixel 9 Pro",
		CPUCores:          8,
		RAMMBBucket:       16384,
		StorageGBBucket:   256,
		ScreenWidth:       1344,
		ScreenHeight:      2992,
		RefreshHz:         120,
		GPURenderer:       "Mali-G715",
		TimezoneOffsetMin: -180,
		Locale:            "pt-BR",
	}
	sh1 := model.ComputeHardwareSimHash128("android", hw)

	// 1. First visit -> NEW_DEVICE (with all 3 anchor kinds)
	r1, err := st.ResolveAndUpsertDevice(ctx, store.ResolveInput{
		AppID:          "com.acme.app",
		OSType:         "android",
		DeviceModel:    "Pixel 9 Pro",
		AttestProvider: "android_key_attestation",
		AttestKeyID:    "key_v1",
		Anchors:        model.AnchorSignals{KeychainOrBlockStoreID: "bs_1", DRMDeviceID: "wv_1", VendorID: "vnd_1"},
		SimHash:        sh1,
		SubjectHash:    "user_1",
		MaxHammingDist: 14,
		Now:            now,
	})
	if err != nil || r1.MatchMethod != model.MatchNewDevice {
		t.Fatalf("expected NEW_DEVICE, got %+v err=%v", r1, err)
	}

	// 2. Second visit with same AttestKeyID -> ATTESTED_KEY_ID
	r2, _ := st.ResolveAndUpsertDevice(ctx, store.ResolveInput{
		AppID:          "com.acme.app",
		OSType:         "android",
		DeviceModel:    "Pixel 9 Pro",
		AttestProvider: "android_key_attestation",
		AttestKeyID:    "key_v1",
		SimHash:        sh1,
		SubjectHash:    "user_2",
		MaxHammingDist: 14,
		Now:            now.Add(time.Minute),
	})
	if r2.MatchMethod != model.MatchAttestedKeyID || r2.Record.DeviceID != r1.Record.DeviceID || r2.Record.DistinctSubjects24h != 2 {
		t.Fatalf("expected ATTESTED_KEY_ID match & 2 distinct subjects, got %+v", r2)
	}

	// 3. App reinstalled (brand new key_v2, Widevine DRM anchor survives) -> PERSISTENT_ANCHOR + reinstall_count_30d = 1
	r3, _ := st.ResolveAndUpsertDevice(ctx, store.ResolveInput{
		AppID:          "com.acme.app",
		OSType:         "android",
		AttestProvider: "android_key_attestation",
		AttestKeyID:    "key_v2",
		Anchors:        model.AnchorSignals{DRMDeviceID: "wv_1"},
		SimHash:        sh1,
		SubjectHash:    "user_3",
		MaxHammingDist: 14,
		Now:            now.Add(2 * time.Minute),
	})
	if r3.MatchMethod != model.MatchPersistentAnchor || r3.Record.DeviceID != r1.Record.DeviceID || r3.Record.ReinstallCount30d != 1 {
		t.Fatalf("expected PERSISTENT_ANCHOR & reinstall count 1, got %+v", r3)
	}

	// 4. Factory reset -> FUZZY_HARDWARE_LSH
	hwReset := hw
	hwReset.TimezoneOffsetMin = 0
	hwReset.Locale = "en-US"
	shReset := model.ComputeHardwareSimHash128("android", hwReset)

	r4, _ := st.ResolveAndUpsertDevice(ctx, store.ResolveInput{
		AppID:          "com.acme.app",
		OSType:         "android",
		AttestProvider: "android_key_attestation",
		AttestKeyID:    "key_v3",
		SimHash:        shReset,
		SubjectHash:    "user_4",
		MaxHammingDist: 14,
		Now:            now.Add(3 * time.Minute),
	})
	if r4.MatchMethod != model.MatchFuzzyHardwareLSH || r4.Record.DeviceID != r1.Record.DeviceID || r4.Record.ReinstallCount30d != 2 {
		t.Fatalf("expected FUZZY_HARDWARE_LSH link to original device, got %+v", r4)
	}

	// 5. Different OS device should not LSH-collide
	r5, _ := st.ResolveAndUpsertDevice(ctx, store.ResolveInput{
		AppID:          "com.acme.app",
		OSType:         "ios",
		DeviceModel:    "iPhone17,1",
		MaxHammingDist: 14,
		Now:            now.Add(4 * time.Minute),
	})
	if r5.MatchMethod != model.MatchNewDevice || len(r5.Record.LinkedKeyIDs) != 0 {
		t.Fatalf("expected NEW_DEVICE for iOS with empty keys, got %+v", r5)
	}

	// Subject profile & Evaluation CRUD
	pEmpty, err := st.GetSubjectProfile(ctx, "subj_new")
	if err != nil || pEmpty.VerifiedSessions != 0 {
		t.Fatalf("get empty profile: %v %+v", err, pEmpty)
	}
	var c1 [128]float64
	c1[0] = 1.0
	_ = st.SaveSubjectProfile(ctx, &behavioral.SubjectProfile{
		SubjectHash:      "subj_new",
		VerifiedSessions: 3,
		PostureCentroids: [][128]float64{c1},
	})
	pLoaded, _ := st.GetSubjectProfile(ctx, "subj_new")
	if pLoaded.VerifiedSessions != 3 || len(pLoaded.PostureCentroids) != 1 {
		t.Fatalf("unexpected loaded profile: %+v", pLoaded)
	}

	_ = st.SaveEvaluation(ctx, store.StoredEvaluation{
		Verdict:     model.IntelligenceVerdict{EvaluationID: "evl_1"},
		SubjectHash: "subj_new",
	})
	evLoaded, err := st.GetEvaluation(ctx, "evl_1")
	if err != nil || evLoaded.SubjectHash != "subj_new" {
		t.Fatalf("get evaluation: %v %+v", err, evLoaded)
	}
	if _, err := st.GetEvaluation(ctx, "evl_missing"); err == nil {
		t.Fatal("expected missing evaluation error")
	}

	// Reputation, GetDevice, DeleteSubject, Postgres DDL
	if err := st.UpdateDeviceReputation(ctx, r1.Record.DeviceID, model.ReputationBlocklisted); err != nil {
		t.Fatalf("update reputation: %v", err)
	}
	if err := st.UpdateDeviceReputation(ctx, "dev_missing", model.ReputationTrusted); err == nil {
		t.Fatal("expected missing device error")
	}
	rec, err := st.GetDevice(ctx, r1.Record.DeviceID, now.Add(5*time.Minute))
	if err != nil || rec.Reputation != model.ReputationBlocklisted {
		t.Fatalf("get device: %v %+v", err, rec)
	}
	if _, err := st.GetDevice(ctx, "dev_missing", now); err == nil {
		t.Fatal("expected missing device error")
	}
	if err := st.DeleteSubjectProfile(ctx, "user_4"); err != nil {
		t.Fatalf("delete subject: %v", err)
	}
	if !strings.Contains(store.PostgresPgVectorMigrationSQL(), "vector(128)") {
		t.Fatal("expected pgvector(128) DDL")
	}
}
