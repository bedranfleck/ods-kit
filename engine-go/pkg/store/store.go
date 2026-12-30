// Package store defines ODS-Kit's durable device graph, sliding-window velocity,
// spent-nonce cache, and 128-d behavioral profile storage contracts, along with
// a thread-safe reference MemoryStore and PostgreSQL + pgvector DDL schema.
package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/bedranfleck/ods-kit/engine-go/pkg/behavioral"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/model"
)

var ErrDeviceNotFound = errors.New("device not found")
var ErrEvaluationNotFound = errors.New("evaluation not found")

type ResolveInput struct {
	AppID          string
	OSType         string
	DeviceModel    string
	AttestProvider string
	AttestKeyID    string
	Anchors        model.AnchorSignals
	SimHash        [16]byte
	SubjectHash    string
	MaxHammingDist int
	Now            time.Time
}

type ResolveResult struct {
	Record      model.DeviceRecord
	MatchMethod model.MatchMethod
	Confidence  float64
}

type StoredEvaluation struct {
	Verdict        model.IntelligenceVerdict
	SubjectHash    string
	Embedding128   [128]float64
	HasValidVector bool
	FeedbackApplied bool
}

// Store abstracts PostgreSQL (pgvector) + Redis persistence for ODS-Kit.
type Store interface {
	SpendFrameNonce(ctx context.Context, nonceHex string, ttl time.Duration, now time.Time) (bool, error)
	ResolveAndUpsertDevice(ctx context.Context, in ResolveInput) (*ResolveResult, error)
	GetDevice(ctx context.Context, deviceID string, now time.Time) (*model.DeviceRecord, error)
	UpdateDeviceReputation(ctx context.Context, deviceID string, rep model.DeviceReputation) error

	GetSubjectProfile(ctx context.Context, subjectHash string) (*behavioral.SubjectProfile, error)
	SaveSubjectProfile(ctx context.Context, profile *behavioral.SubjectProfile) error
	DeleteSubjectProfile(ctx context.Context, subjectHash string) error

	SaveEvaluation(ctx context.Context, ev StoredEvaluation) error
	GetEvaluation(ctx context.Context, evaluationID string) (*StoredEvaluation, error)
}

type deviceEntry struct {
	id          string
	appID       string
	reputation  model.DeviceReputation
	osType      string
	deviceModel string
	simHash     [16]byte
	keyIDs      []string
	anchors     []string
	reinstalls  []time.Time
	subjects    map[string]time.Time // subjectHash -> lastSeenAt
	firstSeenAt time.Time
	lastSeenAt  time.Time
}

type MemoryStore struct {
	mu          sync.Mutex
	nonces      map[string]time.Time
	devices     map[string]*deviceEntry
	keyIndex    map[string]string // "provider:key_id" -> deviceID
	anchorIndex map[string]string // "appID:kind:val" -> deviceID
	profiles    map[string]*behavioral.SubjectProfile
	evaluations map[string]StoredEvaluation
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		nonces:      make(map[string]time.Time),
		devices:     make(map[string]*deviceEntry),
		keyIndex:    make(map[string]string),
		anchorIndex: make(map[string]string),
		profiles:    make(map[string]*behavioral.SubjectProfile),
		evaluations: make(map[string]StoredEvaluation),
	}
}

func (m *MemoryStore) SpendFrameNonce(_ context.Context, nonceHex string, ttl time.Duration, now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	for k, exp := range m.nonces {
		if now.After(exp) {
			delete(m.nonces, k)
		}
	}
	if exp, exists := m.nonces[nonceHex]; exists && now.Before(exp) {
		return false, nil
	}
	m.nonces[nonceHex] = now.Add(ttl)
	return true, nil
}

func (m *MemoryStore) ResolveAndUpsertDevice(_ context.Context, in ResolveInput) (*ResolveResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var matched *deviceEntry
	method := model.MatchNewDevice
	conf := 1.0

	keyLookup := ""
	if in.AttestKeyID != "" {
		keyLookup = in.AttestProvider + ":" + in.AttestKeyID
		if devID, ok := m.keyIndex[keyLookup]; ok {
			matched = m.devices[devID]
			method = model.MatchAttestedKeyID
			conf = 0.998
		}
	}

	anchorKeys := buildAnchorKeys(in.AppID, in.Anchors)
	if matched == nil {
		for _, ak := range anchorKeys {
			if devID, ok := m.anchorIndex[ak]; ok {
				matched = m.devices[devID]
				method = model.MatchPersistentAnchor
				conf = 0.945
				break
			}
		}
	}

	if matched == nil {
		bestDist := in.MaxHammingDist + 1
		for _, dev := range m.devices {
			if dev.appID != in.AppID || (in.OSType != "" && dev.osType != "" && dev.osType != in.OSType) {
				continue
			}
			dist := model.HammingDistance128(in.SimHash, dev.simHash)
			if dist <= in.MaxHammingDist && dist < bestDist {
				bestDist = dist
				matched = dev
			}
		}
		if matched != nil {
			method = model.MatchFuzzyHardwareLSH
			conf = 1.0 - (float64(bestDist) / 64.0)
			if conf < 0.60 {
				conf = 0.60
			}
		}
	}

	if matched == nil {
		var rnd [8]byte
		_, _ = rand.Read(rnd[:])
		devID := "dev_" + hex.EncodeToString(rnd[:])
		matched = &deviceEntry{
			id:          devID,
			appID:       in.AppID,
			reputation:  model.ReputationNeutral,
			osType:      in.OSType,
			deviceModel: in.DeviceModel,
			simHash:     in.SimHash,
			subjects:    make(map[string]time.Time),
			firstSeenAt: in.Now,
			lastSeenAt:  in.Now,
		}
		m.devices[devID] = matched
	} else {
		matched.lastSeenAt = in.Now
		if in.OSType != "" {
			matched.osType = in.OSType
		}
		if in.DeviceModel != "" {
			matched.deviceModel = in.DeviceModel
		}
		matched.simHash = in.SimHash
	}

	// Detect reinstall when matched via persistent anchor/LSH with a brand-new hardware key_id
	if in.AttestKeyID != "" && !slices.Contains(matched.keyIDs, in.AttestKeyID) {
		if len(matched.keyIDs) > 0 && (method == model.MatchPersistentAnchor || method == model.MatchFuzzyHardwareLSH) {
			matched.reinstalls = append(matched.reinstalls, in.Now)
		}
		matched.keyIDs = append(matched.keyIDs, in.AttestKeyID)
		m.keyIndex[keyLookup] = matched.id
	}

	for _, ak := range anchorKeys {
		if !slices.Contains(matched.anchors, ak) {
			matched.anchors = append(matched.anchors, ak)
		}
		m.anchorIndex[ak] = matched.id
	}

	if in.SubjectHash != "" {
		matched.subjects[in.SubjectHash] = in.Now
	}

	rec := m.snapshotRecordLocked(matched, in.Now)
	return &ResolveResult{
		Record:      rec,
		MatchMethod: method,
		Confidence:  conf,
	}, nil
}

func (m *MemoryStore) GetDevice(_ context.Context, deviceID string, now time.Time) (*model.DeviceRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	dev, ok := m.devices[deviceID]
	if !ok {
		return nil, ErrDeviceNotFound
	}
	rec := m.snapshotRecordLocked(dev, now)
	return &rec, nil
}

func (m *MemoryStore) UpdateDeviceReputation(_ context.Context, deviceID string, rep model.DeviceReputation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	dev, ok := m.devices[deviceID]
	if !ok {
		return ErrDeviceNotFound
	}
	dev.reputation = rep
	return nil
}

func (m *MemoryStore) GetSubjectProfile(_ context.Context, subjectHash string) (*behavioral.SubjectProfile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.profiles[subjectHash]
	if !ok {
		return &behavioral.SubjectProfile{SubjectHash: subjectHash}, nil
	}
	cp := *p
	cp.PostureCentroids = slices.Clone(p.PostureCentroids)
	return &cp, nil
}

func (m *MemoryStore) SaveSubjectProfile(_ context.Context, profile *behavioral.SubjectProfile) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *profile
	cp.PostureCentroids = slices.Clone(profile.PostureCentroids)
	m.profiles[profile.SubjectHash] = &cp
	return nil
}

func (m *MemoryStore) DeleteSubjectProfile(_ context.Context, subjectHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.profiles, subjectHash)
	for _, dev := range m.devices {
		delete(dev.subjects, subjectHash)
	}
	return nil
}

func (m *MemoryStore) SaveEvaluation(_ context.Context, ev StoredEvaluation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.evaluations[ev.Verdict.EvaluationID] = ev
	return nil
}

func (m *MemoryStore) GetEvaluation(_ context.Context, evaluationID string) (*StoredEvaluation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ev, ok := m.evaluations[evaluationID]
	if !ok {
		return nil, ErrEvaluationNotFound
	}
	cp := ev
	return &cp, nil
}

func (m *MemoryStore) snapshotRecordLocked(dev *deviceEntry, now time.Time) model.DeviceRecord {
	reinstalls30d := 0
	cutoff30d := now.Add(-30 * 24 * time.Hour)
	for _, ts := range dev.reinstalls {
		if ts.After(cutoff30d) {
			reinstalls30d++
		}
	}
	subj24h := 0
	subj7d := 0
	cutoff24h := now.Add(-24 * time.Hour)
	cutoff7d := now.Add(-7 * 24 * time.Hour)
	for _, ts := range dev.subjects {
		if ts.After(cutoff24h) {
			subj24h++
		}
		if ts.After(cutoff7d) {
			subj7d++
		}
	}
	keys := slices.Clone(dev.keyIDs)
	if keys == nil {
		keys = []string{}
	}
	return model.DeviceRecord{
		DeviceID:            dev.id,
		Reputation:          dev.reputation,
		OSType:              dev.osType,
		DeviceModel:         dev.deviceModel,
		SimHashHex:          hex.EncodeToString(dev.simHash[:]),
		LinkedKeyIDs:        keys,
		ReinstallCount30d:   reinstalls30d,
		DistinctSubjects24h: subj24h,
		DistinctSubjects7d:  subj7d,
		FirstSeenAt:         dev.firstSeenAt,
		LastSeenAt:          dev.lastSeenAt,
	}
}

func buildAnchorKeys(appID string, a model.AnchorSignals) []string {
	var out []string
	if a.KeychainOrBlockStoreID != "" {
		out = append(out, appID+":kc:"+a.KeychainOrBlockStoreID)
	}
	if a.DRMDeviceID != "" {
		out = append(out, appID+":drm:"+a.DRMDeviceID)
	}
	if a.VendorID != "" {
		out = append(out, appID+":vnd:"+a.VendorID)
	}
	return out
}

// PostgresPgVectorMigrationSQL returns the production PostgreSQL 16+ & pgvector DDL migration.
func PostgresPgVectorMigrationSQL() string {
	return `CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS odskit_devices (
    device_id          TEXT PRIMARY KEY,
    app_id             TEXT NOT NULL,
    reputation         TEXT NOT NULL DEFAULT 'NEUTRAL',
    os_type            TEXT NOT NULL DEFAULT '',
    device_model       TEXT NOT NULL DEFAULT '',
    simhash_hi         BIGINT NOT NULL,
    simhash_lo         BIGINT NOT NULL,
    reinstall_count    INTEGER NOT NULL DEFAULT 0,
    first_seen_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS odskit_device_keys (
    provider           TEXT NOT NULL,
    key_id             TEXT NOT NULL,
    device_id          TEXT NOT NULL REFERENCES odskit_devices(device_id) ON DELETE CASCADE,
    linked_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (provider, key_id)
);

CREATE TABLE IF NOT EXISTS odskit_device_anchors (
    app_id             TEXT NOT NULL,
    anchor_type        TEXT NOT NULL,
    anchor_hash        TEXT NOT NULL,
    device_id          TEXT NOT NULL REFERENCES odskit_devices(device_id) ON DELETE CASCADE,
    PRIMARY KEY (app_id, anchor_type, anchor_hash)
);

CREATE TABLE IF NOT EXISTS odskit_subject_postures (
    subject_hash       TEXT NOT NULL,
    posture_slot       SMALLINT NOT NULL CHECK (posture_slot BETWEEN 0 AND 2),
    verified_sessions  INTEGER NOT NULL DEFAULT 1,
    centroid           vector(128) NOT NULL,
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (subject_hash, posture_slot)
);

CREATE INDEX IF NOT EXISTS idx_odskit_postures_hnsw
    ON odskit_subject_postures USING hnsw (centroid vector_cosine_ops);
`
}
