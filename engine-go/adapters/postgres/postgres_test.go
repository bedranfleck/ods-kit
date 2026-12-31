package postgresstore_test

import (
	"context"
	"encoding/json"
	"errors"
	"math/bits"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	postgresstore "github.com/bedranfleck/ods-kit/engine-go/adapters/postgres"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/behavioral"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/model"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/store"
)

type fakeHotBackend struct {
	nonces map[string]bool
}

func (f *fakeHotBackend) SpendFrameNonce(_ context.Context, nonceHex string, _ time.Duration) (bool, error) {
	if f.nonces[nonceHex] {
		return false, nil
	}
	f.nonces[nonceHex] = true
	return true, nil
}

func (f *fakeHotBackend) RecordSubjectVelocity(_ context.Context, _, _ string, _ time.Time) (int, int, error) {
	return 1, 1, nil
}

type fakeRow struct {
	vals []any
	err  error
}

func (r *fakeRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	for i := range dest {
		switch d := dest[i].(type) {
		case *string:
			*d = r.vals[i].(string)
		case **string:
			switch v := r.vals[i].(type) {
			case nil:
				*d = nil
			case *string:
				*d = v
			case string:
				*d = &v
			}
		case *int:
			*d = r.vals[i].(int)
		case *int64:
			*d = r.vals[i].(int64)
		case *bool:
			*d = r.vals[i].(bool)
		case *[]byte:
			*d = r.vals[i].([]byte)
		case *time.Time:
			*d = r.vals[i].(time.Time)
		}
	}
	return nil
}

type fakeRows struct {
	pgx.Rows
	items [][]any
	idx   int
}

func (r *fakeRows) Close() {}
func (r *fakeRows) Err() error { return nil }
func (r *fakeRows) Next() bool {
	if r.idx < len(r.items) {
		r.idx++
		return true
	}
	return false
}
func (r *fakeRows) Scan(dest ...any) error {
	row := &fakeRow{vals: r.items[r.idx-1]}
	return row.Scan(dest...)
}

// inMemPgSim simulates ODS-Kit's PostgreSQL + pgvector tables to exercise 100% of SQL paths.
type inMemPgSim struct {
	migrated   bool
	devices    map[string]*simDev
	keys       map[string]string // provider:kid -> devID
	anchors    map[string]string // app:type:hash -> devID
	reinstalls map[string]int
	subjects   map[string]map[string]time.Time
	postures   map[string]map[int]simPosture
	evals      map[string]simEval
}

type simDev struct {
	id, appID, rep, osType, model string
	hi, lo                        int64
	firstSeen, lastSeen           time.Time
}

type simPosture struct {
	sessions int
	vecText  string
}

type simEval struct {
	subj     string
	jsonBody []byte
	vecText  *string
	hasVec   bool
	applied  bool
}

func newInMemPgSim() *inMemPgSim {
	return &inMemPgSim{
		devices:    make(map[string]*simDev),
		keys:       make(map[string]string),
		anchors:    make(map[string]string),
		reinstalls: make(map[string]int),
		subjects:   make(map[string]map[string]time.Time),
		postures:   make(map[string]map[int]simPosture),
		evals:      make(map[string]simEval),
	}
}

func (db *inMemPgSim) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	q := strings.TrimSpace(sql)
	switch {
	case strings.Contains(q, "CREATE EXTENSION"):
		db.migrated = true
		return pgconn.NewCommandTag("CREATE"), nil
	case strings.HasPrefix(q, "INSERT INTO odskit_devices"):
		id := args[0].(string)
		db.devices[id] = &simDev{
			id: id, appID: args[1].(string), rep: "NEUTRAL",
			osType: args[2].(string), model: args[3].(string),
			hi: args[4].(int64), lo: args[5].(int64),
			firstSeen: args[6].(time.Time), lastSeen: args[6].(time.Time),
		}
		return pgconn.NewCommandTag("INSERT 0 1"), nil
	case strings.HasPrefix(q, "UPDATE odskit_devices\n\t\t\tSET os_type"):
		id := args[0].(string)
		if d, ok := db.devices[id]; ok {
			if s := args[1].(string); s != "" {
				d.osType = s
			}
			if s := args[2].(string); s != "" {
				d.model = s
			}
			d.hi = args[3].(int64)
			d.lo = args[4].(int64)
			d.lastSeen = args[5].(time.Time)
			return pgconn.NewCommandTag("UPDATE 1"), nil
		}
		return pgconn.NewCommandTag("UPDATE 0"), nil
	case strings.HasPrefix(q, "UPDATE odskit_devices SET reputation"):
		id := args[0].(string)
		if d, ok := db.devices[id]; ok {
			d.rep = args[1].(string)
			return pgconn.NewCommandTag("UPDATE 1"), nil
		}
		return pgconn.NewCommandTag("UPDATE 0"), nil
	case strings.HasPrefix(q, "INSERT INTO odskit_device_keys"):
		k := args[0].(string) + ":" + args[1].(string)
		if _, exists := db.keys[k]; exists {
			return pgconn.NewCommandTag("INSERT 0 0"), nil
		}
		db.keys[k] = args[2].(string)
		return pgconn.NewCommandTag("INSERT 0 1"), nil
	case strings.HasPrefix(q, "INSERT INTO odskit_device_reinstalls"):
		db.reinstalls[args[0].(string)]++
		return pgconn.NewCommandTag("INSERT 0 1"), nil
	case strings.HasPrefix(q, "INSERT INTO odskit_device_anchors"):
		ak := args[0].(string) + ":" + args[1].(string) + ":" + args[2].(string)
		db.anchors[ak] = args[3].(string)
		return pgconn.NewCommandTag("INSERT 0 1"), nil
	case strings.HasPrefix(q, "INSERT INTO odskit_device_subjects"):
		devID := args[0].(string)
		if db.subjects[devID] == nil {
			db.subjects[devID] = make(map[string]time.Time)
		}
		db.subjects[devID][args[1].(string)] = args[2].(time.Time)
		return pgconn.NewCommandTag("INSERT 0 1"), nil
	case strings.HasPrefix(q, "INSERT INTO odskit_subject_postures"):
		subj := args[0].(string)
		slot := args[1].(int)
		if db.postures[subj] == nil {
			db.postures[subj] = make(map[int]simPosture)
		}
		db.postures[subj][slot] = simPosture{sessions: args[2].(int), vecText: args[3].(string)}
		return pgconn.NewCommandTag("INSERT 0 1"), nil
	case strings.HasPrefix(q, "DELETE FROM odskit_subject_postures"):
		delete(db.postures, args[0].(string))
		return pgconn.NewCommandTag("DELETE 1"), nil
	case strings.HasPrefix(q, "DELETE FROM odskit_device_subjects"):
		subj := args[0].(string)
		for _, m := range db.subjects {
			delete(m, subj)
		}
		return pgconn.NewCommandTag("DELETE 1"), nil
	case strings.HasPrefix(q, "INSERT INTO odskit_evaluations"):
		id := args[0].(string)
		var vPtr *string
		if s, ok := args[3].(string); ok {
			vPtr = &s
		}
		db.evals[id] = simEval{
			subj:     args[1].(string),
			jsonBody: []byte(args[2].(string)),
			vecText:  vPtr,
			hasVec:   args[4].(bool),
			applied:  args[5].(bool),
		}
		return pgconn.NewCommandTag("INSERT 0 1"), nil
	}
	return pgconn.CommandTag{}, errors.New("unhandled exec sql: " + q)
}

func (db *inMemPgSim) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	q := strings.TrimSpace(sql)
	switch {
	case strings.HasPrefix(q, "SELECT device_id FROM odskit_device_keys"):
		if id, ok := db.keys[args[0].(string)+":"+args[1].(string)]; ok {
			return &fakeRow{vals: []any{id}}
		}
		return &fakeRow{err: pgx.ErrNoRows}
	case strings.HasPrefix(q, "SELECT device_id FROM odskit_device_anchors"):
		ak := args[0].(string) + ":" + args[1].(string) + ":" + args[2].(string)
		if id, ok := db.anchors[ak]; ok {
			return &fakeRow{vals: []any{id}}
		}
		return &fakeRow{err: pgx.ErrNoRows}
	case strings.Contains(q, "bit_count((simhash_hi"):
		appID := args[0].(string)
		osType := args[1].(string)
		hi := args[2].(int64)
		lo := args[3].(int64)
		maxDist := args[4].(int)
		bestDist := maxDist + 1
		bestID := ""
		for _, d := range db.devices {
			if d.appID != appID || (osType != "" && d.osType != "" && d.osType != osType) {
				continue
			}
			dist := bits.OnesCount64(uint64(d.hi^hi)) + bits.OnesCount64(uint64(d.lo^lo))
			if dist <= maxDist && dist < bestDist {
				bestDist = dist
				bestID = d.id
			}
		}
		if bestID != "" {
			return &fakeRow{vals: []any{bestID, bestDist}}
		}
		return &fakeRow{err: pgx.ErrNoRows}
	case strings.Contains(q, "FROM odskit_devices d"):
		id := args[0].(string)
		d, ok := db.devices[id]
		if !ok {
			return &fakeRow{err: pgx.ErrNoRows}
		}
		subCount := len(db.subjects[id])
		return &fakeRow{vals: []any{
			d.id, d.rep, d.osType, d.model, d.hi, d.lo,
			d.firstSeen, d.lastSeen,
			db.reinstalls[id], subCount, subCount,
		}}
	case strings.Contains(q, "FROM odskit_evaluations"):
		ev, ok := db.evals[args[0].(string)]
		if !ok {
			return &fakeRow{err: pgx.ErrNoRows}
		}
		return &fakeRow{vals: []any{ev.subj, ev.jsonBody, ev.vecText, ev.hasVec, ev.applied}}
	}
	return &fakeRow{err: errors.New("unhandled queryrow: " + q)}
}

func (db *inMemPgSim) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	q := strings.TrimSpace(sql)
	switch {
	case strings.HasPrefix(q, "SELECT key_id FROM odskit_device_keys"):
		devID := args[0].(string)
		var items [][]any
		var kids []string
		for k, v := range db.keys {
			if v == devID {
				parts := strings.SplitN(k, ":", 2)
				kids = append(kids, parts[1])
			}
		}
		slices.Sort(kids)
		for _, kid := range kids {
			items = append(items, []any{kid})
		}
		return &fakeRows{items: items}, nil
	case strings.Contains(q, "FROM odskit_subject_postures"):
		subj := args[0].(string)
		var items [][]any
		m := db.postures[subj]
		for slot := 0; slot < 3; slot++ {
			if p, ok := m[slot]; ok {
				items = append(items, []any{p.sessions, p.vecText})
			}
		}
		return &fakeRows{items: items}, nil
	}
	return nil, errors.New("unhandled query: " + q)
}

func TestPostgresPgVectorAdapterEndToEnd(t *testing.T) {
	ctx := context.Background()
	if _, err := postgresstore.New(nil, nil); err == nil {
		t.Fatal("expected nil pool error")
	}

	// pgvector format & parse checks
	var v128 [128]float64
	v128[0] = 0.5
	v128[127] = -0.5
	lit := postgresstore.FormatPgVector128(v128)
	parsed, err := postgresstore.ParsePgVector128(lit)
	if err != nil || parsed[0] != 0.5 || parsed[127] != -0.5 {
		t.Fatalf("pgvector roundtrip failed: %v", err)
	}
	if _, err := postgresstore.ParsePgVector128("bad"); err == nil {
		t.Fatal("expected invalid literal error")
	}
	if _, err := postgresstore.ParsePgVector128("[1.0,2.0]"); err == nil {
		t.Fatal("expected wrong dimension error")
	}

	sim := newInMemPgSim()
	hot := &fakeHotBackend{nonces: make(map[string]bool)}
	st, err := postgresstore.New(sim, hot)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	if err := st.Migrate(ctx); err != nil || !sim.migrated {
		t.Fatalf("migrate failed: %v", err)
	}

	// Nonce delegation
	ok, err := st.SpendFrameNonce(ctx, "nonce_pg_1", time.Minute, time.Now())
	if err != nil || !ok {
		t.Fatalf("spend nonce: %v %v", ok, err)
	}
	stNoHot, _ := postgresstore.New(sim, nil)
	if _, err := stNoHot.SpendFrameNonce(ctx, "n2", time.Minute, time.Now()); err == nil {
		t.Fatal("expected error without hot backend")
	}

	now := time.Unix(1767110000, 0).UTC()
	hw := model.HardwareSignals{
		DeviceModel: "Pixel 9 Pro", CPUCores: 8, RAMMBBucket: 16384,
		StorageGBBucket: 256, ScreenWidth: 1344, ScreenHeight: 2992,
		RefreshHz: 120, GPURenderer: "Mali-G715", TimezoneOffsetMin: -180, Locale: "pt-BR",
	}
	sh1 := model.ComputeHardwareSimHash128("android", hw)

	// 1. Tier 4 New Device
	r1, err := st.ResolveAndUpsertDevice(ctx, store.ResolveInput{
		AppID: "com.acme.bank", OSType: "android", DeviceModel: "Pixel 9 Pro",
		AttestProvider: "android_key_attestation", AttestKeyID: "k_1",
		Anchors: model.AnchorSignals{DRMDeviceID: "wv_1"}, SimHash: sh1,
		SubjectHash: "u1", MaxHammingDist: 14, Now: now,
	})
	if err != nil || r1.MatchMethod != model.MatchNewDevice {
		t.Fatalf("tier 4 new device failed: %+v err=%v", r1, err)
	}

	// 2. Tier 1 Hardware Key Match
	r2, err := st.ResolveAndUpsertDevice(ctx, store.ResolveInput{
		AppID: "com.acme.bank", OSType: "android",
		AttestProvider: "android_key_attestation", AttestKeyID: "k_1",
		SimHash: sh1, SubjectHash: "u2", MaxHammingDist: 14, Now: now,
	})
	if err != nil || r2.MatchMethod != model.MatchAttestedKeyID || r2.Record.DeviceID != r1.Record.DeviceID {
		t.Fatalf("tier 1 match failed: %+v err=%v", r2, err)
	}

	// 3. Tier 2 Persistent Anchor Reinstall Match
	r3, err := st.ResolveAndUpsertDevice(ctx, store.ResolveInput{
		AppID: "com.acme.bank", OSType: "android",
		AttestProvider: "android_key_attestation", AttestKeyID: "k_2",
		Anchors: model.AnchorSignals{DRMDeviceID: "wv_1"}, SimHash: sh1,
		SubjectHash: "u2", MaxHammingDist: 14, Now: now,
	})
	if err != nil || r3.MatchMethod != model.MatchPersistentAnchor || r3.Record.ReinstallCount30d != 1 {
		t.Fatalf("tier 2 reinstall match failed: %+v err=%v", r3, err)
	}

	// 4. Tier 3 SimHash bit_count() LSH Match
	hwShift := hw
	hwShift.TimezoneOffsetMin = 0
	shShift := model.ComputeHardwareSimHash128("android", hwShift)
	r4, err := st.ResolveAndUpsertDevice(ctx, store.ResolveInput{
		AppID: "com.acme.bank", OSType: "android",
		AttestProvider: "android_key_attestation", AttestKeyID: "k_3",
		SimHash: shShift, MaxHammingDist: 14, Now: now,
	})
	if err != nil || r4.MatchMethod != model.MatchFuzzyHardwareLSH || r4.Record.DeviceID != r1.Record.DeviceID {
		t.Fatalf("tier 3 simhash match failed: %+v err=%v", r4, err)
	}

	// Reputation & GetDevice
	if err := st.UpdateDeviceReputation(ctx, r1.Record.DeviceID, model.ReputationTrusted); err != nil {
		t.Fatalf("update reputation: %v", err)
	}
	if err := st.UpdateDeviceReputation(ctx, "dev_missing", model.ReputationTrusted); !errors.Is(err, store.ErrDeviceNotFound) {
		t.Fatalf("expected ErrDeviceNotFound, got %v", err)
	}
	if _, err := st.GetDevice(ctx, "dev_missing", now); !errors.Is(err, store.ErrDeviceNotFound) {
		t.Fatalf("expected ErrDeviceNotFound, got %v", err)
	}

	// Subject Posture Centroids (pgvector)
	prof := &behavioral.SubjectProfile{
		SubjectHash:      "u1",
		VerifiedSessions: 4,
		PostureCentroids: [][128]float64{v128},
	}
	if err := st.SaveSubjectProfile(ctx, prof); err != nil {
		t.Fatalf("save profile: %v", err)
	}
	loadedProf, err := st.GetSubjectProfile(ctx, "u1")
	if err != nil || loadedProf.VerifiedSessions != 4 || len(loadedProf.PostureCentroids) != 1 {
		t.Fatalf("get profile: %+v err=%v", loadedProf, err)
	}
	if err := st.DeleteSubjectProfile(ctx, "u1"); err != nil {
		t.Fatalf("delete profile: %v", err)
	}

	// Evaluations
	ev := store.StoredEvaluation{
		Verdict:        model.IntelligenceVerdict{EvaluationID: "evl_pg_1", Action: "login"},
		SubjectHash:    "u2",
		Embedding128:   v128,
		HasValidVector: true,
	}
	if err := st.SaveEvaluation(ctx, ev); err != nil {
		t.Fatalf("save evaluation: %v", err)
	}
	loadedEv, err := st.GetEvaluation(ctx, "evl_pg_1")
	if err != nil || loadedEv.Verdict.Action != "login" || loadedEv.Embedding128[0] != 0.5 {
		b, _ := json.Marshal(loadedEv)
		t.Fatalf("get evaluation: %s err=%v", string(b), err)
	}
	if _, err := st.GetEvaluation(ctx, "evl_missing"); !errors.Is(err, store.ErrEvaluationNotFound) {
		t.Fatalf("expected ErrEvaluationNotFound, got %v", err)
	}
}
