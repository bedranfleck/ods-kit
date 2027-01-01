// Package postgresstore implements durable ODS-Kit device identity graph,
// native 128-bit SimHash Hamming LSH via PostgreSQL 16 bit_count(), evaluation
// storage, and pgvector(128) HNSW multi-posture behavioral profile storage.
//
// Like AttestKit's split-store architecture, pair PostgresStore with redisstore
// via NewCompositeStore so ephemeral frame_nonce spending (SETNX) and hot sliding
// velocity counters run in Redis while durable identity & embeddings live in Postgres.
package postgresstore

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/bedranfleck/ods-kit/engine-go/pkg/behavioral"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/model"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/store"
)

//go:embed migrations/001_init.sql
var InitMigrationSQL string

// DBPool is satisfied directly by *pgxpool.Pool and *pgx.Conn.
type DBPool interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// NonceVelocityBackend allows delegating hot SETNX nonces and optional sliding-window
// subject velocity tracking to Redis (adapters/redis).
type NonceVelocityBackend interface {
	SpendFrameNonce(ctx context.Context, nonceHex string, ttl time.Duration) (bool, error)
	RecordSubjectVelocity(ctx context.Context, deviceID, subjectHash string, now time.Time) (distinct24h int, distinct7d int, err error)
}

var _ store.Store = (*Store)(nil)

type Store struct {
	pool DBPool
	hot  NonceVelocityBackend
}

func New(pool DBPool, hot NonceVelocityBackend) (*Store, error) {
	if pool == nil {
		return nil, errors.New("postgres DBPool is required")
	}
	return &Store{pool: pool, hot: hot}, nil
}

func (s *Store) Migrate(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, InitMigrationSQL)
	return err
}

func (s *Store) SpendFrameNonce(ctx context.Context, nonceHex string, ttl time.Duration, now time.Time) (bool, error) {
	if s.hot != nil {
		return s.hot.SpendFrameNonce(ctx, nonceHex, ttl)
	}
	return false, errors.New("SpendFrameNonce requires a configured Redis NonceVelocityBackend")
}

func splitSimHash(sh [16]byte) (hi int64, lo int64) {
	return int64(binary.BigEndian.Uint64(sh[0:8])), int64(binary.BigEndian.Uint64(sh[8:16]))
}

func joinSimHash(hi, lo int64) [16]byte {
	var out [16]byte
	binary.BigEndian.PutUint64(out[0:8], uint64(hi))
	binary.BigEndian.PutUint64(out[8:16], uint64(lo))
	return out
}

func FormatPgVector128(v [128]float64) string {
	var b strings.Builder
	b.Grow(128 * 10)
	b.WriteByte('[')
	for i, x := range v {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatFloat(x, 'f', 6, 64))
	}
	b.WriteByte(']')
	return b.String()
}

func ParsePgVector128(s string) ([128]float64, error) {
	var out [128]float64
	trimmed := strings.TrimSpace(s)
	if len(trimmed) < 2 || trimmed[0] != '[' || trimmed[len(trimmed)-1] != ']' {
		return out, errors.New("invalid pgvector literal")
	}
	parts := strings.Split(trimmed[1:len(trimmed)-1], ",")
	if len(parts) != 128 {
		return out, fmt.Errorf("expected 128 dimensions, got %d", len(parts))
	}
	for i, p := range parts {
		val, err := strconv.ParseFloat(strings.TrimSpace(p), 64)
		if err != nil {
			return out, err
		}
		out[i] = val
	}
	return out, nil
}

func (s *Store) ResolveAndUpsertDevice(ctx context.Context, in store.ResolveInput) (*store.ResolveResult, error) {
	method := model.MatchNewDevice
	conf := 1.0
	var deviceID string

	// Tier 1: Exact hardware key_id match
	if in.AttestKeyID != "" {
		err := s.pool.QueryRow(ctx,
			`SELECT device_id FROM odskit_device_keys WHERE provider = $1 AND key_id = $2`,
			in.AttestProvider, in.AttestKeyID,
		).Scan(&deviceID)
		if err == nil && deviceID != "" {
			method = model.MatchAttestedKeyID
			conf = 0.998
		} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("tier1 key lookup: %w", err)
		}
	}

	// Tier 2: Persistent OS anchors (Keychain / BlockStore / Widevine DRM / VendorID)
	anchors := [][2]string{
		{"kc", in.Anchors.KeychainOrBlockStoreID},
		{"drm", in.Anchors.DRMDeviceID},
		{"vnd", in.Anchors.VendorID},
	}
	if deviceID == "" {
		for _, a := range anchors {
			if a[1] == "" {
				continue
			}
			err := s.pool.QueryRow(ctx,
				`SELECT device_id FROM odskit_device_anchors WHERE app_id = $1 AND anchor_type = $2 AND anchor_hash = $3`,
				in.AppID, a[0], a[1],
			).Scan(&deviceID)
			if err == nil && deviceID != "" {
				method = model.MatchPersistentAnchor
				conf = 0.945
				break
			} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return nil, fmt.Errorf("tier2 anchor lookup: %w", err)
			}
		}
	}

	// Tier 3: Native PostgreSQL 16 bit_count() 128-bit SimHash Hamming distance scan
	shHi, shLo := splitSimHash(in.SimHash)
	if deviceID == "" && in.MaxHammingDist >= 0 {
		var dist int
		err := s.pool.QueryRow(ctx, `
			SELECT device_id,
			       (bit_count((simhash_hi # $3)::bit(64)) + bit_count((simhash_lo # $4)::bit(64)))::INT AS dist
			FROM odskit_devices
			WHERE app_id = $1 AND ($2 = '' OR os_type = '' OR os_type = $2)
			  AND (bit_count((simhash_hi # $3)::bit(64)) + bit_count((simhash_lo # $4)::bit(64))) <= $5
			ORDER BY dist ASC, last_seen_at DESC
			LIMIT 1
		`, in.AppID, in.OSType, shHi, shLo, in.MaxHammingDist).Scan(&deviceID, &dist)
		if err == nil && deviceID != "" {
			method = model.MatchFuzzyHardwareLSH
			conf = max(0.60, 1.0-(float64(dist)/64.0))
		} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("tier3 simhash lookup: %w", err)
		}
	}

	// Tier 4: Insert new device or update existing device metadata
	if deviceID == "" {
		var rnd [8]byte
		_, _ = rand.Read(rnd[:])
		deviceID = "dev_" + hex.EncodeToString(rnd[:])
		_, err := s.pool.Exec(ctx, `
			INSERT INTO odskit_devices (device_id, app_id, reputation, os_type, device_model, simhash_hi, simhash_lo, first_seen_at, last_seen_at)
			VALUES ($1, $2, 'NEUTRAL', $3, $4, $5, $6, $7, $7)
		`, deviceID, in.AppID, in.OSType, in.DeviceModel, shHi, shLo, in.Now.UTC())
		if err != nil {
			return nil, fmt.Errorf("insert device: %w", err)
		}
	} else {
		_, err := s.pool.Exec(ctx, `
			UPDATE odskit_devices
			SET os_type = CASE WHEN $2 <> '' THEN $2 ELSE os_type END,
			    device_model = CASE WHEN $3 <> '' THEN $3 ELSE device_model END,
			    simhash_hi = $4,
			    simhash_lo = $5,
			    last_seen_at = $6
			WHERE device_id = $1
		`, deviceID, in.OSType, in.DeviceModel, shHi, shLo, in.Now.UTC())
		if err != nil {
			return nil, fmt.Errorf("update device: %w", err)
		}
	}

	// Link hardware key & detect reinstall if an existing device received a brand-new key_id via anchor/LSH
	if in.AttestKeyID != "" {
		tag, err := s.pool.Exec(ctx, `
			INSERT INTO odskit_device_keys (provider, key_id, device_id, linked_at)
			VALUES ($1, $2, $3, $4)
			ON CONFLICT (provider, key_id) DO NOTHING
		`, in.AttestProvider, in.AttestKeyID, deviceID, in.Now.UTC())
		if err != nil {
			return nil, fmt.Errorf("link device key: %w", err)
		}
		if tag.RowsAffected() == 1 && (method == model.MatchPersistentAnchor || method == model.MatchFuzzyHardwareLSH) {
			_, _ = s.pool.Exec(ctx,
				`INSERT INTO odskit_device_reinstalls (device_id, detected_at) VALUES ($1, $2)`,
				deviceID, in.Now.UTC(),
			)
		}
	}

	for _, a := range anchors {
		if a[1] == "" {
			continue
		}
		_, err := s.pool.Exec(ctx, `
			INSERT INTO odskit_device_anchors (app_id, anchor_type, anchor_hash, device_id, linked_at)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (app_id, anchor_type, anchor_hash) DO NOTHING
		`, in.AppID, a[0], a[1], deviceID, in.Now.UTC())
		if err != nil {
			return nil, fmt.Errorf("link anchor: %w", err)
		}
	}

	if in.SubjectHash != "" {
		if s.hot != nil {
			_, _, _ = s.hot.RecordSubjectVelocity(ctx, deviceID, in.SubjectHash, in.Now.UTC())
		}
		_, err := s.pool.Exec(ctx, `
			INSERT INTO odskit_device_subjects (device_id, subject_hash, last_seen_at)
			VALUES ($1, $2, $3)
			ON CONFLICT (device_id, subject_hash) DO UPDATE SET last_seen_at = EXCLUDED.last_seen_at
		`, deviceID, in.SubjectHash, in.Now.UTC())
		if err != nil {
			return nil, fmt.Errorf("record subject link: %w", err)
		}
	}

	rec, err := s.GetDevice(ctx, deviceID, in.Now.UTC())
	if err != nil {
		return nil, err
	}
	return &store.ResolveResult{
		Record:      *rec,
		MatchMethod: method,
		Confidence:  conf,
	}, nil
}

func (s *Store) GetDevice(ctx context.Context, deviceID string, now time.Time) (*model.DeviceRecord, error) {
	var rec model.DeviceRecord
	var rep string
	var shHi, shLo int64

	err := s.pool.QueryRow(ctx, `
		SELECT
			d.device_id, d.reputation, d.os_type, d.device_model, d.simhash_hi, d.simhash_lo,
			d.first_seen_at, d.last_seen_at,
			(SELECT COUNT(*) FROM odskit_device_reinstalls r WHERE r.device_id = d.device_id AND r.detected_at > $2)::INT,
			(SELECT COUNT(*) FROM odskit_device_subjects s24 WHERE s24.device_id = d.device_id AND s24.last_seen_at > $3)::INT,
			(SELECT COUNT(*) FROM odskit_device_subjects s7 WHERE s7.device_id = d.device_id AND s7.last_seen_at > $4)::INT
		FROM odskit_devices d
		WHERE d.device_id = $1
	`, deviceID, now.Add(-30*24*time.Hour), now.Add(-24*time.Hour), now.Add(-7*24*time.Hour)).Scan(
		&rec.DeviceID, &rep, &rec.OSType, &rec.DeviceModel, &shHi, &shLo,
		&rec.FirstSeenAt, &rec.LastSeenAt,
		&rec.ReinstallCount30d, &rec.DistinctSubjects24h, &rec.DistinctSubjects7d,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrDeviceNotFound
	}
	if err != nil {
		return nil, err
	}
	rec.Reputation = model.DeviceReputation(rep)
	sh := joinSimHash(shHi, shLo)
	rec.SimHashHex = hex.EncodeToString(sh[:])

	rows, err := s.pool.Query(ctx, `SELECT key_id FROM odskit_device_keys WHERE device_id = $1 ORDER BY linked_at ASC`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	rec.LinkedKeyIDs = []string{}
	for rows.Next() {
		var kid string
		if err := rows.Scan(&kid); err != nil {
			return nil, err
		}
		rec.LinkedKeyIDs = append(rec.LinkedKeyIDs, kid)
	}
	return &rec, rows.Err()
}

func (s *Store) UpdateDeviceReputation(ctx context.Context, deviceID string, rep model.DeviceReputation) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE odskit_devices SET reputation = $2, last_seen_at = NOW() WHERE device_id = $1`,
		deviceID, string(rep),
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return store.ErrDeviceNotFound
	}
	return nil
}

func (s *Store) GetSubjectProfile(ctx context.Context, subjectHash string) (*behavioral.SubjectProfile, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT verified_sessions, centroid::TEXT
		FROM odskit_subject_postures
		WHERE subject_hash = $1
		ORDER BY posture_slot ASC
	`, subjectHash)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	prof := &behavioral.SubjectProfile{SubjectHash: subjectHash}
	for rows.Next() {
		var sessions int
		var vecStr string
		if err := rows.Scan(&sessions, &vecStr); err != nil {
			return nil, err
		}
		vec, err := ParsePgVector128(vecStr)
		if err != nil {
			return nil, err
		}
		prof.VerifiedSessions = sessions
		prof.PostureCentroids = append(prof.PostureCentroids, vec)
	}
	return prof, rows.Err()
}

func (s *Store) SaveSubjectProfile(ctx context.Context, profile *behavioral.SubjectProfile) error {
	for slot, centroid := range profile.PostureCentroids {
		if slot >= behavioral.MaxPostureCentroids {
			break
		}
		_, err := s.pool.Exec(ctx, `
			INSERT INTO odskit_subject_postures (subject_hash, posture_slot, verified_sessions, centroid, updated_at)
			VALUES ($1, $2, $3, $4::vector, NOW())
			ON CONFLICT (subject_hash, posture_slot)
			DO UPDATE SET verified_sessions = EXCLUDED.verified_sessions,
			              centroid = EXCLUDED.centroid,
			              updated_at = NOW()
		`, profile.SubjectHash, slot, profile.VerifiedSessions, FormatPgVector128(centroid))
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) DeleteSubjectProfile(ctx context.Context, subjectHash string) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM odskit_subject_postures WHERE subject_hash = $1`, subjectHash); err != nil {
		return err
	}
	_, err := s.pool.Exec(ctx, `DELETE FROM odskit_device_subjects WHERE subject_hash = $1`, subjectHash)
	return err
}

func (s *Store) SaveEvaluation(ctx context.Context, ev store.StoredEvaluation) error {
	verdictBytes, err := json.Marshal(ev.Verdict)
	if err != nil {
		return err
	}
	var vecArg any
	if ev.HasValidVector {
		vecArg = FormatPgVector128(ev.Embedding128)
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO odskit_evaluations (evaluation_id, subject_hash, verdict_json, embedding, has_valid_vector, feedback_applied, created_at)
		VALUES ($1, $2, $3::jsonb, $4::vector, $5, $6, NOW())
		ON CONFLICT (evaluation_id)
		DO UPDATE SET feedback_applied = EXCLUDED.feedback_applied,
		              verdict_json = EXCLUDED.verdict_json
	`, ev.Verdict.EvaluationID, ev.SubjectHash, string(verdictBytes), vecArg, ev.HasValidVector, ev.FeedbackApplied)
	return err
}

func (s *Store) GetEvaluation(ctx context.Context, evaluationID string) (*store.StoredEvaluation, error) {
	var out store.StoredEvaluation
	var verdictJSON []byte
	var vecStr *string

	err := s.pool.QueryRow(ctx, `
		SELECT subject_hash, verdict_json, embedding::TEXT, has_valid_vector, feedback_applied
		FROM odskit_evaluations
		WHERE evaluation_id = $1
	`, evaluationID).Scan(&out.SubjectHash, &verdictJSON, &vecStr, &out.HasValidVector, &out.FeedbackApplied)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrEvaluationNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(verdictJSON, &out.Verdict); err != nil {
		return nil, err
	}
	if out.HasValidVector && vecStr != nil {
		vec, err := ParsePgVector128(*vecStr)
		if err != nil {
			return nil, err
		}
		out.Embedding128 = vec
	}
	return &out, nil
}
