-- ODS-Kit v1 Durable Device Identity Graph, Evaluations & pgvector(128) Behavioral Store
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS odskit_devices (
    device_id          TEXT PRIMARY KEY,
    app_id             TEXT NOT NULL,
    reputation         TEXT NOT NULL DEFAULT 'NEUTRAL',
    os_type            TEXT NOT NULL DEFAULT '',
    device_model       TEXT NOT NULL DEFAULT '',
    simhash_hi         BIGINT NOT NULL,
    simhash_lo         BIGINT NOT NULL,
    first_seen_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_odskit_devices_app_os ON odskit_devices (app_id, os_type);

CREATE TABLE IF NOT EXISTS odskit_device_keys (
    provider           TEXT NOT NULL,
    key_id             TEXT NOT NULL,
    device_id          TEXT NOT NULL REFERENCES odskit_devices(device_id) ON DELETE CASCADE,
    linked_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (provider, key_id)
);

CREATE INDEX IF NOT EXISTS idx_odskit_device_keys_dev ON odskit_device_keys (device_id);

CREATE TABLE IF NOT EXISTS odskit_device_anchors (
    app_id             TEXT NOT NULL,
    anchor_type        TEXT NOT NULL,
    anchor_hash        TEXT NOT NULL,
    device_id          TEXT NOT NULL REFERENCES odskit_devices(device_id) ON DELETE CASCADE,
    linked_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (app_id, anchor_type, anchor_hash)
);

CREATE TABLE IF NOT EXISTS odskit_device_reinstalls (
    id                 BIGSERIAL PRIMARY KEY,
    device_id          TEXT NOT NULL REFERENCES odskit_devices(device_id) ON DELETE CASCADE,
    detected_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_odskit_reinstalls_dev_ts ON odskit_device_reinstalls (device_id, detected_at);

CREATE TABLE IF NOT EXISTS odskit_device_subjects (
    device_id          TEXT NOT NULL REFERENCES odskit_devices(device_id) ON DELETE CASCADE,
    subject_hash       TEXT NOT NULL,
    last_seen_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (device_id, subject_hash)
);

CREATE INDEX IF NOT EXISTS idx_odskit_subjects_dev_ts ON odskit_device_subjects (device_id, last_seen_at);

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

CREATE TABLE IF NOT EXISTS odskit_evaluations (
    evaluation_id      TEXT PRIMARY KEY,
    subject_hash       TEXT NOT NULL DEFAULT '',
    verdict_json       JSONB NOT NULL,
    embedding          vector(128),
    has_valid_vector   BOOLEAN NOT NULL DEFAULT FALSE,
    feedback_applied   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
