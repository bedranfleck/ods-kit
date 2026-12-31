// Package redisstore implements atomic Redis SETNX spent-nonce tracking and
// Lua sliding-window (24h / 7d) multi-account velocity counters for ODS-Kit.
package redisstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// slidingVelocityLua atomically updates a per-device sorted set of subject_hashes
// scored by Unix epoch seconds, prunes entries older than 7 days, refreshes key TTL,
// and returns [distinct_24h, distinct_7d] in a single network round-trip.
const slidingVelocityLua = `
local key = KEYS[1]
local subj = ARGV[1]
local now_sec = tonumber(ARGV[2])
local cutoff_24h = now_sec - 86400
local cutoff_7d = now_sec - 604800

redis.call('ZADD', key, now_sec, subj)
redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff_7d)
redis.call('EXPIRE', key, 604800 + 3600)

local c24 = redis.call('ZCOUNT', key, cutoff_24h, '+inf')
local c7 = redis.call('ZCARD', key)
return {c24, c7}
`

// Client is the minimal subset of redis.UniversalClient used by Store, allowing
// deterministic unit testing as well as Cluster/Sentinel/Standalone Redis in production.
type Client interface {
	SetNX(ctx context.Context, key string, value any, expiration time.Duration) *redis.BoolCmd
	Eval(ctx context.Context, script string, keys []string, args ...any) *redis.Cmd
}

type Store struct {
	client Client
	prefix string
}

func New(client Client, keyPrefix string) (*Store, error) {
	if client == nil {
		return nil, errors.New("redis client is required")
	}
	if keyPrefix == "" {
		keyPrefix = "odskit:"
	}
	return &Store{client: client, prefix: keyPrefix}, nil
}

// SpendFrameNonce atomically claims nonceHex for ttl using SET NX EX.
func (s *Store) SpendFrameNonce(ctx context.Context, nonceHex string, ttl time.Duration) (bool, error) {
	if nonceHex == "" {
		return false, errors.New("nonceHex must not be empty")
	}
	if ttl <= 0 {
		ttl = time.Minute
	}
	return s.client.SetNX(ctx, s.prefix+"nonce:"+nonceHex, "1", ttl).Result()
}

// RecordSubjectVelocity atomically updates and returns 24h & 7d distinct account counts on deviceID.
func (s *Store) RecordSubjectVelocity(ctx context.Context, deviceID, subjectHash string, now time.Time) (int, int, error) {
	if deviceID == "" || subjectHash == "" {
		return 0, 0, errors.New("deviceID and subjectHash are required")
	}
	key := s.prefix + "vel:dev:" + deviceID
	vals, err := s.client.Eval(ctx, slidingVelocityLua, []string{key}, subjectHash, now.Unix()).Int64Slice()
	if err != nil {
		return 0, 0, fmt.Errorf("redis velocity lua: %w", err)
	}
	if len(vals) != 2 {
		return 0, 0, fmt.Errorf("unexpected lua return length %d", len(vals))
	}
	return int(vals[0]), int(vals[1]), nil
}
