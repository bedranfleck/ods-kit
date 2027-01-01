package redisstore_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	redisstore "github.com/bedranfleck/ods-kit/engine-go/adapters/redis"
)

type fakeRedisClient struct {
	nonces    map[string]bool
	evalSlice []any
	evalErr   error
}

func newFakeRedis() *fakeRedisClient {
	return &fakeRedisClient{
		nonces:    make(map[string]bool),
		evalSlice: []any{int64(2), int64(4)},
	}
}

func (f *fakeRedisClient) SetNX(ctx context.Context, key string, _ any, _ time.Duration) *redis.BoolCmd {
	cmd := redis.NewBoolCmd(ctx)
	if f.nonces[key] {
		cmd.SetVal(false)
		return cmd
	}
	f.nonces[key] = true
	cmd.SetVal(true)
	return cmd
}

func (f *fakeRedisClient) Eval(ctx context.Context, _ string, _ []string, _ ...any) *redis.Cmd {
	cmd := redis.NewCmd(ctx)
	if f.evalErr != nil {
		cmd.SetErr(f.evalErr)
		return cmd
	}
	cmd.SetVal(f.evalSlice)
	return cmd
}

func TestRedisStoreNonceAndSlidingVelocity(t *testing.T) {
	ctx := context.Background()
	if _, err := redisstore.New(nil, ""); err == nil {
		t.Fatal("expected error when redis client is nil")
	}

	fake := newFakeRedis()
	st, err := redisstore.New(fake, "")
	if err != nil {
		t.Fatalf("new redis store: %v", err)
	}

	if _, err := st.SpendFrameNonce(ctx, "", time.Minute); err == nil {
		t.Fatal("expected error on empty nonce")
	}

	ok, err := st.SpendFrameNonce(ctx, "n1", 0)
	if err != nil || !ok {
		t.Fatalf("first SetNX should succeed: %v %v", ok, err)
	}
	ok, err = st.SpendFrameNonce(ctx, "n1", time.Minute)
	if err != nil || ok {
		t.Fatalf("duplicate SetNX must return false: %v %v", ok, err)
	}

	// Velocity tests
	if _, _, err := st.RecordSubjectVelocity(ctx, "", "subj1", time.Now()); err == nil {
		t.Fatal("expected error on empty deviceID")
	}

	c24, c7, err := st.RecordSubjectVelocity(ctx, "dev_1", "subj_1", time.Now())
	if err != nil || c24 != 2 || c7 != 4 {
		t.Fatalf("unexpected velocity counts: %d %d err=%v", c24, c7, err)
	}

	fake.evalSlice = []any{int64(1)}
	if _, _, err := st.RecordSubjectVelocity(ctx, "dev_1", "subj_1", time.Now()); err == nil {
		t.Fatal("expected error on malformed lua slice length")
	}

	fake.evalErr = errors.New("redis connection lost")
	if _, _, err := st.RecordSubjectVelocity(ctx, "dev_1", "subj_1", time.Now()); err == nil {
		t.Fatal("expected error on eval failure")
	}
}
