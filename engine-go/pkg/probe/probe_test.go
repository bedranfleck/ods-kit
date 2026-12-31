package probe_test

import (
	"errors"
	"testing"
	"time"

	"github.com/bedranfleck/ods-kit/engine-go/pkg/probe"
)

func TestDynamicProbeChallengeIssueAndVerify(t *testing.T) {
	mgr, err := probe.NewManager(nil, 0)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	now := time.Unix(1767115000, 0).UTC()

	ch, err := mgr.Issue(now)
	if err != nil || ch.ChallengeID == "" || ch.Nonce == "" || ch.ProbeMask == 0 {
		t.Fatalf("issue challenge failed: %+v err=%v", ch, err)
	}

	var sh [16]byte
	sh[0] = 0xab
	sh[15] = 0xcd
	flags := uint64(0x0080) // VPN active
	resp := probe.ComputeExpectedResponse(ch.Nonce, ch.ProbeMask, flags, true, sh)

	if err := mgr.Verify(ch.ChallengeID, ch.Nonce, resp[:], flags, true, sh, now.Add(10*time.Second)); err != nil {
		t.Fatalf("verify valid probe response failed: %v", err)
	}

	// Wrong flags/response -> ErrMismatchResponse
	badResp := resp
	badResp[0] ^= 0xff
	if err := mgr.Verify(ch.ChallengeID, ch.Nonce, badResp[:], flags, true, sh, now); !errors.Is(err, probe.ErrMismatchResponse) {
		t.Fatalf("expected ErrMismatchResponse, got %v", err)
	}

	// Expired -> ErrExpiredChallenge
	if err := mgr.Verify(ch.ChallengeID, ch.Nonce, resp[:], flags, true, sh, now.Add(10*time.Minute)); !errors.Is(err, probe.ErrExpiredChallenge) {
		t.Fatalf("expected ErrExpiredChallenge, got %v", err)
	}

	// Tampered challenge token or wrong nonce -> ErrInvalidChallenge
	if err := mgr.Verify(ch.ChallengeID+"x", ch.Nonce, resp[:], flags, true, sh, now); !errors.Is(err, probe.ErrInvalidChallenge) {
		t.Fatalf("expected ErrInvalidChallenge on tampered signature, got %v", err)
	}
	if err := mgr.Verify(ch.ChallengeID, "wrong_nonce", resp[:], flags, true, sh, now); !errors.Is(err, probe.ErrInvalidChallenge) {
		t.Fatalf("expected ErrInvalidChallenge on wrong nonce, got %v", err)
	}
	if err := mgr.Verify("bad", ch.Nonce, resp[:], flags, true, sh, now); !errors.Is(err, probe.ErrInvalidChallenge) {
		t.Fatalf("expected ErrInvalidChallenge on malformed id, got %v", err)
	}
}
