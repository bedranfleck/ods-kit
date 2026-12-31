package main

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc"
)

func TestCLISubcommandsAndErrorPaths(t *testing.T) {
	var out bytes.Buffer

	if err := run(nil, &out, nil); err == nil {
		t.Fatal("expected usage error on empty args")
	}
	if err := run([]string{"unknown"}, &out, nil); err == nil {
		t.Fatal("expected unknown subcommand error")
	}

	// keygen valid + invalid kid + invalid flag
	out.Reset()
	if err := run([]string{"keygen", "--kid", "prod-k1"}, &out, nil); err != nil {
		t.Fatalf("keygen failed: %v", err)
	}
	if !strings.Contains(out.String(), "KID=prod-k1") {
		t.Fatalf("unexpected keygen output: %s", out.String())
	}
	if err := run([]string{"keygen", "--kid", ""}, &out, nil); err == nil {
		t.Fatal("expected error on empty kid")
	}
	if err := run([]string{"keygen", "--bad-flag"}, &out, nil); err == nil {
		t.Fatal("expected error on bad flag")
	}

	// sql-schema
	out.Reset()
	if err := run([]string{"sql-schema"}, &out, nil); err != nil {
		t.Fatalf("sql-schema failed: %v", err)
	}

	// doctor valid + missing file + invalid yaml + bad flag
	tmpDir := t.TempDir()
	polFile := filepath.Join(tmpDir, "policy.yaml")
	_ = os.WriteFile(polFile, []byte(`
version: 1
defaults:
  enforcement: shadow
  max_telemetry_age_seconds: 120
actions:
  - name: login
    step_up_at_score: 45
    block_at_score: 80
`), 0o600)

	if err := run([]string{"doctor", "--policy", polFile}, &out, nil); err != nil {
		t.Fatalf("doctor failed: %v", err)
	}
	if err := run([]string{"doctor", "--policy", filepath.Join(tmpDir, "missing.yaml")}, &out, nil); err == nil {
		t.Fatal("expected error on missing policy file")
	}
	badPolFile := filepath.Join(tmpDir, "bad.yaml")
	_ = os.WriteFile(badPolFile, []byte("version: 99\n"), 0o600)
	if err := run([]string{"doctor", "--policy", badPolFile}, &out, nil); err == nil {
		t.Fatal("expected error on invalid policy file")
	}
	if err := run([]string{"doctor", "--unknown"}, &out, nil); err == nil {
		t.Fatal("expected error on unknown doctor flag")
	}

	// serve valid with Envoy ext_authz + deployment-salt + ephemeral + error branches
	called := false
	hasGrpc := false
	err := run([]string{
		"serve",
		"--listen", "127.0.0.1:0",
		"--envoy-grpc", "127.0.0.1:0",
		"--default-app-id", "com.acme.fintech",
		"--deployment-salt", "acme-2026",
		"--policy", polFile,
		"--private-key-hex", "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
	}, &out, func(s *http.Server, gs *grpc.Server) error {
		called = s.Handler != nil
		hasGrpc = gs != nil
		return nil
	})
	if err != nil || !called || !hasGrpc {
		t.Fatalf("serve failed: %v called=%v hasGrpc=%v", err, called, hasGrpc)
	}
	if err := run([]string{"serve", "--listen", "127.0.0.1:0"}, &out, func(*http.Server, *grpc.Server) error { return nil }); err != nil {
		t.Fatalf("serve ephemeral failed: %v", err)
	}
	if err := run([]string{"serve", "--postgres-dsn", "postgres://localhost/db"}, &out, nil); err == nil {
		t.Fatal("expected error when --postgres-dsn is set without --redis-addr")
	}
	if err := run([]string{"serve", "--postgres-dsn", ":::invalid-dsn", "--redis-addr", "127.0.0.1:6379"}, &out, nil); err == nil {
		t.Fatal("expected error on malformed postgres dsn")
	}
	if err := run([]string{"serve", "--postgres-dsn", "postgres://odskit:pw@127.0.0.1:1/odskit?sslmode=disable&connect_timeout=1", "--redis-addr", "127.0.0.1:1"}, &out, nil); err == nil {
		t.Fatal("expected migrate connection error on unreachable postgres")
	}
	if err := run([]string{"serve", "--envoy-grpc", "127.0.0.1:99999", "--listen", "127.0.0.1:0"}, &out, nil); err == nil {
		t.Fatal("expected net.Listen error on invalid envoy-grpc port")
	}
	if err := run([]string{"serve", "--private-key-hex", "bad"}, &out, nil); err == nil {
		t.Fatal("expected error on bad private-key-hex")
	}
	if err := run([]string{"serve", "--policy", filepath.Join(tmpDir, "missing.yaml")}, &out, nil); err == nil {
		t.Fatal("expected error on missing serve policy")
	}
	if err := run([]string{"serve", "--policy", badPolFile}, &out, nil); err == nil {
		t.Fatal("expected error on invalid serve policy")
	}
	if err := run([]string{"serve", "--unknown-flag"}, &out, nil); err == nil {
		t.Fatal("expected error on unknown serve flag")
	}
}
