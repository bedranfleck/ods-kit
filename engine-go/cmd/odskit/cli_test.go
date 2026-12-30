package main

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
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

	// serve valid + ephemeral + error branches
	called := false
	err := run([]string{
		"serve",
		"--listen", "127.0.0.1:0",
		"--policy", polFile,
		"--private-key-hex", "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
	}, &out, func(s *http.Server) error {
		called = s.Handler != nil
		return nil
	})
	if err != nil || !called {
		t.Fatalf("serve failed: %v", err)
	}
	if err := run([]string{"serve", "--listen", "127.0.0.1:0"}, &out, func(*http.Server) error { return nil }); err != nil {
		t.Fatalf("serve ephemeral failed: %v", err)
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
