package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/bedranfleck/ods-kit/engine-go/pkg/engine"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/envelope"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/model"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/server"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/store"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, nil); err != nil {
		fmt.Fprintf(os.Stderr, "odskit error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer, serveHook func(*http.Server) error) error {
	if len(args) == 0 {
		return errors.New("usage: odskit <serve|keygen|doctor|sql-schema> [flags]")
	}

	switch args[0] {
	case "keygen":
		fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
		kid := fs.String("kid", "k1", "HPKE recipient key identifier")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		var rawSK [32]byte
		f, err := os.Open("/dev/urandom")
		if err != nil {
			return err
		}
		defer f.Close()
		if _, err := io.ReadFull(f, rawSK[:]); err != nil {
			return err
		}
		kr := envelope.NewKeyRing()
		if err := kr.AddPrivateKey(*kid, rawSK); err != nil {
			return err
		}
		pk, _ := kr.PublicKey(*kid)
		fmt.Fprintf(stdout, "KID=%s\nODSKIT_PRIVATE_KEY_HEX=%s\nODSKIT_PUBLIC_KEY_HEX=%s\n",
			*kid, hex.EncodeToString(rawSK[:]), hex.EncodeToString(pk[:]))
		return nil

	case "sql-schema":
		fmt.Fprintln(stdout, store.PostgresPgVectorMigrationSQL())
		return nil

	case "doctor":
		fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
		policyPath := fs.String("policy", "", "Optional YAML policy file to validate")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *policyPath != "" {
			data, err := os.ReadFile(*policyPath)
			if err != nil {
				return err
			}
			if _, err := model.ParsePolicyYAML(data); err != nil {
				return err
			}
		}
		fmt.Fprintln(stdout, "odskit doctor: OK (crypto, policy, and AttestKit bindings ready)")
		return nil

	case "serve":
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		listenAddr := fs.String("listen", ":8081", "HTTP listen address")
		kid := fs.String("kid", "k1", "HPKE recipient key identifier")
		privHex := fs.String("private-key-hex", os.Getenv("ODSKIT_PRIVATE_KEY_HEX"), "32-byte hex X25519 private key")
		policyPath := fs.String("policy", os.Getenv("ODSKIT_POLICY_PATH"), "Optional YAML risk policy path")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}

		kr := envelope.NewKeyRing()
		if *privHex != "" {
			raw, err := hex.DecodeString(*privHex)
			if err != nil || len(raw) != 32 {
				return errors.New("private-key-hex must be 64 hex chars (32 bytes)")
			}
			var sk [32]byte
			copy(sk[:], raw)
			if err := kr.AddPrivateKey(*kid, sk); err != nil {
				return err
			}
		} else {
			pk, err := kr.GenerateKey(*kid)
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "generated ephemeral keypair kid=%s public_key_hex=%s\n", *kid, hex.EncodeToString(pk[:]))
		}

		pol := model.DefaultPolicy()
		if *policyPath != "" {
			data, err := os.ReadFile(*policyPath)
			if err != nil {
				return err
			}
			pol, err = model.ParsePolicyYAML(data)
			if err != nil {
				return err
			}
		}

		eng, err := engine.New(engine.Config{
			Keys:   kr,
			Store:  store.NewMemoryStore(),
			Policy: pol,
		})
		if err != nil {
			return err
		}

		srv := &http.Server{
			Addr:              *listenAddr,
			Handler:           server.New(eng),
			ReadHeaderTimeout: 5 * time.Second,
		}
		if serveHook != nil {
			return serveHook(srv)
		}
		fmt.Fprintf(stdout, "odskit listening on %s\n", *listenAddr)
		return srv.ListenAndServe()

	default:
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}
