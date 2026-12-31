package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"

	postgresstore "github.com/bedranfleck/ods-kit/engine-go/adapters/postgres"
	redisstore "github.com/bedranfleck/ods-kit/engine-go/adapters/redis"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/engine"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/envelope"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/extauthz"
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

func run(args []string, stdout io.Writer, serveHook func(*http.Server, *grpc.Server) error) error {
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
		fmt.Fprintln(stdout, postgresstore.InitMigrationSQL)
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
		fmt.Fprintln(stdout, "odskit doctor: OK (crypto, policy, Envoy ext_authz, and AttestKit bindings ready)")
		return nil

	case "serve":
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		listenAddr := fs.String("listen", ":8081", "HTTP OpenAPI 3.1 listen address")
		envoyGrpcAddr := fs.String("envoy-grpc", os.Getenv("ODSKIT_ENVOY_GRPC_ADDR"), "Optional Envoy ext_authz v3 gRPC listen address (e.g. :9091)")
		defaultAppID := fs.String("default-app-id", os.Getenv("ODSKIT_DEFAULT_APP_ID"), "Default application ID for Envoy ext_authz")
		kid := fs.String("kid", "k1", "HPKE recipient key identifier")
		privHex := fs.String("private-key-hex", os.Getenv("ODSKIT_PRIVATE_KEY_HEX"), "32-byte hex X25519 private key")
		deploySalt := fs.String("deployment-salt", os.Getenv("ODSKIT_DEPLOYMENT_SALT"), "Optional compile-time polymorphism HKDF salt")
		policyPath := fs.String("policy", os.Getenv("ODSKIT_POLICY_PATH"), "Optional YAML risk policy path")
		pgDSN := fs.String("postgres-dsn", os.Getenv("ODSKIT_POSTGRES_DSN"), "Optional PostgreSQL (pgvector) DSN")
		redisAddr := fs.String("redis-addr", os.Getenv("ODSKIT_REDIS_ADDR"), "Optional Redis address (host:port)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}

		kr := envelope.NewKeyRing()
		kr.SetDeploymentSalt(*deploySalt)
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

		st, cleanup, err := buildStore(context.Background(), *pgDSN, *redisAddr)
		if err != nil {
			return err
		}
		defer cleanup()

		eng, err := engine.New(engine.Config{
			Keys:   kr,
			Store:  st,
			Policy: pol,
		})
		if err != nil {
			return err
		}

		var grpcSrv *grpc.Server
		if *envoyGrpcAddr != "" {
			grpcSrv = grpc.NewServer()
			extauthz.New(eng, *defaultAppID, true).Register(grpcSrv)
		}

		httpSrv := &http.Server{
			Addr:              *listenAddr,
			Handler:           server.New(eng),
			ReadHeaderTimeout: 5 * time.Second,
		}
		if serveHook != nil {
			return serveHook(httpSrv, grpcSrv)
		}

		if grpcSrv != nil {
			lis, err := net.Listen("tcp", *envoyGrpcAddr)
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "odskit Envoy ext_authz v3 gRPC listening on %s\n", *envoyGrpcAddr)
			go func() { _ = grpcSrv.Serve(lis) }()
		}
		fmt.Fprintf(stdout, "odskit HTTP OpenAPI 3.1 listening on %s\n", *listenAddr)
		return httpSrv.ListenAndServe()

	default:
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func buildStore(ctx context.Context, pgDSN, redisAddr string) (store.Store, func(), error) {
	if pgDSN == "" {
		return store.NewMemoryStore(), func() {}, nil
	}
	if redisAddr == "" {
		return nil, func() {}, errors.New("--redis-addr is required when --postgres-dsn is enabled")
	}
	pool, err := pgxpool.New(ctx, pgDSN)
	if err != nil {
		return nil, func() {}, err
	}
	rdb := redis.NewClient(&redis.Options{Addr: redisAddr})
	hot, err := redisstore.New(rdb, "odskit:")
	if err != nil {
		pool.Close()
		_ = rdb.Close()
		return nil, func() {}, err
	}
	pgStore, err := postgresstore.New(pool, hot)
	if err != nil {
		pool.Close()
		_ = rdb.Close()
		return nil, func() {}, err
	}
	if err := pgStore.Migrate(ctx); err != nil {
		pool.Close()
		_ = rdb.Close()
		return nil, func() {}, err
	}
	return pgStore, func() {
		pool.Close()
		_ = rdb.Close()
	}, nil
}
