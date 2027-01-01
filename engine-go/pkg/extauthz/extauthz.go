// Package extauthz implements Envoy ext_authz v3 gRPC authorization for ODS-Kit,
// designed to run standalone or chained immediately after AttestKit's ext_authz filter.
package extauthz

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"

	attestverdict "github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"

	"github.com/bedranfleck/ods-kit/engine-go/pkg/engine"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/model"
)

type Server struct {
	authv3.UnimplementedAuthorizationServer
	eng                *engine.Engine
	defaultAppID       string
	trustAttestHeaders bool
}

func New(eng *engine.Engine, defaultAppID string, trustAttestHeaders bool) *Server {
	return &Server{
		eng:                eng,
		defaultAppID:       defaultAppID,
		trustAttestHeaders: trustAttestHeaders,
	}
}

func (s *Server) Register(grpcServer *grpc.Server) {
	authv3.RegisterAuthorizationServer(grpcServer, s)
}

func (s *Server) Check(ctx context.Context, req *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	httpReq := req.GetAttributes().GetRequest().GetHttp()
	if httpReq == nil {
		return deniedResponse(http.StatusBadRequest, model.ErrInvalidEnvelope, "missing HTTP request attributes", ""), nil
	}

	hdrs := make(http.Header, len(httpReq.GetHeaders()))
	var headersToStrip []string
	for k, v := range httpReq.GetHeaders() {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-ods-verdict-") {
			headersToStrip = append(headersToStrip, k)
			continue
		}
		hdrs.Set(k, v)
	}

	telemetry := hdrs.Get("X-ODS-Telemetry")
	pol := s.eng.Policy()
	if telemetry == "" {
		if pol.Defaults.MissingTelemetry == "allow_legacy" || pol.Defaults.Enforcement == "shadow" {
			return &authv3.CheckResponse{
				Status: &rpcstatus.Status{Code: int32(codes.OK)},
				HttpResponse: &authv3.CheckResponse_OkResponse{
					OkResponse: &authv3.OkHttpResponse{
						HeadersToRemove: headersToStrip,
					},
				},
			}, nil
		}
		return deniedResponse(http.StatusForbidden, model.ErrMissingTelemetry, "X-ODS-Telemetry header required", ""), nil
	}

	appID := hdrs.Get("X-ODS-App-Id")
	if appID == "" {
		appID = s.defaultAppID
	}

	var av *attestverdict.TrustVerdict
	if s.trustAttestHeaders {
		if tier := hdrs.Get("X-Attest-Verdict-Tier"); tier != "" {
			av = &attestverdict.TrustVerdict{
				Tier:          attestverdict.Tier(tier),
				Provider:      attestverdict.Provider(hdrs.Get("X-Attest-Verdict-Provider")),
				KeyID:         hdrs.Get("X-Attest-Key-Id"),
				CorrelationID: hdrs.Get("X-Attest-Correlation-Id"),
			}
		}
	}

	corrID := hdrs.Get("X-Attest-Correlation-Id")
	v, err := s.eng.Evaluate(ctx, engine.EvaluateInput{
		TelemetryB64URL: telemetry,
		AppID:           appID,
		SubjectHash:     hdrs.Get("X-ODS-Subject-Hash"),
		Method:          httpReq.GetMethod(),
		Path:            httpReq.GetPath(),
		CorrelationID:   corrID,
		AttestVerdict:   av,
	})
	if err != nil {
		if pol.Defaults.Enforcement == "shadow" {
			return &authv3.CheckResponse{
				Status: &rpcstatus.Status{Code: int32(codes.OK)},
				HttpResponse: &authv3.CheckResponse_OkResponse{
					OkResponse: &authv3.OkHttpResponse{
						HeadersToRemove: headersToStrip,
					},
				},
			}, nil
		}
		var evalErr *engine.EvalError
		if errors.As(err, &evalErr) {
			return deniedResponse(evalErr.HTTPStatus, evalErr.Code, evalErr.Message, corrID), nil
		}
		return deniedResponse(http.StatusInternalServerError, model.ErrInvalidEnvelope, "internal evaluation error", corrID), nil
	}

	if v.Enforced && v.ActionHint == model.ActionBlock {
		return deniedResponse(http.StatusForbidden, model.ErrPolicyBlocked, "blocked by ODS-Kit risk policy", corrID), nil
	}

	overwrite := corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD
	outHeaders := []*corev3.HeaderValueOption{
		{Header: &corev3.HeaderValue{Key: "x-ods-verdict-evaluation-id", Value: v.EvaluationID}, AppendAction: overwrite},
		{Header: &corev3.HeaderValue{Key: "x-ods-verdict-device-id", Value: v.Device.DeviceID}, AppendAction: overwrite},
		{Header: &corev3.HeaderValue{Key: "x-ods-verdict-score", Value: strconv.Itoa(v.RiskScore)}, AppendAction: overwrite},
		{Header: &corev3.HeaderValue{Key: "x-ods-verdict-tier", Value: string(v.RiskTier)}, AppendAction: overwrite},
		{Header: &corev3.HeaderValue{Key: "x-ods-verdict-action", Value: string(v.ActionHint)}, AppendAction: overwrite},
	}
	if len(v.ReasonCodes) > 0 {
		outHeaders = append(outHeaders, &corev3.HeaderValueOption{
			Header:       &corev3.HeaderValue{Key: "x-ods-verdict-reasons", Value: strings.Join(v.ReasonCodes, ",")},
			AppendAction: overwrite,
		})
	}

	return &authv3.CheckResponse{
		Status: &rpcstatus.Status{Code: int32(codes.OK)},
		HttpResponse: &authv3.CheckResponse_OkResponse{
			OkResponse: &authv3.OkHttpResponse{
				Headers:         outHeaders,
				HeadersToRemove: headersToStrip,
			},
		},
	}, nil
}

func deniedResponse(httpStatus int, code model.ErrorCode, msg, corrID string) *authv3.CheckResponse {
	hdrs := []*corev3.HeaderValueOption{
		{Header: &corev3.HeaderValue{Key: "content-type", Value: "application/json"}},
		{Header: &corev3.HeaderValue{Key: "x-ods-error", Value: string(code)}},
	}
	if corrID != "" {
		hdrs = append(hdrs, &corev3.HeaderValueOption{
			Header: &corev3.HeaderValue{Key: "x-ods-correlation-id", Value: corrID},
		})
	}
	bodyBytes, _ := json.Marshal(map[string]any{
		"error":          code,
		"message":        msg,
		"correlation_id": corrID,
	})
	return &authv3.CheckResponse{
		Status: &rpcstatus.Status{Code: int32(codes.PermissionDenied)},
		HttpResponse: &authv3.CheckResponse_DeniedResponse{
			DeniedResponse: &authv3.DeniedHttpResponse{
				Status:  &typev3.HttpStatus{Code: typev3.StatusCode(httpStatus)},
				Headers: hdrs,
				Body:    string(bodyBytes),
			},
		},
	}
}
