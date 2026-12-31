// Package server implements ODS-Kit's OpenAPI 3.1 HTTP endpoints, Prometheus metrics,
// and composable net/http middleware chaining directly with AttestKit's httpmw.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	attestmw "github.com/bedranfleck/attest-kit/verifier-go/pkg/middleware/http"
	attestverdict "github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"

	"github.com/bedranfleck/ods-kit/engine-go/pkg/engine"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/model"
)

type verdictCtxKey struct{}

// VerdictFromContext retrieves the IntelligenceVerdict attached by ODS-Kit Middleware.
func VerdictFromContext(ctx context.Context) (*model.IntelligenceVerdict, bool) {
	v, ok := ctx.Value(verdictCtxKey{}).(*model.IntelligenceVerdict)
	return v, ok
}

func WithVerdict(ctx context.Context, v *model.IntelligenceVerdict) context.Context {
	return context.WithValue(ctx, verdictCtxKey{}, v)
}

type Metrics struct {
	mu          sync.Mutex
	evaluations map[string]uint64 // "tier|action_hint|enforced" -> count
	errors      map[string]uint64 // "code" -> count
}

func NewMetrics() *Metrics {
	return &Metrics{
		evaluations: make(map[string]uint64),
		errors:      make(map[string]uint64),
	}
}

func (m *Metrics) recordEval(v *model.IntelligenceVerdict) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := fmt.Sprintf("%s|%s|%t", v.RiskTier, v.ActionHint, v.Enforced)
	m.evaluations[key]++
}

func (m *Metrics) recordErr(code model.ErrorCode) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.errors[string(code)]++
}

func (m *Metrics) RenderPrometheus() string {
	m.mu.Lock()
	defer m.mu.Unlock()

	var b strings.Builder
	b.WriteString("# HELP odskit_evaluations_total Total ODS-Kit device & behavioral evaluations.\n")
	b.WriteString("# TYPE odskit_evaluations_total counter\n")
	evalKeys := make([]string, 0, len(m.evaluations))
	for k := range m.evaluations {
		evalKeys = append(evalKeys, k)
	}
	sort.Strings(evalKeys)
	for _, k := range evalKeys {
		parts := strings.Split(k, "|")
		fmt.Fprintf(&b, "odskit_evaluations_total{risk_tier=%q,action_hint=%q,enforced=%q} %d\n",
			parts[0], parts[1], parts[2], m.evaluations[k])
	}

	b.WriteString("# HELP odskit_errors_total Total ODS-Kit evaluation errors by error code.\n")
	b.WriteString("# TYPE odskit_errors_total counter\n")
	errKeys := make([]string, 0, len(m.errors))
	for k := range m.errors {
		errKeys = append(errKeys, k)
	}
	sort.Strings(errKeys)
	for _, k := range errKeys {
		fmt.Fprintf(&b, "odskit_errors_total{code=%q} %d\n", k, m.errors[k])
	}
	return b.String()
}

type Server struct {
	eng     *engine.Engine
	metrics *Metrics
	mux     *http.ServeMux
}

func New(eng *engine.Engine) *Server {
	s := &Server{
		eng:     eng,
		metrics: NewMetrics(),
		mux:     http.NewServeMux(),
	}
	s.mux.HandleFunc("POST /v1/evaluate", s.handleEvaluate)
	s.mux.HandleFunc("POST /v1/tokens", s.handleMintToken)
	s.mux.HandleFunc("POST /v1/challenges/probes", s.handleProbeChallenge)
	s.mux.HandleFunc("POST /v1/feedback", s.handleFeedback)
	s.mux.HandleFunc("GET /v1/devices/{device_id}", s.handleGetDevice)
	s.mux.HandleFunc("DELETE /v1/subjects/{subject_hash}", s.handleDeleteSubject)
	s.mux.HandleFunc("GET /.well-known/jwks.json", s.handleJWKS)
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /metrics", s.handleMetrics)
	return s
}

func (s *Server) handleProbeChallenge(w http.ResponseWriter, _ *http.Request) {
	ch, err := s.eng.IssueProbeChallenge()
	if err != nil {
		s.writeError(w, 500, model.ErrInvalidEnvelope, "failed to issue probe challenge")
		return
	}
	writeJSON(w, http.StatusOK, ch)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) Metrics() *Metrics { return s.metrics }

type evaluateReqJSON struct {
	Telemetry     string                      `json:"telemetry"`
	AppID         string                      `json:"app_id"`
	SubjectHash   string                      `json:"subject_hash,omitempty"`
	IPAddress     string                      `json:"ip_address,omitempty"`
	AttestVerdict *attestverdict.TrustVerdict `json:"attest_verdict,omitempty"`
}

func (s *Server) handleEvaluate(w http.ResponseWriter, r *http.Request) {
	var req evaluateReqJSON
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
		s.writeError(w, 400, model.ErrInvalidEnvelope, "invalid JSON request body")
		return
	}
	av := req.AttestVerdict
	if av == nil {
		if ctxV, ok := attestmw.VerdictFromContext(r.Context()); ok {
			av = ctxV
		}
	}
	v, err := s.eng.Evaluate(r.Context(), engine.EvaluateInput{
		TelemetryB64URL: req.Telemetry,
		AppID:           req.AppID,
		SubjectHash:     req.SubjectHash,
		Method:          r.Method,
		Path:            r.URL.Path,
		CorrelationID:   r.Header.Get("X-Attest-Correlation-Id"),
		AttestVerdict:   av,
	})
	if err != nil {
		s.handleEvalErr(w, err)
		return
	}
	s.metrics.recordEval(v)
	writeJSON(w, http.StatusOK, v)
}

type tokenReqJSON struct {
	Telemetry   string `json:"telemetry"`
	AppID       string `json:"app_id"`
	SubjectHash string `json:"subject_hash,omitempty"`
}

func (s *Server) handleMintToken(w http.ResponseWriter, r *http.Request) {
	var req tokenReqJSON
	if r.Body != nil && r.ContentLength != 0 {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req)
	}
	if req.Telemetry == "" {
		req.Telemetry = r.Header.Get("X-ODS-Telemetry")
	}
	if req.AppID == "" {
		req.AppID = r.Header.Get("X-ODS-App-Id")
	}
	var av *attestverdict.TrustVerdict
	if ctxV, ok := attestmw.VerdictFromContext(r.Context()); ok {
		av = ctxV
		if req.AppID == "" {
			req.AppID = ctxV.AppID
		}
	}
	v, err := s.eng.Evaluate(r.Context(), engine.EvaluateInput{
		TelemetryB64URL: req.Telemetry,
		AppID:           req.AppID,
		SubjectHash:     req.SubjectHash,
		Method:          r.Method,
		Path:            r.URL.Path,
		AttestVerdict:   av,
	})
	if err != nil {
		s.handleEvalErr(w, err)
		return
	}
	s.metrics.recordEval(v)
	tok, exp, err := s.eng.TokenSigner().Mint(v, time.Now().UTC())
	if err != nil {
		s.writeError(w, 500, model.ErrInvalidEnvelope, "token signing failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"signal_token": tok,
		"expires_at":   exp,
		"verdict":      v,
	})
}

type feedbackReqJSON struct {
	EvaluationID string                `json:"evaluation_id"`
	Outcome      model.FeedbackOutcome `json:"outcome"`
}

func (s *Server) handleFeedback(w http.ResponseWriter, r *http.Request) {
	var req feedbackReqJSON
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil || req.EvaluationID == "" {
		s.writeError(w, 400, model.ErrInvalidEnvelope, "invalid feedback request")
		return
	}
	res, err := s.eng.ApplyFeedback(r.Context(), req.EvaluationID, req.Outcome)
	if err != nil {
		s.handleEvalErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleGetDevice(w http.ResponseWriter, r *http.Request) {
	devID := r.PathValue("device_id")
	rec, err := s.eng.GetDevice(r.Context(), devID)
	if err != nil {
		s.handleEvalErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleDeleteSubject(w http.ResponseWriter, r *http.Request) {
	subj := r.PathValue("subject_hash")
	_ = s.eng.DeleteSubject(r.Context(), subj)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	jwks, err := s.eng.TokenSigner().JWKSJSON()
	if err != nil {
		s.writeError(w, 500, model.ErrInvalidEnvelope, "jwks serialization error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(jwks)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(s.metrics.RenderPrometheus()))
}

func (s *Server) handleEvalErr(w http.ResponseWriter, err error) {
	var evalErr *engine.EvalError
	if errors.As(err, &evalErr) {
		s.writeError(w, evalErr.HTTPStatus, evalErr.Code, evalErr.Message)
		return
	}
	s.writeError(w, 500, model.ErrInvalidEnvelope, "internal evaluation failure")
}

func (s *Server) writeError(w http.ResponseWriter, status int, code model.ErrorCode, msg string) {
	s.metrics.recordErr(code)
	w.Header().Set("X-ODS-Error", string(code))
	writeJSON(w, status, map[string]any{
		"error":   code,
		"message": msg,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Middleware chains directly behind AttestKit's httpmw.PolicyMiddleware:
// It strips spoofed X-ODS-Verdict-* headers, reads AttestKit's VerdictFromContext,
// evaluates X-ODS-Telemetry, blocks CRITICAL requests when enforced, and injects
// IntelligenceVerdict into request context and upstream headers.
func Middleware(eng *engine.Engine, defaultAppID string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Strip any client-injected verdict headers
		for k := range r.Header {
			if strings.HasPrefix(strings.ToLower(k), "x-ods-verdict-") {
				r.Header.Del(k)
			}
		}

		telemetry := r.Header.Get("X-ODS-Telemetry")
		if telemetry == "" {
			if eng.Policy().Defaults.MissingTelemetry == "allow_legacy" || eng.Policy().Defaults.Enforcement == "shadow" {
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Set("X-ODS-Error", string(model.ErrMissingTelemetry))
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":   model.ErrMissingTelemetry,
				"message": "X-ODS-Telemetry header required",
			})
			return
		}

		appID := defaultAppID
		var av *attestverdict.TrustVerdict
		if ctxV, ok := attestmw.VerdictFromContext(r.Context()); ok {
			av = ctxV
			if ctxV.AppID != "" {
				appID = ctxV.AppID
			}
		}
		if hdrApp := r.Header.Get("X-ODS-App-Id"); hdrApp != "" && appID == "" {
			appID = hdrApp
		}

		v, err := eng.Evaluate(r.Context(), engine.EvaluateInput{
			TelemetryB64URL: telemetry,
			AppID:           appID,
			SubjectHash:     r.Header.Get("X-ODS-Subject-Hash"),
			Method:          r.Method,
			Path:            r.URL.Path,
			AttestVerdict:   av,
		})
		if err != nil {
			if eng.Policy().Defaults.Enforcement == "shadow" {
				next.ServeHTTP(w, r)
				return
			}
			var evalErr *engine.EvalError
			if errors.As(err, &evalErr) {
				w.Header().Set("X-ODS-Error", string(evalErr.Code))
				writeJSON(w, evalErr.HTTPStatus, map[string]any{"error": evalErr.Code, "message": evalErr.Message})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "INTERNAL_ERROR"})
			return
		}

		if v.Enforced && v.ActionHint == model.ActionBlock {
			w.Header().Set("X-ODS-Error", string(model.ErrPolicyBlocked))
			writeJSON(w, http.StatusForbidden, v)
			return
		}

		r.Header.Set("X-ODS-Verdict-Device-Id", v.Device.DeviceID)
		r.Header.Set("X-ODS-Verdict-Score", strconv.Itoa(v.RiskScore))
		r.Header.Set("X-ODS-Verdict-Tier", string(v.RiskTier))
		r.Header.Set("X-ODS-Verdict-Action", string(v.ActionHint))

		next.ServeHTTP(w, r.WithContext(WithVerdict(r.Context(), v)))
	})
}
