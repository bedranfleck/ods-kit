// Package engine orchestrates HPKE telemetry unsealing, AttestKit TrustVerdict fusion,
// 3-tier Device Identity Graph resolution, multi-account velocity, behavioral biometrics,
// APP scam coercion scoring, and feedback-gated profile updates.
package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"time"

	attestverdict "github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"

	"github.com/bedranfleck/ods-kit/engine-go/pkg/behavioral"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/envelope"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/model"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/probe"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/store"
)

type EvalError struct {
	HTTPStatus int
	Code       model.ErrorCode
	Message    string
}

func (e *EvalError) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

type Config struct {
	Keys        *envelope.KeyRing
	TokenSigner *envelope.TokenSigner
	Probes      *probe.Manager
	Store       store.Store
	Policy      *model.Policy
	Now         func() time.Time
}

type Engine struct {
	cfg Config
}

func New(cfg Config) (*Engine, error) {
	if cfg.Keys == nil {
		return nil, errors.New("engine requires envelope.KeyRing")
	}
	if cfg.Store == nil {
		cfg.Store = store.NewMemoryStore()
	}
	if cfg.Policy == nil {
		cfg.Policy = model.DefaultPolicy()
	}
	if cfg.TokenSigner == nil {
		ts, err := envelope.NewTokenSigner("ods-es256-1", 2*time.Minute)
		if err != nil {
			return nil, err
		}
		cfg.TokenSigner = ts
	}
	if cfg.Probes == nil {
		pm, err := probe.NewManager(nil, 2*time.Minute)
		if err != nil {
			return nil, err
		}
		cfg.Probes = pm
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Engine{cfg: cfg}, nil
}

func (e *Engine) TokenSigner() *envelope.TokenSigner { return e.cfg.TokenSigner }
func (e *Engine) Policy() *model.Policy               { return e.cfg.Policy }
func (e *Engine) IssueProbeChallenge() (*probe.IssuedChallenge, error) {
	return e.cfg.Probes.Issue(e.cfg.Now().UTC())
}

type EvaluateInput struct {
	TelemetryB64URL string
	AppID           string
	SubjectHash     string
	Method          string
	Path            string
	CorrelationID   string
	AttestVerdict   *attestverdict.TrustVerdict
}

func (e *Engine) Evaluate(ctx context.Context, in EvaluateInput) (*model.IntelligenceVerdict, error) {
	now := e.cfg.Now().UTC()
	if in.TelemetryB64URL == "" {
		return nil, &EvalError{HTTPStatus: 400, Code: model.ErrMissingTelemetry, Message: "missing sealed telemetry frame"}
	}
	if in.AppID == "" {
		return nil, &EvalError{HTTPStatus: 400, Code: model.ErrInvalidEnvelope, Message: "app_id is required"}
	}

	attestProvider := ""
	attestKeyID := ""
	if in.AttestVerdict != nil {
		attestProvider = string(in.AttestVerdict.Provider)
		attestKeyID = in.AttestVerdict.KeyID
	}

	frame, err := e.cfg.Keys.Unseal(in.TelemetryB64URL, in.AppID, attestProvider, attestKeyID)
	if err != nil {
		if errors.Is(err, envelope.ErrAEADAuthFailed) {
			return nil, &EvalError{
				HTTPStatus: 401,
				Code:       model.ErrAADBindingMismatch,
				Message:    "HPKE authentication failed or AttestKit key_id AAD binding mismatch",
			}
		}
		return nil, &EvalError{HTTPStatus: 400, Code: model.ErrInvalidEnvelope, Message: err.Error()}
	}

	// 1. Freshness window validation
	maxAgeMs := int64(e.cfg.Policy.Defaults.MaxTelemetryAgeSeconds) * 1000
	deltaMs := now.UnixMilli() - int64(frame.TimestampMs)
	if deltaMs > maxAgeMs || deltaMs < -30_000 {
		return nil, &EvalError{
			HTTPStatus: 401,
			Code:       model.ErrTelemetryExpired,
			Message:    "telemetry timestamp outside freshness window",
		}
	}

	// 2. Single-use frame_nonce replay check
	nonceHex := hex.EncodeToString(frame.Payload.FrameNonce)
	ok, err := e.cfg.Store.SpendFrameNonce(ctx, nonceHex, time.Duration(maxAgeMs)*time.Millisecond+time.Minute, now)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, &EvalError{
			HTTPStatus: 409,
			Code:       model.ErrTelemetryReplayed,
			Message:    "telemetry frame_nonce has already been spent",
		}
	}

	actPolicy := e.cfg.Policy.MatchAction(frame.Payload.Action, in.Method, in.Path)
	if actPolicy.RequireAttestBinding != nil && *actPolicy.RequireAttestBinding && in.AttestVerdict == nil {
		return nil, &EvalError{
			HTTPStatus: 401,
			Code:       model.ErrAADBindingMismatch,
			Message:    "route policy requires verified AttestKit TrustVerdict binding",
		}
	}

	// 3. Compute canonical 128-bit Hardware SimHash (verify or compute server-side)
	simHash := model.ComputeHardwareSimHash128(frame.Payload.OSType, frame.Payload.Hardware)

	// Only trust AttestKeyID for Tier 1 exact device lookup if AttestKit verdict is not INVALID
	trustedKeyID := ""
	if in.AttestVerdict != nil && in.AttestVerdict.Tier != attestverdict.TierInvalid {
		trustedKeyID = in.AttestVerdict.KeyID
	}

	resolved, err := e.cfg.Store.ResolveAndUpsertDevice(ctx, store.ResolveInput{
		AppID:          in.AppID,
		OSType:         frame.Payload.OSType,
		DeviceModel:    frame.Payload.Hardware.DeviceModel,
		AttestProvider: attestProvider,
		AttestKeyID:    trustedKeyID,
		Anchors:        frame.Payload.Anchors,
		SimHash:        simHash,
		SubjectHash:    in.SubjectHash,
		MaxHammingDist: e.cfg.Policy.Defaults.LSHMaxHammingDistance,
		Now:            now,
	})
	if err != nil {
		return nil, err
	}

	// 4. Behavioral Biometrics: Population GBDT + APP Scam + Longitudinal 128-d Subject Profile
	popScore := behavioral.ScorePopulation(frame.Payload.Behavioral, frame.Payload.Context)
	vec128, validVec := behavioral.ProjectTo128D(frame.Payload.Behavioral.Embedding32)

	var profile *behavioral.SubjectProfile
	if in.SubjectHash != "" {
		profile, err = e.cfg.Store.GetSubjectProfile(ctx, in.SubjectHash)
		if err != nil {
			return nil, err
		}
	}
	famScore, maturity, famAnomaly := behavioral.EvaluateFamiliarity(profile, vec128, validVec)

	// 5. Fuse AttestKit TrustVerdict + Runtime Integrity + Device Graph Velocity + Behavioral Signals
	var evalIDBytes [10]byte
	_, _ = rand.Read(evalIDBytes[:])
	verdictOut := &model.IntelligenceVerdict{
		EvaluationID:  "evl_" + hex.EncodeToString(evalIDBytes[:]),
		Action:        frame.Payload.Action,
		Enforced:      actPolicy.Enforcement != "shadow",
		ReasonCodes:   []string{},
		CorrelationID: in.CorrelationID,
		EvaluatedAt:   now,
	}

	riskPoints := 0.0

	// A. AttestKit hardware verdict contribution
	if in.AttestVerdict != nil {
		verdictOut.Attestation = &model.AttestationSummary{
			Tier:            string(in.AttestVerdict.Tier),
			Provider:        string(in.AttestVerdict.Provider),
			KeyID:           in.AttestVerdict.KeyID,
			HardwareBacked:  in.AttestVerdict.HardwareBacked,
			DeviceIntegrity: string(in.AttestVerdict.DeviceIntegrity),
		}
		switch in.AttestVerdict.Tier {
		case attestverdict.TierInvalid:
			riskPoints += 85
			verdictOut.AddReason("ATTESTATION_INVALID")
		case attestverdict.TierSuspicious:
			riskPoints += 50
			verdictOut.AddReason("ATTESTATION_SUSPICIOUS")
		case attestverdict.TierDegraded:
			riskPoints += 20
			verdictOut.AddReason("ATTESTATION_DEGRADED")
		}
		if in.AttestVerdict.DeviceIntegrity == attestverdict.DeviceIntegrityVirtual {
			riskPoints += 45
			verdictOut.AddReason("ATTESTED_VIRTUAL_DEVICE")
		}
	}

	// B. Runtime Integrity Probes
	threats := model.DecodeIntegrityThreats(frame.Payload.Integrity.Flags, frame.Payload.Integrity.LibcSyscallConsistent)
	for _, th := range threats {
		verdictOut.AddReason(th)
		switch th {
		case "FRIDA_OR_INSTRUMENTATION", "INLINE_HOOK_OR_SYSCALL_DIFF", "APP_SIGNATURE_TAMPERED":
			riskPoints += 55
		case "ROOT_OR_JAILBREAK", "EMULATOR_OR_SIMULATOR", "BINARY_TRANSLATION_DETECTED", "APP_CLONER_OR_VIRTUAL_CONTAINER":
			riskPoints += 40
		case "ACCESSIBILITY_GESTURE_SERVICE_ACTIVE", "MOCK_LOCATION_DETECTED", "DEBUGGER_ATTACHED":
			riskPoints += 30
		case "VPN_ACTIVE", "PROXY_OR_USER_CA_DETECTED":
			riskPoints += 10
		}
	}

	// B2. Optional Server-Issued Dynamic Probe Challenge Verification
	if frame.Payload.ProbeChallengeID != "" || len(frame.Payload.ProbeResponse) > 0 {
		err := e.cfg.Probes.Verify(
			frame.Payload.ProbeChallengeID,
			frame.Payload.ProbeNonce,
			frame.Payload.ProbeResponse,
			frame.Payload.Integrity.Flags,
			frame.Payload.Integrity.LibcSyscallConsistent,
			simHash,
			now,
		)
		if err != nil {
			riskPoints += 65
			verdictOut.AddReason("DYNAMIC_PROBE_INVALID")
		} else {
			riskPoints -= 5
		}
	}

	// C. Device Reputation & Multi-Accounting / Promo-Abuse Velocity
	switch resolved.Record.Reputation {
	case model.ReputationBlocklisted:
		riskPoints += 95
		verdictOut.AddReason("DEVICE_REPUTATION_BLOCKLISTED")
	case model.ReputationSuspicious:
		riskPoints += 45
		verdictOut.AddReason("DEVICE_REPUTATION_SUSPICIOUS")
	case model.ReputationTrusted:
		riskPoints -= 8
	}

	if resolved.Record.DistinctSubjects24h >= e.cfg.Policy.Defaults.MultiAccount24hThreshold {
		riskPoints += 45
		verdictOut.AddReason("MULTI_ACCOUNT_VELOCITY_24H")
	}
	if resolved.Record.ReinstallCount30d >= e.cfg.Policy.Defaults.Reinstall30dThreshold {
		riskPoints += 35
		verdictOut.AddReason("EXCESSIVE_APP_REINSTALLS_30D")
	}

	// D. Behavioral Bot/RAT, Personal Familiarity Anomaly (ATO), and APP Scam Coercion
	for _, rc := range popScore.ReasonCodes {
		verdictOut.AddReason(rc)
	}
	if popScore.BotOrRATProbability >= 0.65 {
		riskPoints += 55 * popScore.BotOrRATProbability
		verdictOut.AddReason("BEHAVIORAL_BOT_OR_RAT_HIGH")
	}
	if famAnomaly {
		riskPoints += 42
		verdictOut.AddReason("SUBJECT_BIOMETRIC_FAMILIARITY_MISMATCH")
	}
	if popScore.ScamCoercionScore >= actPolicy.ScamWarningThreshold {
		riskPoints = math.Max(riskPoints, float64(actPolicy.StepUpAtScore)+15.0)
		verdictOut.AddReason("APP_SCAM_COERCION_RISK_HIGH")
	}

	finalScore := int(math.Round(math.Max(0, math.Min(100, riskPoints))))
	verdictOut.RiskScore = finalScore
	verdictOut.RiskTier = classifyTier(finalScore, actPolicy)
	verdictOut.ActionHint = decideActionHint(finalScore, popScore.ScamCoercionScore, actPolicy)

	verdictOut.Device = model.DeviceSummary{
		DeviceID:            resolved.Record.DeviceID,
		MatchMethod:         resolved.MatchMethod,
		MatchConfidence:     math.Round(resolved.Confidence*1000) / 1000,
		Reputation:          resolved.Record.Reputation,
		OSType:              resolved.Record.OSType,
		DeviceModel:         resolved.Record.DeviceModel,
		ReinstallCount30d:   resolved.Record.ReinstallCount30d,
		DistinctSubjects24h: resolved.Record.DistinctSubjects24h,
		DistinctSubjects7d:  resolved.Record.DistinctSubjects7d,
		RuntimeThreats:      threats,
	}
	verdictOut.Behavioral = model.BehavioralVerdict{
		HumanPhysicalityScore:   popScore.HumanPhysicalityScore,
		TouchIMUCorrelation:     math.Round(frame.Payload.Behavioral.TouchIMUCorrelation*1000) / 1000,
		BotOrRATProbability:     popScore.BotOrRATProbability,
		SubjectFamiliarityScore: famScore,
		ProfileMaturity:         maturity,
		ScamCoercionScore:       popScore.ScamCoercionScore,
	}

	// Auto-enroll / update EMA posture centroid ONLY on clean, low-risk sessions (prevents poisoning)
	attestedClean := in.AttestVerdict == nil || in.AttestVerdict.Tier == attestverdict.TierVerified
	if profile != nil && validVec && finalScore < 25 && attestedClean && len(threats) == 0 {
		if behavioral.UpdateProfileVerified(profile, vec128, true) {
			_ = e.cfg.Store.SaveSubjectProfile(ctx, profile)
		}
	}

	_ = e.cfg.Store.SaveEvaluation(ctx, store.StoredEvaluation{
		Verdict:        *verdictOut,
		SubjectHash:    in.SubjectHash,
		Embedding128:   vec128,
		HasValidVector: validVec,
	})

	return verdictOut, nil
}

type FeedbackResult struct {
	EvaluationID     string                 `json:"evaluation_id"`
	ProfileUpdated   bool                   `json:"profile_updated"`
	DeviceReputation model.DeviceReputation `json:"device_reputation"`
}

// ApplyFeedback updates device graph reputation and gates longitudinal behavioral EMA learning.
func (e *Engine) ApplyFeedback(ctx context.Context, evaluationID string, outcome model.FeedbackOutcome) (*FeedbackResult, error) {
	ev, err := e.cfg.Store.GetEvaluation(ctx, evaluationID)
	if err != nil {
		return nil, &EvalError{HTTPStatus: 404, Code: model.ErrNotFound, Message: "evaluation_id not found"}
	}

	devID := ev.Verdict.Device.DeviceID
	newRep := ev.Verdict.Device.Reputation
	profileUpdated := false

	switch outcome {
	case model.OutcomeStepUpPassed, model.OutcomeLegitimateConfirmed:
		if newRep == model.ReputationNeutral {
			newRep = model.ReputationTrusted
			_ = e.cfg.Store.UpdateDeviceReputation(ctx, devID, newRep)
		}
		if ev.SubjectHash != "" && ev.HasValidVector && !ev.FeedbackApplied {
			prof, err := e.cfg.Store.GetSubjectProfile(ctx, ev.SubjectHash)
			if err == nil && behavioral.UpdateProfileVerified(prof, ev.Embedding128, true) {
				_ = e.cfg.Store.SaveSubjectProfile(ctx, prof)
				profileUpdated = true
			}
		}
	case model.OutcomeConfirmedATO, model.OutcomePromoAbuseBan, model.OutcomeBotConfirmed:
		newRep = model.ReputationBlocklisted
		_ = e.cfg.Store.UpdateDeviceReputation(ctx, devID, newRep)
	case model.OutcomeConfirmedAPPScam:
		// Victim's genuine device in APP scam shouldn't be permanently blocklisted, mark suspicious for cooling-off
		if newRep != model.ReputationBlocklisted {
			newRep = model.ReputationSuspicious
			_ = e.cfg.Store.UpdateDeviceReputation(ctx, devID, newRep)
		}
	default:
		return nil, &EvalError{HTTPStatus: 400, Code: model.ErrInvalidEnvelope, Message: "unsupported feedback outcome"}
	}

	ev.FeedbackApplied = true
	_ = e.cfg.Store.SaveEvaluation(ctx, *ev)

	return &FeedbackResult{
		EvaluationID:     evaluationID,
		ProfileUpdated:   profileUpdated,
		DeviceReputation: newRep,
	}, nil
}

func (e *Engine) GetDevice(ctx context.Context, deviceID string) (*model.DeviceRecord, error) {
	rec, err := e.cfg.Store.GetDevice(ctx, deviceID, e.cfg.Now().UTC())
	if err != nil {
		return nil, &EvalError{HTTPStatus: 404, Code: model.ErrNotFound, Message: "device not found"}
	}
	return rec, nil
}

func (e *Engine) DeleteSubject(ctx context.Context, subjectHash string) error {
	return e.cfg.Store.DeleteSubjectProfile(ctx, subjectHash)
}

func classifyTier(score int, p model.ActionPolicy) model.RiskTier {
	switch {
	case score >= p.BlockAtScore:
		return model.RiskCritical
	case score >= (p.StepUpAtScore+p.BlockAtScore)/2:
		return model.RiskHigh
	case score >= p.StepUpAtScore:
		return model.RiskMedium
	default:
		return model.RiskLow
	}
}

func decideActionHint(score int, scamScore float64, p model.ActionPolicy) model.ActionHint {
	if score >= p.BlockAtScore {
		return model.ActionBlock
	}
	if scamScore >= p.ScamWarningThreshold {
		return model.ActionStepUpScamWarning
	}
	if score >= p.StepUpAtScore {
		return model.ActionStepUpAuth
	}
	return model.ActionAllow
}
