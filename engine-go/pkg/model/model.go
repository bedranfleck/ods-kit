// Package model defines ODS-Kit's wire CBOR payload types, OpenAPI 3.1 verdict schemas,
// declarative YAML risk policy, and 128-bit Hardware SimHash matching.
package model

import (
	"crypto/sha256"
	"fmt"
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Integrity bitmask constants defined in spec/telemetry-wire-format.md §2.3.
const (
	FlagRootOrJailbreak             uint64 = 1 << 0
	FlagEmulatorOrSimulator         uint64 = 1 << 1
	FlagDebuggerAttached            uint64 = 1 << 2
	FlagFridaOrInstrumentation      uint64 = 1 << 3
	FlagInlineHookOrSyscallDiff     uint64 = 1 << 4
	FlagAppClonerOrVirtualContainer uint64 = 1 << 5
	FlagAppSignatureTampered        uint64 = 1 << 6
	FlagVpnActive                   uint64 = 1 << 7
	FlagProxyOrUserCaDetected       uint64 = 1 << 8
	FlagMockLocationDetected        uint64 = 1 << 9
	FlagAccessibilityGestureService uint64 = 1 << 10
	FlagBinaryTranslationDetected   uint64 = 1 << 11
)

// DecodeIntegrityThreats maps the wire bitmask & syscall consistency boolean to normative threat codes.
func DecodeIntegrityThreats(flags uint64, libcSyscallConsistent bool) []string {
	var out []string
	add := func(code string) {
		if !slices.Contains(out, code) {
			out = append(out, code)
		}
	}
	if flags&FlagRootOrJailbreak != 0 {
		add("ROOT_OR_JAILBREAK")
	}
	if flags&FlagEmulatorOrSimulator != 0 {
		add("EMULATOR_OR_SIMULATOR")
	}
	if flags&FlagDebuggerAttached != 0 {
		add("DEBUGGER_ATTACHED")
	}
	if flags&FlagFridaOrInstrumentation != 0 {
		add("FRIDA_OR_INSTRUMENTATION")
	}
	if flags&FlagInlineHookOrSyscallDiff != 0 || !libcSyscallConsistent {
		add("INLINE_HOOK_OR_SYSCALL_DIFF")
	}
	if flags&FlagAppClonerOrVirtualContainer != 0 {
		add("APP_CLONER_OR_VIRTUAL_CONTAINER")
	}
	if flags&FlagAppSignatureTampered != 0 {
		add("APP_SIGNATURE_TAMPERED")
	}
	if flags&FlagVpnActive != 0 {
		add("VPN_ACTIVE")
	}
	if flags&FlagProxyOrUserCaDetected != 0 {
		add("PROXY_OR_USER_CA_DETECTED")
	}
	if flags&FlagMockLocationDetected != 0 {
		add("MOCK_LOCATION_DETECTED")
	}
	if flags&FlagAccessibilityGestureService != 0 {
		add("ACCESSIBILITY_GESTURE_SERVICE_ACTIVE")
	}
	if flags&FlagBinaryTranslationDetected != 0 {
		add("BINARY_TRANSLATION_DETECTED")
	}
	if out == nil {
		out = []string{}
	}
	return out
}

// TelemetryPayload matches the RFC 8949 integer-keyed CBOR map in spec/telemetry-wire-format.md §2.
type TelemetryPayload struct {
	FrameNonce    []byte            `cbor:"1,keyasint"`
	Action        string            `cbor:"2,keyasint"`
	SDKVersion    string            `cbor:"3,keyasint"`
	OSType        string            `cbor:"4,keyasint"`
	OSVersion     string            `cbor:"5,keyasint"`
	Hardware      HardwareSignals   `cbor:"6,keyasint"`
	Anchors       AnchorSignals     `cbor:"7,keyasint"`
	Integrity     IntegritySignals  `cbor:"8,keyasint"`
	Behavioral    BehavioralSignals `cbor:"9,keyasint"`
	Context       ContextSignals    `cbor:"10,keyasint"`
	ProbeResponse    []byte            `cbor:"11,keyasint,omitempty"`
	ProbeChallengeID string            `cbor:"12,keyasint,omitempty"`
	ProbeNonce       string            `cbor:"13,keyasint,omitempty"`
}

type HardwareSignals struct {
	SimHash128        []byte `cbor:"1,keyasint"`
	DeviceModel       string `cbor:"2,keyasint"`
	CPUCores          uint32 `cbor:"3,keyasint"`
	RAMMBBucket       uint32 `cbor:"4,keyasint"`
	StorageGBBucket   uint32 `cbor:"5,keyasint"`
	ScreenWidth       uint32 `cbor:"6,keyasint"`
	ScreenHeight      uint32 `cbor:"7,keyasint"`
	RefreshHz         uint32 `cbor:"8,keyasint"`
	GPURenderer       string `cbor:"9,keyasint"`
	TimezoneOffsetMin int32  `cbor:"10,keyasint"`
	Locale            string `cbor:"11,keyasint"`
}

type AnchorSignals struct {
	KeychainOrBlockStoreID string `cbor:"1,keyasint"`
	DRMDeviceID            string `cbor:"2,keyasint"`
	VendorID               string `cbor:"3,keyasint"`
}

type IntegritySignals struct {
	Flags                 uint64 `cbor:"1,keyasint"`
	LibcSyscallConsistent bool   `cbor:"2,keyasint"`
}

type BehavioralSignals struct {
	TouchCount                 uint32    `cbor:"1,keyasint"`
	SwipeCount                 uint32    `cbor:"2,keyasint"`
	KeystrokeCount             uint32    `cbor:"3,keyasint"`
	VelocityP50                float64   `cbor:"4,keyasint"`
	VelocityP90                float64   `cbor:"5,keyasint"`
	JerkP90                    float64   `cbor:"6,keyasint"`
	JerkStd                    float64   `cbor:"7,keyasint"`
	ChordToArcMean             float64   `cbor:"8,keyasint"`
	ContactAreaStd             float64   `cbor:"9,keyasint"`
	TapDwellP50Ms              float64   `cbor:"10,keyasint"`
	TapDwellStdMs              float64   `cbor:"11,keyasint"`
	TouchIMUCorrelation        float64   `cbor:"12,keyasint"`
	IMUNoiseFloorRadS          float64   `cbor:"13,keyasint"`
	TremorEnergy8To12Hz        float64   `cbor:"14,keyasint"`
	KeyHoldP50Ms               float64   `cbor:"15,keyasint"`
	KeyFlightP50Ms             float64   `cbor:"16,keyasint"`
	KeyFlightStdMs             float64   `cbor:"17,keyasint"`
	BackspaceRatio             float64   `cbor:"18,keyasint"`
	PasteSensitiveCount        uint32    `cbor:"19,keyasint"`
	AutofillCount              uint32    `cbor:"20,keyasint"`
	ProgrammaticInjectionCount uint32    `cbor:"21,keyasint"`
	Embedding32                []float64 `cbor:"22,keyasint"`
}

type ContextSignals struct {
	VoiceCallActive   bool   `cbor:"1,keyasint"`
	ScreenCaptured    bool   `cbor:"2,keyasint"`
	AppSwitchCount60s uint32 `cbor:"3,keyasint"`
	SessionDurationMs uint64 `cbor:"4,keyasint"`
	HesitationMs      uint64 `cbor:"5,keyasint"`
}

// ComputeHardwareSimHash128 implements spec/telemetry-wire-format.md §3 identically to C++20.
func ComputeHardwareSimHash128(osType string, hw HardwareSignals) [16]byte {
	type token struct {
		k string
		v string
		w int32
	}
	var tokens []token
	if v := strings.ToLower(strings.TrimSpace(osType)); v != "" {
		tokens = append(tokens, token{"os", v, 3})
	}
	if v := strings.ToLower(strings.TrimSpace(hw.DeviceModel)); v != "" {
		tokens = append(tokens, token{"model", v, 4})
	}
	if hw.CPUCores > 0 {
		tokens = append(tokens, token{"cores", strconv.FormatUint(uint64(hw.CPUCores), 10), 2})
	}
	if hw.RAMMBBucket > 0 {
		tokens = append(tokens, token{"ram", strconv.FormatUint(uint64(hw.RAMMBBucket), 10), 2})
	}
	if hw.StorageGBBucket > 0 {
		tokens = append(tokens, token{"storage", strconv.FormatUint(uint64(hw.StorageGBBucket), 10), 2})
	}
	if hw.ScreenWidth > 0 && hw.ScreenHeight > 0 {
		scr := fmt.Sprintf("%dx%d@%d", hw.ScreenWidth, hw.ScreenHeight, hw.RefreshHz)
		tokens = append(tokens, token{"screen", scr, 3})
	}
	if v := strings.ToLower(strings.TrimSpace(hw.GPURenderer)); v != "" {
		tokens = append(tokens, token{"gpu", v, 3})
	}
	tokens = append(tokens, token{"tz", strconv.FormatInt(int64(hw.TimezoneOffsetMin), 10), 1})
	if v := strings.ToLower(strings.TrimSpace(hw.Locale)); v != "" {
		tokens = append(tokens, token{"locale", v, 1})
	}

	var acc [128]int32
	for _, tk := range tokens {
		digest := sha256.Sum256([]byte("odskit-lsh-v1:" + tk.k + "=" + tk.v))
		for i := range 128 {
			byteIdx := i / 8
			bitMask := byte(1 << (7 - (i % 8)))
			if digest[byteIdx]&bitMask != 0 {
				acc[i] += tk.w
			} else {
				acc[i] -= tk.w
			}
		}
	}

	var out [16]byte
	for i := range 128 {
		if acc[i] > 0 {
			out[i/8] |= byte(1 << (7 - (i % 8)))
		}
	}
	return out
}

// HammingDistance128 computes the bit-level Hamming distance [0..128] between two SimHashes.
func HammingDistance128(a, b [16]byte) int {
	dist := 0
	for i := range 16 {
		dist += bits.OnesCount8(a[i] ^ b[i])
	}
	return dist
}

type RiskTier string

const (
	RiskLow      RiskTier = "LOW"
	RiskMedium   RiskTier = "MEDIUM"
	RiskHigh     RiskTier = "HIGH"
	RiskCritical RiskTier = "CRITICAL"
)

type ActionHint string

const (
	ActionAllow             ActionHint = "ALLOW"
	ActionStepUpAuth        ActionHint = "STEP_UP_AUTH"
	ActionStepUpScamWarning ActionHint = "STEP_UP_SCAM_WARNING"
	ActionReview            ActionHint = "REVIEW"
	ActionBlock             ActionHint = "BLOCK"
)

type MatchMethod string

const (
	MatchAttestedKeyID    MatchMethod = "ATTESTED_KEY_ID"
	MatchPersistentAnchor MatchMethod = "PERSISTENT_ANCHOR"
	MatchFuzzyHardwareLSH MatchMethod = "FUZZY_HARDWARE_LSH"
	MatchNewDevice        MatchMethod = "NEW_DEVICE"
)

type DeviceReputation string

const (
	ReputationTrusted     DeviceReputation = "TRUSTED"
	ReputationNeutral     DeviceReputation = "NEUTRAL"
	ReputationSuspicious  DeviceReputation = "SUSPICIOUS"
	ReputationBlocklisted DeviceReputation = "BLOCKLISTED"
)

type ProfileMaturity string

const (
	MaturityAnonymous ProfileMaturity = "ANONYMOUS"
	MaturityLearning  ProfileMaturity = "LEARNING"
	MaturityEnrolled  ProfileMaturity = "ENROLLED"
)

type ErrorCode string

const (
	ErrMissingTelemetry   ErrorCode = "MISSING_TELEMETRY"
	ErrInvalidEnvelope    ErrorCode = "INVALID_ENVELOPE"
	ErrAADBindingMismatch ErrorCode = "AAD_BINDING_MISMATCH"
	ErrTelemetryExpired   ErrorCode = "TELEMETRY_EXPIRED"
	ErrTelemetryReplayed  ErrorCode = "TELEMETRY_REPLAYED"
	ErrPolicyBlocked      ErrorCode = "POLICY_BLOCKED"
	ErrNotFound           ErrorCode = "NOT_FOUND"
	ErrRateLimited        ErrorCode = "RATE_LIMITED"
)

type FeedbackOutcome string

const (
	OutcomeStepUpPassed        FeedbackOutcome = "STEP_UP_PASSED"
	OutcomeLegitimateConfirmed FeedbackOutcome = "LEGITIMATE_CONFIRMED"
	OutcomeConfirmedATO        FeedbackOutcome = "CONFIRMED_ATO"
	OutcomeConfirmedAPPScam    FeedbackOutcome = "CONFIRMED_APP_SCAM"
	OutcomePromoAbuseBan       FeedbackOutcome = "PROMO_ABUSE_BAN"
	OutcomeBotConfirmed        FeedbackOutcome = "BOT_CONFIRMED"
)

type AttestationSummary struct {
	Tier            string `json:"tier,omitempty"`
	Provider        string `json:"provider,omitempty"`
	KeyID           string `json:"key_id,omitempty"`
	HardwareBacked  bool   `json:"hardware_backed"`
	DeviceIntegrity string `json:"device_integrity,omitempty"`
}

type DeviceSummary struct {
	DeviceID            string           `json:"device_id"`
	MatchMethod         MatchMethod      `json:"match_method"`
	MatchConfidence     float64          `json:"match_confidence"`
	Reputation          DeviceReputation `json:"reputation"`
	OSType              string           `json:"os_type,omitempty"`
	DeviceModel         string           `json:"device_model,omitempty"`
	ReinstallCount30d   int              `json:"reinstall_count_30d"`
	DistinctSubjects24h int              `json:"distinct_subjects_24h"`
	DistinctSubjects7d  int              `json:"distinct_subjects_7d"`
	RuntimeThreats      []string         `json:"runtime_threats"`
}

type BehavioralVerdict struct {
	HumanPhysicalityScore   float64         `json:"human_physicality_score"`
	TouchIMUCorrelation     float64         `json:"touch_imu_correlation"`
	BotOrRATProbability     float64         `json:"bot_or_rat_probability"`
	SubjectFamiliarityScore float64         `json:"subject_familiarity_score"`
	ProfileMaturity         ProfileMaturity `json:"profile_maturity"`
	ScamCoercionScore       float64         `json:"scam_coercion_score"`
}

// IntelligenceVerdict matches spec/schemas/intelligence-verdict.schema.json.
type IntelligenceVerdict struct {
	EvaluationID  string              `json:"evaluation_id"`
	Action        string              `json:"action"`
	Enforced      bool                `json:"enforced"`
	RiskScore     int                 `json:"risk_score"`
	RiskTier      RiskTier            `json:"risk_tier"`
	ActionHint    ActionHint          `json:"action_hint"`
	ReasonCodes   []string            `json:"reason_codes"`
	Attestation   *AttestationSummary `json:"attestation,omitempty"`
	Device        DeviceSummary       `json:"device"`
	Behavioral    BehavioralVerdict   `json:"behavioral"`
	CorrelationID string              `json:"correlation_id,omitempty"`
	EvaluatedAt   time.Time           `json:"evaluated_at"`
}

func (v *IntelligenceVerdict) AddReason(code string) {
	if code == "" {
		return
	}
	if !slices.Contains(v.ReasonCodes, code) {
		v.ReasonCodes = append(v.ReasonCodes, code)
	}
}

type DeviceRecord struct {
	DeviceID            string           `json:"device_id"`
	Reputation          DeviceReputation `json:"reputation"`
	OSType              string           `json:"os_type,omitempty"`
	DeviceModel         string           `json:"device_model,omitempty"`
	SimHashHex          string           `json:"simhash_hex,omitempty"`
	LinkedKeyIDs        []string         `json:"linked_key_ids"`
	ReinstallCount30d   int              `json:"reinstall_count_30d"`
	DistinctSubjects24h int              `json:"distinct_subjects_24h"`
	DistinctSubjects7d  int              `json:"distinct_subjects_7d"`
	FirstSeenAt         time.Time        `json:"first_seen_at"`
	LastSeenAt          time.Time        `json:"last_seen_at"`
}

// Policy defines declarative risk & enforcement thresholds (spec/schemas/risk-policy.schema.json).
type Policy struct {
	Version  int            `yaml:"version" json:"version"`
	Defaults PolicyDefaults `yaml:"defaults" json:"defaults"`
	Actions  []ActionPolicy `yaml:"actions" json:"actions"`
}

type PolicyDefaults struct {
	Enforcement              string `yaml:"enforcement" json:"enforcement"`                             // "shadow" | "enforce"
	MissingTelemetry         string `yaml:"missing_telemetry" json:"missing_telemetry"`                 // "allow_legacy" | "reject"
	RequireAttestBinding     bool   `yaml:"require_attest_binding" json:"require_attest_binding"`
	MaxTelemetryAgeSeconds   int    `yaml:"max_telemetry_age_seconds" json:"max_telemetry_age_seconds"` // default 120
	LSHMaxHammingDistance    int    `yaml:"lsh_max_hamming_distance" json:"lsh_max_hamming_distance"`   // default 14
	MultiAccount24hThreshold int    `yaml:"multi_account_24h_threshold" json:"multi_account_24h_threshold"`
	Reinstall30dThreshold    int    `yaml:"reinstall_30d_threshold" json:"reinstall_30d_threshold"`
}

type ActionPolicy struct {
	Name                 string  `yaml:"name" json:"name"`
	Method               string  `yaml:"method,omitempty" json:"method,omitempty"`
	PathPrefix           string  `yaml:"path_prefix,omitempty" json:"path_prefix,omitempty"`
	Enforcement          string  `yaml:"enforcement,omitempty" json:"enforcement,omitempty"`
	RequireAttestBinding *bool   `yaml:"require_attest_binding,omitempty" json:"require_attest_binding,omitempty"`
	StepUpAtScore        int     `yaml:"step_up_at_score" json:"step_up_at_score"`
	ScamWarningThreshold float64 `yaml:"scam_warning_threshold,omitempty" json:"scam_warning_threshold,omitempty"`
	BlockAtScore         int     `yaml:"block_at_score" json:"block_at_score"`
}

func DefaultPolicy() *Policy {
	return &Policy{
		Version: 1,
		Defaults: PolicyDefaults{
			Enforcement:              "enforce",
			MissingTelemetry:         "reject",
			RequireAttestBinding:     false,
			MaxTelemetryAgeSeconds:   120,
			LSHMaxHammingDistance:    14,
			MultiAccount24hThreshold: 3,
			Reinstall30dThreshold:    3,
		},
		Actions: []ActionPolicy{
			{
				Name:                 "default",
				StepUpAtScore:        45,
				ScamWarningThreshold: 0.65,
				BlockAtScore:         80,
			},
		},
	}
}

func ParsePolicyYAML(data []byte) (*Policy, error) {
	p := DefaultPolicy()
	p.Actions = nil
	if err := yaml.Unmarshal(data, p); err != nil {
		return nil, fmt.Errorf("parse policy yaml: %w", err)
	}
	if p.Version != 1 {
		return nil, fmt.Errorf("unsupported policy version %d", p.Version)
	}
	if p.Defaults.MaxTelemetryAgeSeconds <= 0 {
		p.Defaults.MaxTelemetryAgeSeconds = 120
	}
	if p.Defaults.LSHMaxHammingDistance <= 0 {
		p.Defaults.LSHMaxHammingDistance = 14
	}
	if p.Defaults.MultiAccount24hThreshold <= 1 {
		p.Defaults.MultiAccount24hThreshold = 3
	}
	if p.Defaults.Reinstall30dThreshold <= 1 {
		p.Defaults.Reinstall30dThreshold = 3
	}
	for _, a := range p.Actions {
		if a.Name == "" || a.BlockAtScore <= 0 || a.StepUpAtScore <= 0 || a.StepUpAtScore > a.BlockAtScore {
			return nil, fmt.Errorf("invalid action policy thresholds for %q", a.Name)
		}
	}
	return p, nil
}

func (p *Policy) MatchAction(actionName, method, path string) ActionPolicy {
	for _, a := range p.Actions {
		if actionName != "" && a.Name == actionName {
			return p.fillDefaults(a)
		}
	}
	for _, a := range p.Actions {
		if a.PathPrefix != "" && strings.HasPrefix(path, a.PathPrefix) {
			if a.Method == "" || strings.EqualFold(a.Method, method) {
				return p.fillDefaults(a)
			}
		}
	}
	return p.fillDefaults(ActionPolicy{
		Name:                 actionName,
		StepUpAtScore:        45,
		ScamWarningThreshold: 0.65,
		BlockAtScore:         80,
	})
}

func (p *Policy) fillDefaults(a ActionPolicy) ActionPolicy {
	if a.Enforcement == "" {
		a.Enforcement = p.Defaults.Enforcement
	}
	if a.ScamWarningThreshold <= 0 {
		a.ScamWarningThreshold = 0.65
	}
	if a.RequireAttestBinding == nil {
		v := p.Defaults.RequireAttestBinding
		a.RequireAttestBinding = &v
	}
	return a
}
