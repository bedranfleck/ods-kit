// Package behavioral implements pure-Go Gradient-Boosted Decision Tree (GBDT)
// physicality & bot/RAT scoring, APP social-engineering scam coercion scoring,
// and 128-d multi-posture longitudinal behavioral profile matching.
package behavioral

import (
	"math"

	"github.com/bedranfleck/ods-kit/engine-go/pkg/model"
)

const MaxPostureCentroids = 3

// SubjectProfile holds up to K=3 128-d L2-normalized behavioral posture centroids
// (e.g., one-handed thumb, two-handed seated, tabletop) updated exclusively on verified sessions.
type SubjectProfile struct {
	SubjectHash       string        `json:"subject_hash"`
	VerifiedSessions  int           `json:"verified_sessions"`
	PostureCentroids  [][128]float64 `json:"posture_centroids"`
}

type PopulationScore struct {
	HumanPhysicalityScore float64
	BotOrRATProbability   float64
	ScamCoercionScore     float64
	ReasonCodes           []string
}

func sigmoid(x float64) float64 {
	return 1.0 / (1.0 + math.Exp(-x))
}

func clamp01(x float64) float64 {
	if x < 0.0 {
		return 0.0
	}
	if x > 1.0 {
		return 1.0
	}
	return x
}

// ScorePopulation evaluates an ensemble of biomechanical decision trees & APP scam coercion rules.
func ScorePopulation(b model.BehavioralSignals, ctx model.ContextSignals) PopulationScore {
	var reasons []string

	// --- 1. Population Bot / Emulator / Accessibility-RAT GBDT Log-Odds Ensemble ---
	// Base prior log-odds (-2.2 -> ~10% prior before evidence)
	botLogit := -2.20

	hasInteraction := b.TouchCount > 0 || b.KeystrokeCount > 0

	if b.TouchCount >= 3 {
		// Tree 1: Touch-to-Gyroscope Physical Impulse Correlation
		switch {
		case b.TouchIMUCorrelation >= 0.45:
			botLogit -= 1.65 // Strong physical momentum transfer on handheld device
		case b.TouchIMUCorrelation <= 0.03 && b.IMUNoiseFloorRadS == 0.0:
			botLogit += 2.60 // Classic unspoofed emulator / cloud farm with dead IMU
			reasons = append(reasons, "DEAD_IMU_DURING_TOUCH")
		case b.TouchIMUCorrelation <= 0.05:
			botLogit += 1.75 // Software touch injection (ADB / Accessibility RAT / Script)
			reasons = append(reasons, "ZERO_TOUCH_IMU_IMPULSE_CORRELATION")
		}

		// Tree 2: Contact Ellipse Area Variance
		if b.ContactAreaStd < 0.05 {
			botLogit += 1.40
			reasons = append(reasons, "SYNTHETIC_CONSTANT_TOUCH_AREA")
		} else if b.ContactAreaStd > 0.8 {
			botLogit -= 0.55
		}
	}

	if b.SwipeCount >= 1 {
		// Tree 3: Path Curvature (Chord-to-Arc Straightness) & Jerk Dynamics
		if b.ChordToArcMean >= 0.999 && b.JerkStd < 100.0 {
			botLogit += 1.85
			reasons = append(reasons, "LINEAR_SYNTHETIC_SWIPE_TRAJECTORY")
		} else if b.ChordToArcMean < 0.985 && b.TremorEnergy8To12Hz >= 0.12 {
			botLogit -= 0.85 // Physiological micro-tremor & natural thumb arc
		}
	}

	// Tree 4: Programmatic Text Injection & Keystroke Cadence
	if b.ProgrammaticInjectionCount > 0 {
		botLogit += 2.10
		reasons = append(reasons, "PROGRAMMATIC_INPUT_INJECTION")
	} else if b.KeystrokeCount >= 4 {
		if b.KeyFlightStdMs < 1.5 && b.AutofillCount == 0 {
			botLogit += 1.50
			reasons = append(reasons, "ROBOTIC_KEYSTROKE_CADENCE")
		} else if b.KeyFlightStdMs >= 8.0 && b.KeyHoldP50Ms >= 35.0 {
			botLogit -= 0.65
		}
	}

	botProb := sigmoid(botLogit)
	physicality := 0.5
	if hasInteraction {
		physicality = clamp01(1.0 - botProb)
	}

	// --- 2. APP Scam & Social Engineering Coercion Model ---
	scamLogit := -2.80
	if ctx.VoiceCallActive {
		scamLogit += 1.85
		reasons = append(reasons, "ACTIVE_CALL_DURING_SENSITIVE_ACTION")
	}
	if ctx.ScreenCaptured {
		scamLogit += 2.10
		reasons = append(reasons, "SCREEN_CAPTURE_OR_REMOTE_VIEW_ACTIVE")
	}
	if b.PasteSensitiveCount > 0 {
		scamLogit += 1.35
		reasons = append(reasons, "CLIPBOARD_PASTE_INTO_SENSITIVE_FIELD")
	}
	if ctx.AppSwitchCount60s >= 2 {
		scamLogit += 1.25
		reasons = append(reasons, "RAPID_APP_SWITCH_COERCION_PATTERN")
	}
	if ctx.VoiceCallActive && (b.PasteSensitiveCount > 0 || ctx.AppSwitchCount60s >= 2) && ctx.HesitationMs >= 2500 {
		scamLogit += 0.90 // Classic victim being coached over phone + WhatsApp/Telegram
	}

	scamScore := clamp01(sigmoid(scamLogit))

	return PopulationScore{
		HumanPhysicalityScore: math.Round(physicality*1000) / 1000,
		BotOrRATProbability:   math.Round(botProb*1000) / 1000,
		ScamCoercionScore:     math.Round(scamScore*1000) / 1000,
		ReasonCodes:           reasons,
	}
}

// ProjectTo128D deterministically expands the client's 32-d biomechanical vector into
// an L2-normalized 128-d vector ready for PostgreSQL pgvector (vector(128)) cosine indexing.
func ProjectTo128D(emb32 []float64) ([128]float64, bool) {
	var out [128]float64
	if len(emb32) != 32 {
		return out, false
	}
	var norm32 float64
	for _, v := range emb32 {
		norm32 += v * v
	}
	if norm32 < 1e-9 {
		return out, false
	}

	// Block 0: Linear features (0..31)
	// Block 1: Second-order polynomial interactions (32..63)
	// Block 2: Cosine Random Fourier Features (64..95)
	// Block 3: Sine Random Fourier Features (96..127)
	for i := range 32 {
		a := emb32[i]
		b := emb32[(i*7+5)%32]
		c := emb32[(i*13+11)%32]
		out[i] = a
		out[32+i] = math.Tanh(1.5 * a * b)
		phase := 2.2*a - 1.4*b + 0.9*c
		out[64+i] = math.Cos(phase) - 0.5
		out[96+i] = math.Sin(phase)
	}

	var normSq float64
	for _, v := range out {
		normSq += v * v
	}
	if normSq < 1e-12 {
		return out, false
	}
	inv := 1.0 / math.Sqrt(normSq)
	for i := range out {
		out[i] *= inv
	}
	return out, true
}

// CosineSimilarity128 returns the dot product of two L2-normalized 128-d vectors in [-1, 1].
func CosineSimilarity128(a, b [128]float64) float64 {
	var dot float64
	for i := range 128 {
		dot += a[i] * b[i]
	}
	if dot > 1.0 {
		return 1.0
	}
	if dot < -1.0 {
		return -1.0
	}
	return dot
}

// EvaluateFamiliarity compares the current session's 128-d vector against the subject's enrolled postures.
func EvaluateFamiliarity(profile *SubjectProfile, vec [128]float64, validVec bool) (score float64, maturity model.ProfileMaturity, anomaly bool) {
	if profile == nil || profile.SubjectHash == "" {
		return 0.5, model.MaturityAnonymous, false
	}
	if profile.VerifiedSessions < 3 || len(profile.PostureCentroids) == 0 {
		return 0.5, model.MaturityLearning, false
	}
	if !validVec {
		return 0.5, model.MaturityEnrolled, false
	}

	bestCos := -1.0
	for _, c := range profile.PostureCentroids {
		sim := CosineSimilarity128(vec, c)
		if sim > bestCos {
			bestCos = sim
		}
	}
	// Map cosine similarity [-1, 1] -> [0, 1] calibrated familiarity score
	fam := clamp01((bestCos + 0.25) / 1.25)
	fam = math.Round(fam*1000) / 1000
	return fam, model.MaturityEnrolled, fam < 0.42
}

// UpdateProfileVerified updates the subject's multi-posture centroids using Exponential Moving Average (EMA).
// MUST ONLY be invoked on low-risk attested sessions or after confirmed STEP_UP_PASSED feedback.
func UpdateProfileVerified(profile *SubjectProfile, vec [128]float64, validVec bool) bool {
	if profile == nil || !validVec {
		return false
	}
	profile.VerifiedSessions++

	if len(profile.PostureCentroids) == 0 {
		profile.PostureCentroids = append(profile.PostureCentroids, vec)
		return true
	}

	bestIdx := 0
	bestSim := -2.0
	for idx, c := range profile.PostureCentroids {
		sim := CosineSimilarity128(vec, c)
		if sim > bestSim {
			bestSim = sim
			bestIdx = idx
		}
	}

	// If distinct legitimate posture (e.g., tabletop vs walking) and slots remain, allocate new posture centroid
	if bestSim < 0.72 && len(profile.PostureCentroids) < MaxPostureCentroids {
		profile.PostureCentroids = append(profile.PostureCentroids, vec)
		return true
	}

	// Otherwise EMA-blend into closest posture centroid (alpha = 0.20) and re-normalize to unit L2 sphere
	const alpha = 0.20
	var updated [128]float64
	var normSq float64
	for i := range 128 {
		v := (1.0-alpha)*profile.PostureCentroids[bestIdx][i] + alpha*vec[i]
		updated[i] = v
		normSq += v * v
	}
	if normSq > 1e-12 {
		inv := 1.0 / math.Sqrt(normSq)
		for i := range 128 {
			updated[i] *= inv
		}
		profile.PostureCentroids[bestIdx] = updated
	}
	return true
}
