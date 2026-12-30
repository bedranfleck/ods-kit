package behavioral_test

import (
	"math"
	"testing"

	"github.com/bedranfleck/ods-kit/engine-go/pkg/behavioral"
	"github.com/bedranfleck/ods-kit/engine-go/pkg/model"
)

func makeEmb32(seed float64) []float64 {
	out := make([]float64, 32)
	var norm float64
	for i := range 32 {
		v := math.Sin(seed*float64(i+1) + float64(i)*0.3)
		out[i] = v
		norm += v * v
	}
	inv := 1.0 / math.Sqrt(norm)
	for i := range 32 {
		out[i] *= inv
	}
	return out
}

func TestScorePopulationHumanVsBotVsScam(t *testing.T) {
	// 1. Genuine handheld human
	human := behavioral.ScorePopulation(model.BehavioralSignals{
		TouchCount:          18,
		SwipeCount:          3,
		KeystrokeCount:      8,
		ChordToArcMean:      0.93,
		JerkStd:             45000.0,
		ContactAreaStd:      2.4,
		TouchIMUCorrelation: 0.82,
		IMUNoiseFloorRadS:   0.018,
		TremorEnergy8To12Hz: 0.31,
		KeyHoldP50Ms:        74.0,
		KeyFlightStdMs:      28.0,
	}, model.ContextSignals{
		SessionDurationMs: 12000,
	})
	if human.BotOrRATProbability > 0.05 || human.HumanPhysicalityScore < 0.95 || human.ScamCoercionScore > 0.10 {
		t.Fatalf("expected clean human scores, got %+v", human)
	}

	// 2. Emulator / Accessibility RAT bot
	bot := behavioral.ScorePopulation(model.BehavioralSignals{
		TouchCount:                 12,
		SwipeCount:                 2,
		KeystrokeCount:             6,
		ChordToArcMean:             1.0,
		JerkStd:                    0.0,
		ContactAreaStd:             0.0,
		TouchIMUCorrelation:        0.0,
		IMUNoiseFloorRadS:          0.0,
		KeyFlightStdMs:             0.1,
		ProgrammaticInjectionCount: 2,
	}, model.ContextSignals{})
	if bot.BotOrRATProbability < 0.90 || len(bot.ReasonCodes) < 3 {
		t.Fatalf("expected high bot probability, got %+v", bot)
	}

	// 3. Software RAT on live device (nonzero IMU noise floor, zero touch-IMU correlation + robotic typing)
	rat := behavioral.ScorePopulation(model.BehavioralSignals{
		TouchCount:          8,
		KeystrokeCount:      6,
		ContactAreaStd:      0.01,
		TouchIMUCorrelation: 0.01,
		IMUNoiseFloorRadS:   0.02,
		KeyFlightStdMs:      0.5,
	}, model.ContextSignals{})
	if rat.BotOrRATProbability < 0.70 {
		t.Fatalf("expected high RAT probability, got %+v", rat)
	}

	// 4. APP Social-Engineering Scam (Victim on active phone call + screen share + pasting payee + switching apps)
	scam := behavioral.ScorePopulation(model.BehavioralSignals{
		TouchCount:          15,
		ContactAreaStd:      1.9,
		TouchIMUCorrelation: 0.78,
		IMUNoiseFloorRadS:   0.02,
		PasteSensitiveCount: 1,
	}, model.ContextSignals{
		VoiceCallActive:   true,
		ScreenCaptured:    true,
		AppSwitchCount60s: 3,
		HesitationMs:      4200,
	})
	if scam.ScamCoercionScore < 0.85 {
		t.Fatalf("expected high APP scam coercion score, got %+v", scam)
	}
}

func TestLongitudinal128DProfileEnrollmentAndMismatch(t *testing.T) {
	if _, ok := behavioral.ProjectTo128D([]float64{1, 2}); ok {
		t.Fatal("expected invalid length rejection")
	}
	if _, ok := behavioral.ProjectTo128D(make([]float64, 32)); ok {
		t.Fatal("expected all-zero vector rejection")
	}

	ownerVec, ok := behavioral.ProjectTo128D(makeEmb32(1.1))
	if !ok {
		t.Fatal("expected valid 128-d projection")
	}
	ownerSlightlyDrifted, _ := behavioral.ProjectTo128D(makeEmb32(1.12))
	ownerTabletopPosture, _ := behavioral.ProjectTo128D(makeEmb32(2.7))
	attackerVec, _ := behavioral.ProjectTo128D(makeEmb32(9.4))

	// Anonymous check
	_, mat, _ := behavioral.EvaluateFamiliarity(nil, ownerVec, true)
	if mat != model.MaturityAnonymous {
		t.Fatalf("expected anonymous maturity, got %s", mat)
	}

	prof := &behavioral.SubjectProfile{SubjectHash: "subj_alice"}
	// Sessions 1 & 2 -> LEARNING
	behavioral.UpdateProfileVerified(prof, ownerVec, true)
	behavioral.UpdateProfileVerified(prof, ownerSlightlyDrifted, true)
	_, mat, anom := behavioral.EvaluateFamiliarity(prof, ownerVec, true)
	if mat != model.MaturityLearning || anom {
		t.Fatalf("expected LEARNING without anomaly, got %s %v", mat, anom)
	}

	// Session 3 (adds second distinct posture centroid) -> ENROLLED
	behavioral.UpdateProfileVerified(prof, ownerTabletopPosture, true)
	if len(prof.PostureCentroids) != 2 {
		t.Fatalf("expected 2 distinct posture centroids, got %d", len(prof.PostureCentroids))
	}

	famOwner, mat, anomOwner := behavioral.EvaluateFamiliarity(prof, ownerSlightlyDrifted, true)
	if mat != model.MaturityEnrolled || anomOwner || famOwner < 0.80 {
		t.Fatalf("expected high owner familiarity, got score=%v mat=%s anom=%v", famOwner, mat, anomOwner)
	}

	// Test impostor mismatch against enrolled profile
	var inverted [128]float64
	for i := range 128 {
		inverted[i] = -ownerVec[i]
	}
	_ = attackerVec
	famImpostor, _, anomImpostor := behavioral.EvaluateFamiliarity(prof, inverted, true)
	if !anomImpostor || famImpostor >= 0.42 {
		t.Fatalf("expected impostor biometric mismatch anomaly, got score=%v anom=%v", famImpostor, anomImpostor)
	}
}
