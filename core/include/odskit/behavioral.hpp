#pragma once

#include <span>

#include "odskit/types.hpp"

namespace odskit {

/// Extracts privacy-preserving touch kinematics, Touch-IMU physical impulse correlation,
/// physiological 8-12Hz micro-tremor energy, typing flight/hold quantiles, and a 32-d
/// L2-normalized biomechanical embedding vector.
BehavioralSummary extract_behavioral_summary(
    std::span<const TouchEvent> touches,
    std::span<const ImuSample> imu_samples,
    std::span<const KeyEvent> keys
);

} // namespace odskit
