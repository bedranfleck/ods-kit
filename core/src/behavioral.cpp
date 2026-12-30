#include "odskit/behavioral.hpp"

#include <algorithm>
#include <cmath>
#include <numbers>
#include <unordered_map>
#include <vector>

namespace odskit {

namespace {

double percentile_sorted(const std::vector<double>& sorted, double p) noexcept {
    if (sorted.empty()) return 0.0;
    if (sorted.size() == 1) return sorted[0];
    double idx = p * static_cast<double>(sorted.size() - 1);
    std::size_t lo = static_cast<std::size_t>(std::floor(idx));
    std::size_t hi = static_cast<std::size_t>(std::ceil(idx));
    double frac = idx - static_cast<double>(lo);
    return sorted[lo] * (1.0 - frac) + sorted[hi] * frac;
}

double mean_of(const std::vector<double>& v) noexcept {
    if (v.empty()) return 0.0;
    double sum = 0.0;
    for (double x : v) sum += x;
    return sum / static_cast<double>(v.size());
}

double stddev_of(const std::vector<double>& v) noexcept {
    if (v.size() < 2) return 0.0;
    double m = mean_of(v);
    double acc = 0.0;
    for (double x : v) {
        double d = x - m;
        acc += d * d;
    }
    return std::sqrt(acc / static_cast<double>(v.size()));
}

/// Goertzel DFT power at target_hz given uniformly/approximately sampled signal at fs_hz.
double goertzel_power(std::span<const double> x, double target_hz, double fs_hz) noexcept {
    if (x.size() < 8 || fs_hz <= 0.0) return 0.0;
    double omega = 2.0 * std::numbers::pi * target_hz / fs_hz;
    double coeff = 2.0 * std::cos(omega);
    double s0 = 0.0, s1 = 0.0, s2 = 0.0;
    for (double sample : x) {
        s0 = sample + coeff * s1 - s2;
        s2 = s1;
        s1 = s0;
    }
    double power = s1 * s1 + s2 * s2 - coeff * s1 * s2;
    return std::max(0.0, power) / static_cast<double>(x.size() * x.size());
}

double clamp_unit(double v, double lo = 0.0, double hi = 1.0) noexcept {
    return std::max(lo, std::min(hi, v));
}

} // namespace

BehavioralSummary extract_behavioral_summary(
    std::span<const TouchEvent> touches,
    std::span<const ImuSample> imu_samples,
    std::span<const KeyEvent> keys
) {
    BehavioralSummary out{};
    out.touch_count = static_cast<uint32_t>(touches.size());
    out.keystroke_count = static_cast<uint32_t>(keys.size());

    // 1. Group touch events into pointer strokes
    std::unordered_map<int32_t, std::vector<TouchEvent>> active_strokes;
    std::vector<std::vector<TouchEvent>> completed_strokes;
    std::vector<double> contact_areas;
    std::vector<uint64_t> touch_down_times;
    std::vector<double> touch_down_pressures;

    contact_areas.reserve(touches.size());
    for (const auto& ev : touches) {
        double area = 0.25 * std::numbers::pi * static_cast<double>(ev.major_axis) * static_cast<double>(ev.minor_axis);
        contact_areas.push_back(area);

        if (ev.phase == TouchPhase::Down) {
            active_strokes[ev.pointer_id] = {ev};
            touch_down_times.push_back(ev.timestamp_us);
            touch_down_pressures.push_back(ev.pressure > 0.0f ? static_cast<double>(ev.pressure) : 0.5);
        } else if (ev.phase == TouchPhase::Move) {
            auto it = active_strokes.find(ev.pointer_id);
            if (it != active_strokes.end()) {
                it->second.push_back(ev);
            }
        } else if (ev.phase == TouchPhase::Up || ev.phase == TouchPhase::Cancel) {
            auto it = active_strokes.find(ev.pointer_id);
            if (it != active_strokes.end()) {
                it->second.push_back(ev);
                completed_strokes.push_back(std::move(it->second));
                active_strokes.erase(it);
            }
        }
    }
    for (auto& [pid, stroke] : active_strokes) {
        if (stroke.size() >= 2) {
            completed_strokes.push_back(std::move(stroke));
        }
    }

    std::vector<double> velocities;
    std::vector<double> jerks;
    std::vector<double> chord_to_arcs;
    std::vector<double> tap_dwells_ms;

    for (const auto& stroke : completed_strokes) {
        if (stroke.size() < 2) continue;
        const auto& first = stroke.front();
        const auto& last = stroke.back();
        double total_dt_ms = (last.timestamp_us > first.timestamp_us)
                                 ? static_cast<double>(last.timestamp_us - first.timestamp_us) / 1000.0
                                 : 0.0;

        double arc_len = 0.0;
        std::vector<double> seg_vel;
        std::vector<double> seg_dt;

        for (std::size_t i = 1; i < stroke.size(); ++i) {
            double dx = static_cast<double>(stroke[i].x - stroke[i - 1].x);
            double dy = static_cast<double>(stroke[i].y - stroke[i - 1].y);
            double ds = std::hypot(dx, dy);
            arc_len += ds;

            if (stroke[i].timestamp_us > stroke[i - 1].timestamp_us) {
                double dt_s = static_cast<double>(stroke[i].timestamp_us - stroke[i - 1].timestamp_us) * 1e-6;
                double v = ds / dt_s; // px / s
                velocities.push_back(v);
                seg_vel.push_back(v);
                seg_dt.push_back(dt_s);
            }
        }

        double chord_len = std::hypot(
            static_cast<double>(last.x - first.x),
            static_cast<double>(last.y - first.y)
        );

        if (arc_len >= 12.0) {
            ++out.swipe_count;
            chord_to_arcs.push_back(clamp_unit(chord_len / arc_len));
        } else if (total_dt_ms > 0.0 && total_dt_ms < 800.0) {
            tap_dwells_ms.push_back(total_dt_ms);
        }

        // Compute accelerations and jerk
        if (seg_vel.size() >= 3) {
            std::vector<double> accels;
            accels.reserve(seg_vel.size() - 1);
            for (std::size_t i = 1; i < seg_vel.size(); ++i) {
                double dt = 0.5 * (seg_dt[i] + seg_dt[i - 1]);
                if (dt > 1e-6) {
                    accels.push_back((seg_vel[i] - seg_vel[i - 1]) / dt);
                }
            }
            for (std::size_t i = 1; i < accels.size(); ++i) {
                double dt = seg_dt[i];
                if (dt > 1e-6) {
                    jerks.push_back(std::abs((accels[i] - accels[i - 1]) / dt));
                }
            }
        }
    }

    std::sort(velocities.begin(), velocities.end());
    std::sort(jerks.begin(), jerks.end());
    std::sort(tap_dwells_ms.begin(), tap_dwells_ms.end());

    out.velocity_p50 = percentile_sorted(velocities, 0.50);
    out.velocity_p90 = percentile_sorted(velocities, 0.90);
    out.jerk_p90 = percentile_sorted(jerks, 0.90);
    out.jerk_std = stddev_of(jerks);
    out.chord_to_arc_mean = mean_of(chord_to_arcs);
    out.contact_area_std = stddev_of(contact_areas);
    out.tap_dwell_p50_ms = percentile_sorted(tap_dwells_ms, 0.50);
    out.tap_dwell_std_ms = stddev_of(tap_dwells_ms);

    // 2. IMU Noise Floor, 8-12 Hz Tremor Energy, and Touch-IMU Impulse Correlation
    if (imu_samples.size() >= 4) {
        std::vector<double> gyro_mag;
        gyro_mag.reserve(imu_samples.size());
        for (const auto& s : imu_samples) {
            double g = std::sqrt(
                static_cast<double>(s.gx) * s.gx +
                static_cast<double>(s.gy) * s.gy +
                static_cast<double>(s.gz) * s.gz
            );
            gyro_mag.push_back(g);
        }

        std::vector<double> sorted_gyro = gyro_mag;
        std::sort(sorted_gyro.begin(), sorted_gyro.end());
        // Baseline noise floor = 25th percentile gyro magnitude
        out.imu_noise_floor_rad_s = percentile_sorted(sorted_gyro, 0.25);

        // Estimate mean sampling frequency
        double total_span_s = (imu_samples.back().timestamp_us > imu_samples.front().timestamp_us)
                                  ? static_cast<double>(imu_samples.back().timestamp_us - imu_samples.front().timestamp_us) * 1e-6
                                  : 0.0;
        double fs_hz = (total_span_s > 1e-3)
                           ? static_cast<double>(imu_samples.size() - 1) / total_span_s
                           : 60.0;

        if (gyro_mag.size() >= 12 && fs_hz >= 25.0) {
            double mean_g = mean_of(gyro_mag);
            std::vector<double> centered(gyro_mag.size());
            for (std::size_t i = 0; i < gyro_mag.size(); ++i) {
                centered[i] = gyro_mag[i] - mean_g;
            }
            double p_tremor = goertzel_power(centered, 8.0, fs_hz) +
                              goertzel_power(centered, 10.0, fs_hz) +
                              goertzel_power(centered, 12.0, fs_hz);
            double p_broad = p_tremor +
                             goertzel_power(centered, 3.0, fs_hz) +
                             goertzel_power(centered, 5.0, fs_hz) +
                             goertzel_power(centered, 18.0, fs_hz) +
                             goertzel_power(centered, 22.0, fs_hz);
            out.tremor_energy_8_12hz = (p_broad > 1e-12) ? clamp_unit(p_tremor / p_broad) : 0.0;
        }

        // Touch-to-IMU physical impulse correlation:
        // Compare peak gyro angular impulse within [-5ms, +45ms] of each TouchDown vs ambient baseline,
        // and correlate across touch events + impulse contrast.
        if (!touch_down_times.empty()) {
            std::vector<double> impact_peaks;
            std::vector<double> ambient_vals;

            for (std::size_t k = 0; k < imu_samples.size(); ++k) {
                uint64_t t_imu = imu_samples[k].timestamp_us;
                bool in_impact = false;
                for (uint64_t t_down : touch_down_times) {
                    if (t_imu + 5000 >= t_down && t_imu <= t_down + 45000) {
                        in_impact = true;
                        break;
                    }
                }
                if (!in_impact) {
                    ambient_vals.push_back(gyro_mag[k]);
                }
            }

            double ambient_baseline = ambient_vals.empty() ? out.imu_noise_floor_rad_s : mean_of(ambient_vals);
            double ambient_sd = stddev_of(ambient_vals);

            std::size_t matched_impulses = 0;
            double snr_accum = 0.0;
            for (uint64_t t_down : touch_down_times) {
                double peak = 0.0;
                bool covered = false;
                for (std::size_t k = 0; k < imu_samples.size(); ++k) {
                    uint64_t t_imu = imu_samples[k].timestamp_us;
                    if (t_imu + 5000 >= t_down && t_imu <= t_down + 45000) {
                        covered = true;
                        peak = std::max(peak, gyro_mag[k]);
                    }
                }
                if (covered) {
                    ++matched_impulses;
                    double delta = peak - ambient_baseline;
                    double denom = std::max(0.015, ambient_sd * 2.0 + 0.01);
                    snr_accum += std::tanh(delta / denom);
                }
            }

            if (matched_impulses > 0) {
                out.touch_imu_correlation = clamp_unit(snr_accum / static_cast<double>(matched_impulses), -1.0, 1.0);
            }
        }
    }

    // 3. Zero-PII Keystroke Dynamics & Input Provenance
    if (!keys.empty()) {
        std::vector<double> holds_ms;
        std::vector<double> flights_ms;
        uint32_t backspaces = 0;

        for (std::size_t i = 0; i < keys.size(); ++i) {
            const auto& k = keys[i];
            if (k.char_class == CharClass::Backspace) {
                ++backspaces;
            }
            if (k.provenance == InputProvenance::Paste && k.sensitive_field) {
                ++out.paste_sensitive_count;
            } else if (k.provenance == InputProvenance::Autofill) {
                ++out.autofill_count;
            } else if (k.provenance == InputProvenance::Programmatic) {
                ++out.programmatic_injection_count;
            }

            if (k.provenance == InputProvenance::Typed) {
                if (k.up_timestamp_us > k.down_timestamp_us) {
                    holds_ms.push_back(static_cast<double>(k.up_timestamp_us - k.down_timestamp_us) / 1000.0);
                }
                if (i > 0 && keys[i - 1].provenance == InputProvenance::Typed &&
                    k.down_timestamp_us > keys[i - 1].up_timestamp_us) {
                    double flight = static_cast<double>(k.down_timestamp_us - keys[i - 1].up_timestamp_us) / 1000.0;
                    if (flight < 2000.0) {
                        flights_ms.push_back(flight);
                    }
                }
            }
        }

        std::sort(holds_ms.begin(), holds_ms.end());
        std::sort(flights_ms.begin(), flights_ms.end());
        out.key_hold_p50_ms = percentile_sorted(holds_ms, 0.50);
        out.key_flight_p50_ms = percentile_sorted(flights_ms, 0.50);
        out.key_flight_std_ms = stddev_of(flights_ms);
        out.backspace_ratio = static_cast<double>(backspaces) / static_cast<double>(keys.size());
    }

    // 4. Construct L2-normalized 32-d Biomechanical Subject Embedding
    std::array<double, 32> raw_emb{};
    raw_emb[0]  = std::tanh(out.velocity_p50 / 1500.0);
    raw_emb[1]  = std::tanh(out.velocity_p90 / 3500.0);
    raw_emb[2]  = std::tanh(out.jerk_p90 / 250000.0);
    raw_emb[3]  = std::tanh(out.jerk_std / 150000.0);
    raw_emb[4]  = out.chord_to_arc_mean;
    raw_emb[5]  = std::tanh(out.contact_area_std / 120.0);
    raw_emb[6]  = std::tanh(out.tap_dwell_p50_ms / 120.0);
    raw_emb[7]  = std::tanh(out.tap_dwell_std_ms / 45.0);
    raw_emb[8]  = out.touch_imu_correlation;
    raw_emb[9]  = std::tanh(out.imu_noise_floor_rad_s / 0.15);
    raw_emb[10] = out.tremor_energy_8_12hz;
    raw_emb[11] = std::tanh(out.key_hold_p50_ms / 110.0);
    raw_emb[12] = std::tanh(out.key_flight_p50_ms / 180.0);
    raw_emb[13] = std::tanh(out.key_flight_std_ms / 75.0);
    raw_emb[14] = out.backspace_ratio;
    raw_emb[15] = (out.velocity_p90 > 1.0) ? clamp_unit(out.velocity_p50 / out.velocity_p90) : 0.0;

    // Non-linear biomechanical cross-features (indices 16..31)
    for (std::size_t i = 0; i < 16; ++i) {
        double a = raw_emb[i];
        double b = raw_emb[(i * 5 + 3) % 16];
        raw_emb[16 + i] = std::tanh(a * b + 0.5 * (a - b));
    }

    double norm_sq = 0.0;
    for (double v : raw_emb) norm_sq += v * v;
    if (norm_sq > 1e-12) {
        double inv_norm = 1.0 / std::sqrt(norm_sq);
        for (std::size_t i = 0; i < 32; ++i) {
            out.embedding_32[i] = raw_emb[i] * inv_norm;
        }
    }

    return out;
}

} // namespace odskit
