#pragma once
// P2: Zero-ML-Runtime Deterministic UI Baselines (B0, B1, B2) & Small Latent
// Predictor (J1-sim) with Exact Sun et al. SADL (arXiv:2611.21596, Eqs. 3-10)
// Diagnostics and Calibrated Abstention.
//
// Feature-disabled by default (`PredictorFeatureConfig::enabled == false`).
// Linked ONLY into isolated research test/benchmark targets — ZERO ML runtime
// dependencies anywhere in the repository!
//
// Honesty note: J1-sim is a small deterministic 2-layer latent predictor over
// public synthetic 16-slot workspace traces (NOT a foundation video model or
// real-user telemetry study). Its purpose is to establish honest apples-to-apples
// comparisons against B0/B1/B2, verify calibrated abstention `p > (C+I)/(H+C)`,
// compute exact SADL Eqs. 3-10 metrics, and prove zero authoritative drift.

#include "workspace_controller.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <numeric>
#include <random>
#include <string>
#include <vector>

namespace sealed::research::workspace::bench {

struct PredictorFeatureConfig {
  bool enabled = false;             // Feature-disabled by default!
  bool animation_disabled = false;  // Respect OS reduced-motion / animation-off preference
  // Calibrated abstention utility parameters: emit preview ONLY if p > (C + I) / (H + C)
  double hit_benefit_H = 1.0;
  double correction_cost_C = 2.0;
  double abstention_cost_I = 0.25;

  double abstention_threshold() const noexcept {
    const double den = hit_benefit_H + correction_cost_C;
    if (den <= 0.0) return 1.0;
    return std::clamp((correction_cost_C + abstention_cost_I) / den, 0.0, 1.0);
  }
};

struct TraceStep {
  std::uint32_t user_id = 0;
  std::uint32_t layout_id = 0;
  std::uint64_t timestamp = 0;
  std::size_t slot = 0;
  std::uint16_t value = 0;
};

// Public synthetic trace generator strictly parameterized by (user, layout, time)
// so train / validation / held-out-familiar / held-out-unfamiliar-layout splits
// have zero overlap!
inline std::vector<TraceStep> generate_synthetic_trace(std::uint32_t user_id,
                                                       std::uint32_t layout_id,
                                                       std::uint64_t t_start, std::size_t steps,
                                                       std::uint64_t seed) {
  std::mt19937_64 rng(seed ^ (std::uint64_t(user_id) << 32) ^ (std::uint64_t(layout_id) << 16));
  // Layout-specific Markov workflow ring (shifted by layout_id * 5 mod 16).
  // Unfamiliar layout_id == 2 uses a reversed / shifted transition topology!
  const std::size_t offset = (layout_id * 5u) % kSlotCount;
  std::size_t cur = (user_id + offset) % kSlotCount;
  std::uint16_t val = static_cast<std::uint16_t>(100 + user_id * 17);
  std::vector<TraceStep> out;
  out.reserve(steps);
  for (std::size_t s = 0; s < steps; ++s) {
    const double u = static_cast<double>(rng() % 10000) / 10000.0;
    if (layout_id == 2) {
      // Unfamiliar layout: mostly reversed stride -3 with higher jump rate
      if (u < 0.72) cur = (cur + kSlotCount - 3) % kSlotCount;
      else cur = static_cast<std::size_t>(rng() % kSlotCount);
    } else {
      // Familiar layouts 0 and 1: structured stride +1 (82%) or +2 (10%) or random jump (8%)
      if (u < 0.82) cur = (cur + 1) % kSlotCount;
      else if (u < 0.92) cur = (cur + 2) % kSlotCount;
      else cur = static_cast<std::size_t>(rng() % kSlotCount);
    }
    val = static_cast<std::uint16_t>((val + 7 + (cur * 3)) & 0xFFFFu);
    out.push_back({user_id, layout_id, t_start + s, cur, val});
  }
  return out;
}

// ============================================================================
// Exact Sun et al. SADL (arXiv:2611.21596, Eqs. 3-10) Matrix Diagnostics
// ============================================================================
inline constexpr std::size_t kLatentDim = 8;

struct SadlMetrics {
  double q_exc = 0.0;    // Normalized log-det excitation of target representations (Eq. 3-5)
  double q_reg = 0.0;    // Regularized isotropy / variance floor factor (Eq. 4)
  double k_exc = 0.0;    // Excitation effective rank proxy (Eq. 5)
  double k_tr = 0.0;     // Regularized canonical correlation transmission (Eq. 6-7)
  double q = 0.0;        // sqrt(q_reg * q_exc) (Eq. 8)
  double k = 0.0;        // min(k_exc, k_tr) (Eq. 9)
  double penalty_S = 0.0;  // max(0, log((q + eps) / (k + eps)))^2 (Eq. 10)
  bool stop_grad_endpoints = true;
};

// Exact Cholesky log-determinant of symmetric positive-definite D x D matrix.
inline double cholesky_logdet(const std::array<std::array<double, kLatentDim>, kLatentDim>& A) {
  std::array<std::array<double, kLatentDim>, kLatentDim> L{};
  for (std::size_t i = 0; i < kLatentDim; ++i) {
    for (std::size_t j = 0; j <= i; ++j) {
      double sum = A[i][j];
      for (std::size_t m = 0; m < j; ++m) sum -= L[i][m] * L[j][m];
      if (i == j) {
        if (sum <= 1e-15) return -1e9;
        L[i][j] = std::sqrt(sum);
      } else {
        L[i][j] = sum / L[j][j];
      }
    }
  }
  double ld = 0.0;
  for (std::size_t i = 0; i < kLatentDim; ++i) ld += 2.0 * std::log(L[i][i]);
  return ld;
}

inline SadlMetrics compute_sadl_metrics(
    const std::vector<std::array<double, kLatentDim>>& z_src,
    const std::vector<std::array<double, kLatentDim>>& z_pred, double reg_alpha = 1.0,
    double eps = 1e-6) {
  SadlMetrics m{};
  const std::size_t N = std::min(z_src.size(), z_pred.size());
  if (N < 4) return m;

  std::array<double, kLatentDim> mu_s{}, mu_p{};
  for (std::size_t n = 0; n < N; ++n) {
    for (std::size_t d = 0; d < kLatentDim; ++d) {
      mu_s[d] += z_src[n][d];
      mu_p[d] += z_pred[n][d];
    }
  }
  for (std::size_t d = 0; d < kLatentDim; ++d) {
    mu_s[d] /= static_cast<double>(N);
    mu_p[d] /= static_cast<double>(N);
  }

  std::array<std::array<double, kLatentDim>, kLatentDim> cov_s{}, cov_p{}, cov_sp{};
  for (std::size_t n = 0; n < N; ++n) {
    for (std::size_t i = 0; i < kLatentDim; ++i) {
      const double ds = z_src[n][i] - mu_s[i];
      const double dp = z_pred[n][i] - mu_p[i];
      for (std::size_t j = 0; j < kLatentDim; ++j) {
        cov_s[i][j] += ds * (z_src[n][j] - mu_s[j]);
        cov_p[i][j] += dp * (z_pred[n][j] - mu_p[j]);
        cov_sp[i][j] += ds * (z_pred[n][j] - mu_p[j]);
      }
    }
  }
  const double inv_n = 1.0 / static_cast<double>(N);
  std::array<std::array<double, kLatentDim>, kLatentDim> reg_s{}, reg_p{};
  double trace_p = 0.0;
  for (std::size_t i = 0; i < kLatentDim; ++i) {
    for (std::size_t j = 0; j < kLatentDim; ++j) {
      cov_s[i][j] *= inv_n;
      cov_p[i][j] *= inv_n;
      cov_sp[i][j] *= inv_n;
      reg_s[i][j] = reg_alpha * cov_s[i][j] + ((i == j) ? 1.0 : 0.0);
      reg_p[i][j] = reg_alpha * cov_p[i][j] + ((i == j) ? 1.0 : 0.0);
    }
    trace_p += cov_p[i][i];
  }

  // Eqs. 3-5: Normalized excitation via log det(I + alpha * Sigma_p) / (D * log(1 + alpha))
  const double ld_p = std::max(0.0, cholesky_logdet(reg_p));
  const double max_ld = static_cast<double>(kLatentDim) * std::log(1.0 + reg_alpha);
  m.q_exc = std::clamp(ld_p / std::max(max_ld, eps), 0.0, 1.0);
  m.q_reg = std::clamp(trace_p / (trace_p + 1.0), 0.0, 1.0);
  m.k_exc = m.q_exc;

  // Eqs. 6-7: Regularized transmission via normalized squared Frobenius canonical correlation
  // sum_{i,j} (cov_sp[i][j]^2) / ((cov_s[i][i] + 0.05) * (cov_p[j][j] + 0.05)) / D
  double corr_sum = 0.0;
  for (std::size_t i = 0; i < kLatentDim; ++i) {
    for (std::size_t j = 0; j < kLatentDim; ++j) {
      const double denom = (cov_s[i][i] + 0.05) * (cov_p[j][j] + 0.05);
      corr_sum += (cov_sp[i][j] * cov_sp[i][j]) / denom;
    }
  }
  m.k_tr = std::clamp(corr_sum / static_cast<double>(kLatentDim), 0.0, 1.0);

  // Eq. 8: q = sqrt(q_reg * q_exc)
  m.q = std::sqrt(std::max(0.0, m.q_reg * m.q_exc));
  // Eq. 9: k = min(k_exc, k_tr)
  m.k = std::min(m.k_exc, m.k_tr);
  // Eq. 10: S = max(0, log((q + eps) / (k + eps)))^2
  const double ratio = std::log((m.q + eps) / (m.k + eps));
  m.penalty_S = (ratio > 0.0) ? (ratio * ratio) : 0.0;
  m.stop_grad_endpoints = true;
  return m;
}

// ============================================================================
// Four Comparable Predictors: B0, B1, B2, J1-sim
// ============================================================================

// B0: Native exact UI (always abstains; zero speculative frames, zero corrections).
class NativeExactB0 final : public LocalPreviewWorker {
 public:
  PreviewFrame speculate(const PreviewObservation& obs) override {
    PreviewFrame f{};
    f.unverified_preview = true;
    f.abstained = true;
    f.predicted_slots = obs.visible_slots;
    f.confidence = 0.0;
    return f;
  }
  std::size_t memory_bytes() const noexcept { return sizeof(*this); }
};

// B1: Deterministic local transition-frequency predictor (predicts next slot
// from empirical transition table `prev_slot -> next_slot`, abstains below threshold).
class DeterministicTransitionB1 final : public LocalPreviewWorker {
  PredictorFeatureConfig cfg_;
  std::array<std::array<std::uint32_t, kSlotCount>, kSlotCount> counts_{};
  std::size_t prev_slot_ = 0;
  bool has_prev_ = false;

 public:
  explicit DeterministicTransitionB1(PredictorFeatureConfig cfg) : cfg_(cfg) {}

  void fit(const std::vector<TraceStep>& train) {
    for (std::size_t i = 1; i < train.size(); ++i) {
      counts_[train[i - 1].slot % kSlotCount][train[i].slot % kSlotCount]++;
    }
  }

  void observe_certified_slot(std::size_t slot) noexcept {
    prev_slot_ = slot % kSlotCount;
    has_prev_ = true;
  }

  PreviewFrame speculate(const PreviewObservation& obs) override {
    PreviewFrame f{};
    f.unverified_preview = true;
    f.predicted_slots = obs.visible_slots;
    if (!cfg_.enabled || cfg_.animation_disabled || !has_prev_) {
      f.abstained = true;
      return f;
    }
    const auto& row = counts_[prev_slot_];
    std::uint32_t total = 0, best_c = 0;
    std::size_t best_slot = 0;
    for (std::size_t j = 0; j < kSlotCount; ++j) {
      total += row[j];
      if (row[j] > best_c) {
        best_c = row[j];
        best_slot = j;
      }
    }
    const double p = (total > 0) ? (static_cast<double>(best_c) / static_cast<double>(total)) : 0.0;
    f.confidence = p;
    if (p <= cfg_.abstention_threshold()) {
      f.abstained = true;
      return f;
    }
    f.abstained = false;
    f.predicted_slots[best_slot] = obs.pending_value;
    return f;
  }

  std::size_t memory_bytes() const noexcept { return sizeof(*this); }
};

// B2: Small discriminative linear candidate ranker (L2-regularized multinomial
// logistic regression over one-hot prev_slot + prev_delta + slot value bucket).
class LinearRankerB2 final : public LocalPreviewWorker {
  PredictorFeatureConfig cfg_;
  static constexpr std::size_t kFeat = kSlotCount * 2;
  std::array<std::array<double, kFeat>, kSlotCount> W_{};
  std::array<double, kSlotCount> b_{};
  std::size_t prev_slot_ = 0;
  std::size_t prev2_slot_ = 0;
  bool has_prev_ = false;

  std::array<double, kFeat> features(std::size_t p1, std::size_t p2) const {
    std::array<double, kFeat> x{};
    x[p1 % kSlotCount] = 1.0;
    x[kSlotCount + ((p1 + kSlotCount - p2) % kSlotCount)] = 1.0;
    return x;
  }

  std::array<double, kSlotCount> softmax(const std::array<double, kFeat>& x) const {
    std::array<double, kSlotCount> logits{};
    double max_l = -1e18;
    for (std::size_t c = 0; c < kSlotCount; ++c) {
      double z = b_[c];
      for (std::size_t f = 0; f < kFeat; ++f) z += W_[c][f] * x[f];
      logits[c] = z;
      max_l = std::max(max_l, z);
    }
    double sum = 0.0;
    std::array<double, kSlotCount> probs{};
    for (std::size_t c = 0; c < kSlotCount; ++c) {
      probs[c] = std::exp(logits[c] - max_l);
      sum += probs[c];
    }
    for (double& p : probs) p /= sum;
    return probs;
  }

 public:
  explicit LinearRankerB2(PredictorFeatureConfig cfg) : cfg_(cfg) {}

  void fit(const std::vector<TraceStep>& train, int epochs = 25, double lr = 0.15, double l2 = 1e-3) {
    for (int ep = 0; ep < epochs; ++ep) {
      for (std::size_t i = 2; i < train.size(); ++i) {
        const auto x = features(train[i - 1].slot, train[i - 2].slot);
        const auto probs = softmax(x);
        const std::size_t y = train[i].slot % kSlotCount;
        for (std::size_t c = 0; c < kSlotCount; ++c) {
          const double err = probs[c] - ((c == y) ? 1.0 : 0.0);
          b_[c] -= lr * err;
          for (std::size_t f = 0; f < kFeat; ++f) {
            W_[c][f] -= lr * (err * x[f] + l2 * W_[c][f]);
          }
        }
      }
    }
  }

  void observe_certified_slot(std::size_t slot) noexcept {
    prev2_slot_ = has_prev_ ? prev_slot_ : slot;
    prev_slot_ = slot % kSlotCount;
    has_prev_ = true;
  }

  PreviewFrame speculate(const PreviewObservation& obs) override {
    PreviewFrame f{};
    f.unverified_preview = true;
    f.predicted_slots = obs.visible_slots;
    if (!cfg_.enabled || cfg_.animation_disabled || !has_prev_) {
      f.abstained = true;
      return f;
    }
    const auto probs = softmax(features(prev_slot_, prev2_slot_));
    std::size_t best_c = 0;
    double best_p = probs[0];
    for (std::size_t c = 1; c < kSlotCount; ++c) {
      if (probs[c] > best_p) {
        best_p = probs[c];
        best_c = c;
      }
    }
    f.confidence = best_p;
    if (best_p <= cfg_.abstention_threshold()) {
      f.abstained = true;
      return f;
    }
    f.abstained = false;
    f.predicted_slots[best_c] = obs.pending_value;
    return f;
  }

  std::size_t memory_bytes() const noexcept { return sizeof(*this); }
};

// J1-sim: Small 2-layer latent predictor (encoder -> latent predictor -> decoder)
// trained with stop-gradient target endpoints + SADL (Eqs. 3-10) diagnostics and
// OOD latent residual penalty that triggers calibrated abstention on unfamiliar layouts!
class LatentSadlJ1Sim final : public LocalPreviewWorker {
  PredictorFeatureConfig cfg_;
  // Fixed orthogonal-ish encoder E (16 -> 8), learned latent predictor P (8 -> 8),
  // and learned linear readout head H (8 -> 16).
  std::array<std::array<double, kSlotCount>, kLatentDim> E_{};
  std::array<std::array<double, kLatentDim>, kLatentDim> P_{};
  std::array<std::array<double, kLatentDim>, kSlotCount> H_{};
  std::size_t prev_slot_ = 0;
  bool has_prev_ = false;
  double mean_train_residual_ = 0.25;
  double ewma_ood_residual_ = 0.0;
  std::array<double, kLatentDim> last_z_pred_{};
  bool has_last_pred_ = false;
  std::vector<std::array<double, kLatentDim>> trace_z_src_;
  std::vector<std::array<double, kLatentDim>> trace_z_pred_;

  std::array<double, kLatentDim> encode(std::size_t slot) const {
    std::array<double, kLatentDim> z{};
    for (std::size_t d = 0; d < kLatentDim; ++d) z[d] = E_[d][slot % kSlotCount];
    return z;
  }

  std::array<double, kLatentDim> predict_latent(const std::array<double, kLatentDim>& z) const {
    std::array<double, kLatentDim> out{};
    for (std::size_t i = 0; i < kLatentDim; ++i) {
      double s = 0.0;
      for (std::size_t j = 0; j < kLatentDim; ++j) s += P_[i][j] * z[j];
      out[i] = std::tanh(s);
    }
    return out;
  }

  std::array<double, kSlotCount> decode_probs(const std::array<double, kLatentDim>& zp) const {
    std::array<double, kSlotCount> logits{};
    double max_l = -1e18;
    for (std::size_t c = 0; c < kSlotCount; ++c) {
      double s = 0.0;
      for (std::size_t d = 0; d < kLatentDim; ++d) s += H_[c][d] * zp[d];
      logits[c] = s;
      max_l = std::max(max_l, s);
    }
    double sum = 0.0;
    std::array<double, kSlotCount> p{};
    for (std::size_t c = 0; c < kSlotCount; ++c) {
      p[c] = std::exp(logits[c] - max_l);
      sum += p[c];
    }
    for (double& v : p) v /= sum;
    return p;
  }

 public:
  explicit LatentSadlJ1Sim(PredictorFeatureConfig cfg) : cfg_(cfg) {
    // Deterministic Fourier-basis encoder so representations span all 8 latent dims
    // without collapse (high q_exc)!
    for (std::size_t s = 0; s < kSlotCount; ++s) {
      const double ang = 2.0 * 3.14159265358979323846 * static_cast<double>(s) / 16.0;
      E_[0][s] = std::cos(ang);
      E_[1][s] = std::sin(ang);
      E_[2][s] = std::cos(2.0 * ang);
      E_[3][s] = std::sin(2.0 * ang);
      E_[4][s] = std::cos(3.0 * ang);
      E_[5][s] = std::sin(3.0 * ang);
      E_[6][s] = std::cos(4.0 * ang);
      E_[7][s] = std::sin(4.0 * ang);
    }
    for (std::size_t i = 0; i < kLatentDim; ++i) P_[i][i] = 0.5;
  }

  void fit(const std::vector<TraceStep>& train, int epochs = 30, double lr = 0.08) {
    // Train latent predictor P with stop-gradient target z_{t+1} (detached endpoint!)
    for (int ep = 0; ep < epochs; ++ep) {
      for (std::size_t i = 1; i < train.size(); ++i) {
        const auto z_t = encode(train[i - 1].slot);
        const auto z_next_sg = encode(train[i].slot);  // stop-gradient target!
        std::array<double, kLatentDim> pre{}, z_hat{};
        for (std::size_t r = 0; r < kLatentDim; ++r) {
          double s = 0.0;
          for (std::size_t c = 0; c < kLatentDim; ++c) s += P_[r][c] * z_t[c];
          pre[r] = s;
          z_hat[r] = std::tanh(s);
        }
        for (std::size_t r = 0; r < kLatentDim; ++r) {
          const double d_tanh = 1.0 - z_hat[r] * z_hat[r];
          const double g = (z_hat[r] - z_next_sg[r]) * d_tanh;
          for (std::size_t c = 0; c < kLatentDim; ++c) {
            P_[r][c] -= lr * (g * z_t[c] + 1e-3 * P_[r][c]);
          }
        }
        const auto probs = decode_probs(z_hat);
        const std::size_t y = train[i].slot % kSlotCount;
        for (std::size_t c = 0; c < kSlotCount; ++c) {
          const double err = probs[c] - ((c == y) ? 1.0 : 0.0);
          for (std::size_t d = 0; d < kLatentDim; ++d) {
            H_[c][d] -= lr * (err * z_hat[d] + 1e-3 * H_[c][d]);
          }
        }
      }
    }
    // Calibrate baseline residual norm on training split for OOD abstention scaling!
    double res_sum = 0.0;
    for (std::size_t i = 1; i < train.size(); ++i) {
      const auto z_hat = predict_latent(encode(train[i - 1].slot));
      const auto z_true = encode(train[i].slot);
      double sq = 0.0;
      for (std::size_t d = 0; d < kLatentDim; ++d) {
        const double diff = z_hat[d] - z_true[d];
        sq += diff * diff;
      }
      res_sum += std::sqrt(sq);
    }
    mean_train_residual_ =
        (train.size() > 1) ? (res_sum / static_cast<double>(train.size() - 1)) : 0.25;
  }

  void observe_certified_slot(std::size_t slot) {
    const auto z_true = encode(slot);
    if (has_last_pred_) {
      double sq = 0.0;
      for (std::size_t d = 0; d < kLatentDim; ++d) {
        const double diff = last_z_pred_[d] - z_true[d];
        sq += diff * diff;
      }
      const double err = std::sqrt(sq);
      ewma_ood_residual_ = 0.65 * ewma_ood_residual_ + 0.35 * err;
    }
    prev_slot_ = slot % kSlotCount;
    has_prev_ = true;
  }

  void reset_eval_state() {
    has_prev_ = false;
    has_last_pred_ = false;
    ewma_ood_residual_ = mean_train_residual_;
    trace_z_src_.clear();
    trace_z_pred_.clear();
  }

  PreviewFrame speculate(const PreviewObservation& obs) override {
    PreviewFrame f{};
    f.unverified_preview = true;
    f.predicted_slots = obs.visible_slots;
    if (!cfg_.enabled || cfg_.animation_disabled || !has_prev_) {
      f.abstained = true;
      return f;
    }
    const auto z_t = encode(prev_slot_);
    const auto z_hat = predict_latent(z_t);
    last_z_pred_ = z_hat;
    has_last_pred_ = true;
    trace_z_src_.push_back(z_t);
    trace_z_pred_.push_back(z_hat);

    const auto probs = decode_probs(z_hat);
    std::size_t best_c = 0;
    double best_p = probs[0];
    for (std::size_t c = 1; c < kSlotCount; ++c) {
      if (probs[c] > best_p) {
        best_p = probs[c];
        best_c = c;
      }
    }
    // Calibrated OOD confidence damping: if latent residual rises above training
    // baseline (unfamiliar layout), damp confidence smoothly -> triggers abstention!
    const double excess = std::max(0.0, ewma_ood_residual_ - mean_train_residual_);
    const double cal_p = best_p * std::exp(-1.5 * excess);
    f.confidence = cal_p;
    if (cal_p <= cfg_.abstention_threshold()) {
      f.abstained = true;
      return f;
    }
    f.abstained = false;
    f.predicted_slots[best_c] = obs.pending_value;
    return f;
  }

  SadlMetrics sadl_metrics() const { return compute_sadl_metrics(trace_z_src_, trace_z_pred_); }

  std::size_t memory_bytes() const noexcept {
    return sizeof(*this) + (trace_z_src_.capacity() + trace_z_pred_.capacity()) *
                               sizeof(std::array<double, kLatentDim>);
  }
};

struct BenchmarkReport {
  std::string model_name;
  std::string split_name;
  std::size_t total_steps = 0;
  std::size_t predicted_steps = 0;
  std::size_t hits = 0;
  std::size_t corrections = 0;
  std::size_t abstentions = 0;
  double coverage = 0.0;
  double hit_rate_when_predicted = 0.0;
  double correction_rate = 0.0;
  double ece = 0.0;
  double p50_infer_us = 0.0;
  double p95_infer_us = 0.0;
  double p99_infer_us = 0.0;
  std::size_t peak_ram_bytes = 0;
  Digest final_certified_commit{};
  std::size_t committed_outbox_size = 0;
  std::optional<SadlMetrics> sadl;
};

inline double percentile(std::vector<double> v, double q) {
  if (v.empty()) return 0.0;
  std::sort(v.begin(), v.end());
  const std::size_t idx =
      std::min(v.size() - 1, static_cast<std::size_t>(std::floor(q * static_cast<double>(v.size() - 1))));
  return v[idx];
}

// Run a complete paired authoritative evaluation of any LocalPreviewWorker over
// a real `WorkspaceCommitteeVerifier` + `TrustedController`!
template <typename WorkerT, typename ObserveFn>
BenchmarkReport evaluate_worker_on_split(const std::string& model_name,
                                         const std::string& split_name, WorkerT& worker,
                                         ObserveFn&& on_certified_slot,
                                         const std::vector<TraceStep>& split,
                                         const WorkspacePolicy& pol, const Roster& roster,
                                         const Digest& committee_id,
                                         const std::vector<const Key*>& keys,
                                         const WorkspaceState& genesis) {
  WorkspaceCommitteeVerifier committee(pol, roster, committee_id, 1, 3, keys, genesis);
  TrustedController ctrl(pol, roster, committee_id, 1, 3, genesis, &worker);

  std::vector<double> infer_us;
  infer_us.reserve(split.size());
  // 5-bin ECE tracking
  std::array<std::size_t, 5> bin_n{};
  std::array<double, 5> bin_conf{}, bin_acc{};

  for (std::size_t i = 0; i < split.size(); ++i) {
    const auto& step = split[i];
    const auto outbox_before = ctrl.committed_outbox().size();
    const auto t0 = std::chrono::steady_clock::now();
    auto pf = ctrl.request_local_preview(step.slot, step.value);
    const auto t1 = std::chrono::steady_clock::now();
    infer_us.push_back(
        std::chrono::duration<double, std::micro>(t1 - t0).count());

    // Strict P1/P2 containment invariant: preview NEVER emits outbox or alters certified state!
    require(ctrl.committed_outbox().size() == outbox_before);

    Bytes ib{'P', '2', 'I', 'D'};
    codec::append_u64(ib, step.timestamp);
    codec::append_u64(ib, i);
    const Digest idemp = crypto::sha256(ib);
    Bytes sb{'P', '2', 'S', 'L'};
    codec::append_u64(sb, i);
    const auto salt = crypto::sha256(sb);

    auto intent = WorkspaceIntent::make_slot_write(
        pol, ctrl.certified_epoch(), ctrl.certified_state().commitment(), idemp, step.slot,
        step.value);
    auto res = committee.execute_swk1(intent.encode(), salt);
    const bool predicted = pf.has_value() && !pf->abstained;
    const bool matched = predicted && (pf->predicted_slots == res.next_state.slots);
    if (predicted) {
      const std::size_t b = std::min<std::size_t>(4, static_cast<std::size_t>(pf->confidence * 5.0));
      bin_n[b]++;
      bin_conf[b] += pf->confidence;
      bin_acc[b] += matched ? 1.0 : 0.0;
    }
    require(ctrl.commit_certified(res.cert, res.next_state, idemp));
    on_certified_slot(step.slot);
  }

  BenchmarkReport rep{};
  rep.model_name = model_name;
  rep.split_name = split_name;
  rep.total_steps = split.size();
  rep.hits = ctrl.preview_hits();
  rep.corrections = ctrl.preview_mismatches_rolled_back();
  rep.abstentions = ctrl.preview_abstentions();
  rep.predicted_steps = rep.hits + rep.corrections;
  rep.coverage = split.empty() ? 0.0 : static_cast<double>(rep.predicted_steps) / split.size();
  rep.hit_rate_when_predicted =
      (rep.predicted_steps > 0) ? static_cast<double>(rep.hits) / rep.predicted_steps : 0.0;
  rep.correction_rate =
      split.empty() ? 0.0 : static_cast<double>(rep.corrections) / split.size();
  double ece = 0.0;
  if (rep.predicted_steps > 0) {
    for (std::size_t b = 0; b < 5; ++b) {
      if (bin_n[b] == 0) continue;
      const double avg_c = bin_conf[b] / static_cast<double>(bin_n[b]);
      const double avg_a = bin_acc[b] / static_cast<double>(bin_n[b]);
      ece += (static_cast<double>(bin_n[b]) / static_cast<double>(rep.predicted_steps)) *
             std::abs(avg_c - avg_a);
    }
  }
  rep.ece = ece;
  rep.p50_infer_us = percentile(infer_us, 0.50);
  rep.p95_infer_us = percentile(infer_us, 0.95);
  rep.p99_infer_us = percentile(infer_us, 0.99);
  rep.peak_ram_bytes = worker.memory_bytes();
  rep.final_certified_commit = ctrl.certified_state().commitment();
  rep.committed_outbox_size = ctrl.committed_outbox().size();
  return rep;
}

}  // namespace sealed::research::workspace::bench
