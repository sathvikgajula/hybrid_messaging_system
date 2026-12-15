#pragma once

#include "sealed/codec.hpp"
#include "sealed/direct_session.hpp"
#include "sealed/fs_atomic.hpp"
#include "sealed/recovery.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace sealed::recovery {

// One pending transition in a trusted, single-writer coordinator.
// Canonical domain-separated AttemptId binds version ("SGR2"), old & new roots,
// frozen notification & guardian policies, roster digests, recovery epoch,
// fresh challenge nonce, physical anchor, expiry, and SLRR1 digest.
//
// Security invariants enforced here:
//   - Notification enqueue != authenticated recipient acceptance != veto commitment.
//   - The full 604,800-second veto window starts ONLY after BOTH:
//       (a) authenticated D2b acceptance receipts satisfy the frozen notification policy, AND
//       (b) the physical anchor and guardian threshold/clauses have approved the attempt.
//   - Required recipients are frozen at enrollment and nonempty; device loss pauses
//     recovery unless an independent, preauthorized fallback route frozen at enrollment
//     satisfies the policy. Quorum is NEVER silently lowered.
//   - A local monotonic clock cannot survive reboot; after reload from durable state,
//     apply() fails closed unless attempt-bound, signed external elapsed-time evidence
//     proves >= 604,800 seconds have elapsed without rollback.
//   - Deterministic deadline tie-breaking: any valid veto ordered at or before apply()
//     blocks apply(); any veto arriving after State::applied returns
//     SubmitStatus::late_veto_after_finalization without reverting the applied state.

struct GuardianClause {
  std::uint32_t minimum = 0;
  std::map<std::size_t, std::uint16_t> weights;
  bool satisfied(const std::set<std::size_t>& voters) const {
    std::uint64_t count = 0;
    for (auto [i, weight] : weights) {
      if (voters.contains(i)) count += weight;
    }
    return count >= minimum;
  }
};

// Frozen owner-approved notification policy (bound into AttemptId at enrollment).
struct NotificationPolicy {
  // 0 means "all active alert_devices" (resolved to alert_devices.size(); never 0).
  std::size_t required_acceptances = 0;
  // Independent preauthorized fallback endpoints frozen at enrollment; used ONLY
  // when an active alert_device is unavailable/lost. Never lowers required_acceptances.
  std::vector<Bytes> fallback_alert_devices{};
  // Independent trusted elapsed-time authority verification keys (ML-DSA-65) used
  // to authenticate reboot-surviving elapsed-time evidence bound to attempt_id.
  std::vector<Bytes> time_authority_keys{};
};

struct GuardianPolicy {
  std::vector<Bytes> guardians;        // verified ML-DSA-65 public keys, in enrollment order
  std::size_t threshold = 0;
  Bytes anchor;                        // separate signing key, custody checked out of band
  std::vector<Bytes> alert_devices;    // trusted roster of active owner device verification keys
  std::vector<GuardianClause> clauses{};
  NotificationPolicy notification{};   // frozen notification & fallback policy
};

enum class Decision { approve, anchor, veto, device_veto };

enum class SubmitStatus : Byte {
  accepted = 0,
  vetoed = 1,
  late_veto_after_finalization = 2,
  rejected = 3
};

enum class ReceiptDisposition : Byte {
  accepted = 1,
  rejected_policy = 2,
  rejected_expired = 3,
  rejected_auth = 4,
  duplicate_accepted = 5
};

// Compact authenticated delivery receipt (RREC1) carried over the existing
// authenticated D2b return session (no per-fragment ML-DSA signature).
// Proves authenticated recipient device acceptance of the exact ciphertext wire
// digest for (attempt_id, epoch); does NOT establish human awareness or veto.
struct DeliveryReceipt {
  Digest logical_id{};
  Digest wire_digest{};
  Byte control_class = 0;
  Digest sender_device_id{};
  Digest recipient_device_id{};
  Digest attempt_id{};
  std::uint64_t epoch = 0;
  ReceiptDisposition disposition = ReceiptDisposition::rejected_auth;
};

inline Bytes encode_delivery_receipt(const DeliveryReceipt& r) {
  Bytes out{'R', 'R', 'E', 'C', '1'};
  auto add = [&](View v) { out.insert(out.end(), v.begin(), v.end()); };
  add(r.logical_id);
  add(r.wire_digest);
  out.push_back(r.control_class);
  add(r.sender_device_id);
  add(r.recipient_device_id);
  add(r.attempt_id);
  codec::append_u64(out, r.epoch);
  out.push_back(static_cast<Byte>(r.disposition));
  return out;
}

inline DeliveryReceipt decode_delivery_receipt(View in) {
  constexpr std::size_t kExpected = 5 + 32 + 32 + 1 + 32 + 32 + 32 + 8 + 1;
  if (in.size() != kExpected || in[0] != 'R' || in[1] != 'R' || in[2] != 'E' || in[3] != 'C' ||
      in[4] != '1') {
    throw Error("malformed RREC1 delivery receipt");
  }
  DeliveryReceipt r{};
  std::size_t off = 5;
  auto take32 = [&](Digest& d) {
    std::copy_n(in.begin() + static_cast<std::ptrdiff_t>(off), 32, d.begin());
    off += 32;
  };
  take32(r.logical_id);
  take32(r.wire_digest);
  r.control_class = in[off++];
  take32(r.sender_device_id);
  take32(r.recipient_device_id);
  take32(r.attempt_id);
  r.epoch = codec::read_u64(in, off);
  const Byte disp = in[off++];
  if (disp < static_cast<Byte>(ReceiptDisposition::accepted) ||
      disp > static_cast<Byte>(ReceiptDisposition::duplicate_accepted)) {
    throw Error("unknown RREC1 receipt disposition");
  }
  r.disposition = static_cast<ReceiptDisposition>(disp);
  return r;
}

// Attempt-bound external elapsed-time evidence required to survive coordinator reboot.
struct ElapsedTimeEvidence {
  Digest attempt_id{};
  std::uint64_t window_started_at = 0;
  std::uint64_t observed_elapsed_s = 0;
  std::uint64_t observed_wall_time = 0;
  std::size_t authority_index = 0;
  crypto::Signature signature{};

  Bytes statement() const {
    Bytes out{'S', 'R', 'T', 'E', '1'};
    out.insert(out.end(), attempt_id.begin(), attempt_id.end());
    codec::append_u64(out, window_started_at);
    codec::append_u64(out, observed_elapsed_s);
    codec::append_u64(out, observed_wall_time);
    codec::append_u64(out, authority_index);
    return out;
  }
};

inline View elapsed_time_context() {
  static constexpr char kDom[] = "sealed.recovery.elapsed-time.v1";
  return {reinterpret_cast<const Byte*>(kDom), sizeof(kDom) - 1};
}

inline View snapshot_context() {
  static constexpr char kDom[] = "sealed.recovery.snapshot.v2";
  return {reinterpret_cast<const Byte*>(kDom), sizeof(kDom) - 1};
}

inline View decision_context(Decision role) {
  std::string_view domain;
  switch (role) {
    case Decision::approve: domain = "sealed.recovery.guardian.v2"; break;
    case Decision::anchor: domain = "sealed.recovery.anchor.v2"; break;
    case Decision::veto: domain = "sealed.recovery.veto.v2"; break;
    case Decision::device_veto: domain = "sealed.recovery.device-veto.v2"; break;
    default: throw Error("unknown recovery role");
  }
  return {reinterpret_cast<const Byte*>(domain.data()), domain.size()};
}

inline std::size_t effective_required_acceptances(const GuardianPolicy& policy) {
  if (policy.alert_devices.empty() || policy.alert_devices.size() > 64) {
    throw Error("invalid alert_devices roster");
  }
  const std::size_t req = (policy.notification.required_acceptances == 0)
                              ? policy.alert_devices.size()
                              : policy.notification.required_acceptances;
  if (req == 0 || req > policy.alert_devices.size()) {
    throw Error("invalid required_acceptances in frozen notification policy");
  }
  return req;
}

struct CanonicalAttempt {
  Digest attempt_id{};
  Digest policy_digest{};
  Digest roster_digest{};
  Bytes challenge;
};

// Canonical domain-separated AttemptId & SGR2 challenge builder.
// Binds: version ("SGR2"), old_root, new_root, policy_digest, roster_digest,
// recovery_epoch, fresh_challenge nonce, anchor, expiry, and SLRR1 digest.
inline CanonicalAttempt build_canonical_attempt(const GuardianPolicy& policy,
                                                const RootRecoveryTransition& tr,
                                                const Digest& nonce) {
  if (policy.guardians.empty() || policy.guardians.size() > 64 || !policy.threshold ||
      policy.threshold > policy.guardians.size() || policy.alert_devices.empty() ||
      policy.alert_devices.size() > 64 || policy.notification.fallback_alert_devices.size() > 64 ||
      policy.notification.time_authority_keys.size() > 16) {
    throw Error("invalid guardian or alert threshold");
  }
  const std::size_t req_accept = effective_required_acceptances(policy);

  std::set<Digest> seen{tr.prev_root_digest, crypto::sha256(tr.new_root_verify_key)};
  auto check_unique_key = [&](const Bytes& vk) -> Digest {
    if (vk.size() != direct::kMlDsaPkBytes) throw Error("invalid recovery key length");
    const auto d = crypto::sha256(vk);
    if (!seen.insert(d).second) throw Error("invalid or overlapping recovery keys");
    (void)crypto::VerificationKey::import_raw(vk);
    return d;
  };

  const Digest anchor_digest = check_unique_key(policy.anchor);

  // 1. Canonical roster digest (guardians + active alert_devices + preauthorized fallback_alert_devices)
  Bytes roster_buf{'S', 'R', 'O', 'S', '2'};
  auto add_to = [](Bytes& dst, View v) { dst.insert(dst.end(), v.begin(), v.end()); };
  codec::append_u64(roster_buf, policy.guardians.size());
  for (const auto& g : policy.guardians) add_to(roster_buf, check_unique_key(g));
  codec::append_u64(roster_buf, policy.alert_devices.size());
  for (const auto& d : policy.alert_devices) add_to(roster_buf, check_unique_key(d));
  codec::append_u64(roster_buf, policy.notification.fallback_alert_devices.size());
  for (const auto& f : policy.notification.fallback_alert_devices) {
    add_to(roster_buf, check_unique_key(f));
  }
  const Digest roster_digest = crypto::sha256(roster_buf);

  // 2. Canonical policy digest (delay, threshold, required_acceptances, clauses, time authorities)
  Bytes pol_buf{'S', 'P', 'O', 'L', '2'};
  codec::append_u64(pol_buf, 604800);
  codec::append_u64(pol_buf, policy.threshold);
  codec::append_u64(pol_buf, req_accept);
  codec::append_u64(pol_buf, policy.clauses.size());
  if (policy.clauses.size() > 64) throw Error("too many guardian clauses");
  for (const auto& clause : policy.clauses) {
    codec::append_u64(pol_buf, clause.minimum);
    codec::append_u64(pol_buf, clause.weights.size());
    std::uint64_t total = 0;
    for (auto [i, weight] : clause.weights) {
      if (!weight || i >= policy.guardians.size()) throw Error("invalid guardian weight");
      total += weight;
      codec::append_u64(pol_buf, i);
      codec::append_u64(pol_buf, weight);
    }
    if (!clause.minimum || clause.minimum > total) throw Error("unsatisfiable guardian clause");
  }
  codec::append_u64(pol_buf, policy.notification.time_authority_keys.size());
  for (const auto& tk : policy.notification.time_authority_keys) {
    if (tk.size() != direct::kMlDsaPkBytes) throw Error("invalid time authority key");
    (void)crypto::VerificationKey::import_raw(tk);
    add_to(pol_buf, crypto::sha256(tk));
  }
  const Digest policy_digest = crypto::sha256(pol_buf);

  const Digest new_root_digest = crypto::sha256(tr.new_root_verify_key);
  const auto slrr1_digest = crypto::sha384(encode_root_recovery_wire(tr));

  // 3. Domain-separated canonical AttemptId
  Bytes aid_pre{'s', 'e', 'a', 'l', 'e', 'd', '.', 'r', 'e', 'c', 'o', 'v', 'e', 'r', 'y', '.',
                'a', 't', 't', 'e', 'm', 'p', 't', '-', 'i', 'd', '.', 'v', '2', 0};
  add_to(aid_pre, View(reinterpret_cast<const Byte*>("SGR2"), 4));
  add_to(aid_pre, tr.account_id);
  add_to(aid_pre, tr.prev_root_digest);
  add_to(aid_pre, new_root_digest);
  add_to(aid_pre, policy_digest);
  add_to(aid_pre, roster_digest);
  codec::append_u64(aid_pre, tr.recovery_epoch);
  add_to(aid_pre, nonce);
  add_to(aid_pre, anchor_digest);
  codec::append_u64(aid_pre, tr.expires_at);
  add_to(aid_pre, slrr1_digest);
  const Digest attempt_id = crypto::sha256(aid_pre);

  // 4. Compact SGR2 challenge wire payload (do NOT distribute transferable SLRR1 sig in alerts).
  Bytes out{'S', 'G', 'R', '2'};
  add_to(out, attempt_id);
  add_to(out, nonce);
  codec::append_u64(out, 604800);
  add_to(out, policy_digest);
  add_to(out, roster_digest);
  add_to(out, tr.account_id);
  codec::append_u64(out, tr.recovery_epoch);
  codec::append_u64(out, tr.expires_at);
  add_to(out, tr.prev_root_digest);
  add_to(out, new_root_digest);
  add_to(out, anchor_digest);
  add_to(out, slrr1_digest);

  return {attempt_id, policy_digest, roster_digest, std::move(out)};
}

inline Bytes recovery_challenge(const GuardianPolicy& policy, const RootRecoveryTransition& tr,
                                const Digest& nonce) {
  return build_canonical_attempt(policy, tr, nonce).challenge;
}

// Parse AttemptId & recovery_epoch out of a verified SGR2 challenge wire payload.
inline bool parse_sgr2_challenge_header(View challenge, Digest& attempt_id_out,
                                        std::uint64_t& epoch_out, std::uint64_t& expires_at_out) {
  // Layout: "SGR2"(4) + attempt_id(32) + nonce(32) + delay(8) + policy_digest(32) +
  //         roster_digest(32) + account_id(32) + epoch(8) + expires_at(8) + ...
  constexpr std::size_t kMinLen = 4 + 32 + 32 + 8 + 32 + 32 + 32 + 8 + 8 + 32 + 32 + 32 + 48;
  if (challenge.size() != kMinLen || challenge[0] != 'S' || challenge[1] != 'G' ||
      challenge[2] != 'R' || challenge[3] != '2') {
    return false;
  }
  std::copy_n(challenge.begin() + 4, 32, attempt_id_out.begin());
  std::size_t off = 4 + 32 + 32 + 8 + 32 + 32 + 32;
  epoch_out = codec::read_u64(challenge, off);
  expires_at_out = codec::read_u64(challenge, off);
  return true;
}

template <class Clock = std::chrono::steady_clock>
class GuardedRecovery {
  static_assert(Clock::is_steady);

 public:
  enum class State : Byte {
    notifying = 0,  // enqueuing alerts, collecting authenticated receipts & approvals
    pending = 1,    // receipts + anchor + guardian quorum satisfied; 604,800 s veto window active
    vetoed = 2,     // unilateral owner/device veto committed (terminal)
    applied = 3,    // root rotation committed (terminal)
    expired = 4     // expired, clock rolled back, or authority invalidated (terminal)
  };

  GuardedRecovery(PeerIdentityPin pin, GuardianPolicy policy, RootRecoveryTransition tr,
                  std::uint64_t now)
      : pin_(std::move(pin)), policy_(std::move(policy)), tr_(std::move(tr)), last_(now) {
    validate_transition(now);
    auto random = crypto::random_secret(nonce_.size());
    std::copy_n(random.view().begin(), nonce_.size(), nonce_.begin());
    auto built = build_canonical_attempt(policy_, tr_, nonce_);
    attempt_id_ = built.attempt_id;
    policy_digest_ = built.policy_digest;
    roster_digest_ = built.roster_digest;
    challenge_ = std::move(built.challenge);
    required_acceptances_ = effective_required_acceptances(policy_);
  }

  GuardedRecovery(const GuardedRecovery&) = delete;
  GuardedRecovery& operator=(const GuardedRecovery&) = delete;

  State state() const noexcept {
    std::lock_guard lk(mu_);
    return state_;
  }
  View challenge() const noexcept { return challenge_; }
  const Digest& attempt_id() const noexcept { return attempt_id_; }
  const Digest& policy_digest() const noexcept { return policy_digest_; }
  const Digest& roster_digest() const noexcept { return roster_digest_; }
  const Digest& nonce() const noexcept { return nonce_; }
  const PeerIdentityPin& identity() const noexcept { return pin_; }
  std::size_t enqueued_count() const noexcept {
    std::lock_guard lk(mu_);
    return enqueued_.size();
  }
  std::size_t accepted_receipt_count() const noexcept {
    std::lock_guard lk(mu_);
    return accepted_receipts_.size();
  }
  std::size_t required_acceptances() const noexcept { return required_acceptances_; }
  bool approvals_satisfied() const noexcept {
    std::lock_guard lk(mu_);
    return approvals_satisfied_locked();
  }
  bool needs_external_time_evidence() const noexcept {
    std::lock_guard lk(mu_);
    return rebooted_ && !external_time_verified_;
  }
  std::uint64_t window_started_at() const noexcept {
    std::lock_guard lk(mu_);
    return window_started_at_;
  }
  std::uint64_t earliest_apply_at() const noexcept {
    std::lock_guard lk(mu_);
    return earliest_;
  }

  // Mark an active alert_device explicitly lost/unreachable. If preauthorized
  // fallback_alert_devices were frozen at enrollment, notify() will attempt them
  // without EVER lowering required_acceptances_. If no fallback can cover the
  // frozen required_acceptances_, recovery remains paused (fail-closed).
  void mark_active_device_lost(const Digest& device_id) {
    std::lock_guard lk(mu_);
    lost_active_devices_.insert(device_id);
  }

  // Enqueue the complete notice on authenticated channels to every active endpoint
  // (and preauthorized fallback endpoints if active endpoints are lost).
  // Enqueue success is tracked separately in enqueued_ and NEVER starts the
  // 604,800-second veto window! Wait for authenticated D2b return receipts via
  // record_authenticated_receipt() plus required approvals.
  using Route = std::function<direct::DirectSession*(const Digest&)>;
  using Queue = std::function<bool(const Digest&, View)>;
  void notify(const Route& route, const Queue& enqueue, std::uint64_t now) {
    std::lock_guard lk(mu_);
    check_time_locked(now);
    if (state_ != State::notifying || dispatching_) throw Error("notification unavailable");
    struct Reset {
      bool& flag;
      ~Reset() { flag = false; }
    } reset{dispatching_};
    dispatching_ = true;

    auto dispatch_to = [&](const Bytes& vk) {
      if (state_ != State::notifying) return;
      const auto d = direct::derive_device_id(vk);
      if (enqueued_.contains(d) || accepted_receipts_.contains(d)) return;
      auto* session = route(d);
      if (!session) return;
      if (session->peer_device_id() != d) throw Error("alert route mismatch");
      // Cache exact encrypted D2b wire record across enqueue retries; never rewind ratchet.
      auto& wire = notices_[d];
      if (wire.empty()) wire = session->encrypt_message(challenge_);
      if (enqueue(d, wire)) enqueued_.insert(d);
    };

    // Always attempt notification to every non-lost active endpoint!
    for (const auto& vk : policy_.alert_devices) {
      const auto d = direct::derive_device_id(vk);
      if (lost_active_devices_.contains(d)) continue;
      dispatch_to(vk);
    }
    // If active devices were lost, attempt independent preauthorized fallback routes
    // frozen at enrollment (never lowers required_acceptances_).
    if (!lost_active_devices_.empty()) {
      for (const auto& fvk : policy_.notification.fallback_alert_devices) {
        dispatch_to(fvk);
      }
    }
  }

  // Helper to obtain the exact cached wire digest for a notified device.
  std::optional<Digest> notice_wire_digest(const Digest& device_id) const {
    std::lock_guard lk(mu_);
    auto it = notices_.find(device_id);
    if (it == notices_.end() || it->second.empty()) return std::nullopt;
    return crypto::sha256(it->second);
  }

  // Record an authenticated recipient delivery receipt decrypted over the peer's
  // D2b DirectSession. Keeps notification acceptance strictly distinct from veto
  // commitment. Starts the 604,800-second window ONLY once BOTH frozen acceptance
  // evidence AND required approvals exist!
  void record_authenticated_receipt(const DeliveryReceipt& receipt,
                                    const direct::DirectSession& authenticated_session,
                                    std::uint64_t now) {
    std::lock_guard lk(mu_);
    check_time_locked(now);
    if (state_ != State::notifying && state_ != State::pending) {
      throw Error("attempt not accepting delivery receipts");
    }
    if (receipt.disposition != ReceiptDisposition::accepted &&
        receipt.disposition != ReceiptDisposition::duplicate_accepted) {
      throw Error("delivery receipt disposition not accepted");
    }
    if (receipt.attempt_id != attempt_id_ || receipt.epoch != tr_.recovery_epoch) {
      throw Error("delivery receipt attempt or epoch mismatch");
    }
    if (receipt.recipient_device_id != authenticated_session.peer_device_id() ||
        receipt.sender_device_id != authenticated_session.local_device_id()) {
      throw Error("delivery receipt session identity mismatch");
    }
    if (!is_authorized_alert_recipient_locked(receipt.recipient_device_id)) {
      throw Error("delivery receipt from unauthorized recipient");
    }
    auto nit = notices_.find(receipt.recipient_device_id);
    if (nit == notices_.end() || nit->second.empty() ||
        crypto::sha256(nit->second) != receipt.wire_digest) {
      throw Error("delivery receipt wire digest mismatch");
    }
    accepted_receipts_.insert(receipt.recipient_device_id);
    enqueued_.insert(receipt.recipient_device_id);
    maybe_start_window_locked(now);
  }

  // Submit a guardian approval, physical anchor approval, owner root veto, or
  // enrolled owner device veto. Returns explicit SubmitStatus (including
  // SubmitStatus::late_veto_after_finalization if a veto arrives after apply()).
  SubmitStatus submit_checked(Decision role, std::size_t index, View signature,
                              std::uint64_t now) {
    std::lock_guard lk(mu_);
    const bool veto = (role == Decision::veto || role == Decision::device_veto);
    if (state_ == State::applied) {
      if (veto) return SubmitStatus::late_veto_after_finalization;
      throw Error("attempt already closed");
    }
    check_time_locked(now);
    if (state_ != State::pending && state_ != State::notifying) {
      throw Error("attempt not accepting votes");
    }
    if ((role == Decision::veto || role == Decision::anchor) && index != 0) {
      throw Error("unexpected signer index");
    }
    const Bytes& vk = resolve_signer_key_locked(role, index);
    if (!crypto::VerificationKey::import_raw(vk).verify(challenge_, decision_context(role),
                                                        signature)) {
      throw Error("invalid recovery vote");
    }
    if (veto) {
      state_ = State::vetoed;
      return SubmitStatus::vetoed;
    }
    if (role == Decision::anchor) {
      anchor_ = true;
    } else {
      votes_.insert(index);
    }
    maybe_start_window_locked(now);
    return SubmitStatus::accepted;
  }

  // Backward-compatible throwing submit wrapper (throws explicit
  // "late_veto_after_finalization" error if a veto arrives after apply()).
  void submit(Decision role, std::size_t index, View signature, std::uint64_t now) {
    const auto st = submit_checked(role, index, signature, now);
    if (st == SubmitStatus::late_veto_after_finalization) {
      throw Error("late_veto_after_finalization: recovery already applied");
    }
  }

  // Verify and attach attempt-bound external elapsed-time evidence (required
  // after coordinator reboot because local steady_clock cannot survive reboot).
  void supply_elapsed_time_evidence(const ElapsedTimeEvidence& ev, std::uint64_t now) {
    std::lock_guard lk(mu_);
    check_time_locked(now);
    if (state_ != State::pending) throw Error("window not active for elapsed-time evidence");
    if (ev.attempt_id != attempt_id_ || ev.window_started_at != window_started_at_) {
      throw Error("elapsed-time evidence attempt mismatch");
    }
    if (ev.authority_index >= policy_.notification.time_authority_keys.size()) {
      throw Error("unknown time authority key");
    }
    if (ev.observed_wall_time < window_started_at_ || ev.observed_wall_time > tr_.expires_at ||
        ev.observed_wall_time > now) {
      throw Error("elapsed-time evidence timestamp out of bounds");
    }
    const auto& auth_vk = policy_.notification.time_authority_keys[ev.authority_index];
    if (!crypto::VerificationKey::import_raw(auth_vk).verify(ev.statement(), elapsed_time_context(),
                                                             ev.signature)) {
      throw Error("invalid elapsed-time evidence signature");
    }
    if (ev.observed_elapsed_s >= delay && ev.observed_wall_time >= earliest_) {
      external_time_verified_ = true;
    }
  }

  // Commit recovery transition ONLY when:
  //   - state == pending (notifying, vetoed, applied, expired all fail closed)
  //   - frozen acceptance receipts + anchor + guardian threshold + all clauses satisfied
  //   - >= 604,800 seconds elapsed on wall clock AND monotonic clock (or verified
  //     attempt-bound external elapsed-time evidence after reboot!)
  //   - underlying SLRR1 transition still verifies cleanly at `now`
  void apply(std::uint64_t now) {
    std::lock_guard lk(mu_);
    check_time_locked(now);
    if (state_ != State::pending || !approvals_satisfied_locked() ||
        accepted_receipts_.size() < required_acceptances_) {
      throw Error("recovery authorization incomplete");
    }
    if (now < earliest_) {
      throw Error("recovery veto window still active");
    }
    if (rebooted_) {
      if (!external_time_verified_) {
        throw Error("reboot elapsed-time evidence unavailable");
      }
    } else {
      if (Clock::now() - start_ < std::chrono::seconds(delay)) {
        throw Error("monotonic veto window still active");
      }
    }
    if (!verify_root_recovery(tr_, pin_.recovery_verify_key, pin_.active_root_verify_key,
                              pin_.recovery_epoch, now)) {
      state_ = State::expired;
      throw Error("recovery authority invalidated");
    }
    pin_.apply_recovery(tr_, now);
    state_ = State::applied;
  }

  // Deterministic tie-breaker when a veto and apply arrive concurrently at the
  // deadline: if an optional valid veto is present before finalization commits,
  // veto ALWAYS wins! If veto signature is invalid, fails closed (never applies!).
  SubmitStatus apply_or_veto_atomic(std::uint64_t now,
                                    std::optional<std::tuple<Decision, std::size_t, View>> veto_opt) {
    if (veto_opt) {
      const auto& [role, idx, sig] = *veto_opt;
      if (role != Decision::veto && role != Decision::device_veto) {
        throw Error("apply_or_veto_atomic expects a veto role");
      }
      return submit_checked(role, idx, sig, now);
    }
    apply(now);
    return SubmitStatus::accepted;
  }

  // Persist authenticated, crash-safe recovery state snapshot atomically.
  void save_state(const std::filesystem::path& path, const crypto::SigningKey& state_key) const {
    std::lock_guard lk(mu_);
    Bytes body = encode_snapshot_body_locked();
    auto sig = state_key.sign(body, snapshot_context());
    Bytes file;
    codec::append_u32(file, static_cast<std::uint32_t>(body.size()));
    file.insert(file.end(), body.begin(), body.end());
    codec::append_u32(file, static_cast<std::uint32_t>(sig.size()));
    file.insert(file.end(), sig.begin(), sig.end());
    fs_atomic::write_file_atomic(path, file);
  }

  // Reload recovery state after coordinator reboot. Marks `rebooted_ = true`,
  // invalidating local monotonic elapsed time so apply() fails closed until
  // signed attempt-bound ElapsedTimeEvidence is supplied!
  static std::unique_ptr<GuardedRecovery> load_after_reboot(
      const std::filesystem::path& path, PeerIdentityPin pin, GuardianPolicy policy,
      RootRecoveryTransition tr, View state_verify_key, std::uint64_t now) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw Error("recovery state snapshot missing");
    Bytes file((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    std::size_t off = 0;
    const auto body_len = codec::read_u32(file, off);
    if (off + body_len > file.size()) throw Error("truncated recovery snapshot body");
    View body(file.data() + off, body_len);
    off += body_len;
    const auto sig_len = codec::read_u32(file, off);
    if (off + sig_len != file.size()) throw Error("truncated recovery snapshot signature");
    View sig(file.data() + off, sig_len);
    if (!crypto::VerificationKey::import_raw(state_verify_key)
             .verify(body, snapshot_context(), sig)) {
      throw Error("recovery snapshot signature invalid");
    }

    auto g = std::unique_ptr<GuardedRecovery>(
        new GuardedRecovery(std::move(pin), std::move(policy), std::move(tr), now, body));
    return g;
  }

 private:
  static constexpr std::uint64_t delay = 7 * 86400;

  GuardedRecovery(PeerIdentityPin pin, GuardianPolicy policy, RootRecoveryTransition tr,
                  std::uint64_t now, View snapshot_body)
      : pin_(std::move(pin)), policy_(std::move(policy)), tr_(std::move(tr)), last_(now) {
    std::size_t off = 0;
    if (snapshot_body.size() < 4 || snapshot_body[0] != 'S' || snapshot_body[1] != 'G' ||
        snapshot_body[2] != 'S' || snapshot_body[3] != '2') {
      throw Error("malformed recovery snapshot magic");
    }
    off = 4;
    auto read32 = [&](Digest& d) {
      if (off + 32 > snapshot_body.size()) throw Error("truncated snapshot digest");
      std::copy_n(snapshot_body.begin() + static_cast<std::ptrdiff_t>(off), 32, d.begin());
      off += 32;
    };
    Digest saved_aid{};
    read32(saved_aid);
    read32(nonce_);
    auto built = build_canonical_attempt(policy_, tr_, nonce_);
    if (built.attempt_id != saved_aid) {
      throw Error("recovery snapshot conflicts with policy or transition");
    }
    attempt_id_ = built.attempt_id;
    policy_digest_ = built.policy_digest;
    roster_digest_ = built.roster_digest;
    challenge_ = std::move(built.challenge);
    required_acceptances_ = effective_required_acceptances(policy_);

    auto read_byte = [&]() -> Byte {
      if (off >= snapshot_body.size()) throw Error("truncated snapshot byte");
      return snapshot_body[off++];
    };
    const auto saved_state = static_cast<State>(read_byte());
    const auto saved_last = codec::read_u64(snapshot_body, off);
    window_started_at_ = codec::read_u64(snapshot_body, off);
    earliest_ = codec::read_u64(snapshot_body, off);
    anchor_ = (read_byte() != 0);
    const auto n_votes = codec::read_u32(snapshot_body, off);
    for (std::uint32_t i = 0; i < n_votes; ++i) {
      votes_.insert(static_cast<std::size_t>(codec::read_u64(snapshot_body, off)));
    }
    const auto n_acc = codec::read_u32(snapshot_body, off);
    for (std::uint32_t i = 0; i < n_acc; ++i) {
      Digest d{};
      read32(d);
      accepted_receipts_.insert(d);
      enqueued_.insert(d);
    }
    const auto n_notices = codec::read_u32(snapshot_body, off);
    for (std::uint32_t i = 0; i < n_notices; ++i) {
      Digest d{};
      read32(d);
      const auto wlen = codec::read_u32(snapshot_body, off);
      if (off + wlen > snapshot_body.size()) throw Error("truncated snapshot notice");
      notices_[d] = Bytes(snapshot_body.begin() + static_cast<std::ptrdiff_t>(off),
                          snapshot_body.begin() + static_cast<std::ptrdiff_t>(off + wlen));
      off += wlen;
    }
    if (off != snapshot_body.size()) throw Error("trailing bytes in recovery snapshot");

    state_ = saved_state;
    rebooted_ = true;
    external_time_verified_ = false;
    if (state_ != State::applied && state_ != State::vetoed && state_ != State::expired) {
      if (now < saved_last || now > tr_.expires_at) {
        state_ = State::expired;
        throw Error("recovery clock rollback or expiry across reboot");
      }
      last_ = now;
    } else {
      last_ = std::max(saved_last, now);
    }
  }

  Bytes encode_snapshot_body_locked() const {
    Bytes out{'S', 'G', 'S', '2'};
    out.insert(out.end(), attempt_id_.begin(), attempt_id_.end());
    out.insert(out.end(), nonce_.begin(), nonce_.end());
    out.push_back(static_cast<Byte>(state_));
    codec::append_u64(out, last_);
    codec::append_u64(out, window_started_at_);
    codec::append_u64(out, earliest_);
    out.push_back(anchor_ ? 1 : 0);
    codec::append_u32(out, static_cast<std::uint32_t>(votes_.size()));
    for (auto idx : votes_) codec::append_u64(out, idx);
    codec::append_u32(out, static_cast<std::uint32_t>(accepted_receipts_.size()));
    for (const auto& d : accepted_receipts_) out.insert(out.end(), d.begin(), d.end());
    codec::append_u32(out, static_cast<std::uint32_t>(notices_.size()));
    for (const auto& [d, w] : notices_) {
      out.insert(out.end(), d.begin(), d.end());
      codec::append_u32(out, static_cast<std::uint32_t>(w.size()));
      out.insert(out.end(), w.begin(), w.end());
    }
    return out;
  }

  void validate_transition(std::uint64_t now) const {
    if (tr_.account_id != pin_.account_id || tr_.recovery_epoch <= pin_.recovery_epoch ||
        tr_.recovery_epoch - pin_.recovery_epoch != 1 || tr_.expires_at < now ||
        tr_.expires_at - now < delay ||
        !verify_root_recovery(tr_, pin_.recovery_verify_key, pin_.active_root_verify_key,
                              pin_.recovery_epoch, now)) {
      throw Error("invalid or short-lived recovery transition");
    }
  }

  bool is_authorized_alert_recipient_locked(const Digest& dev_id) const {
    for (const auto& vk : policy_.alert_devices) {
      if (direct::derive_device_id(vk) == dev_id) return true;
    }
    if (!lost_active_devices_.empty()) {
      for (const auto& fvk : policy_.notification.fallback_alert_devices) {
        if (direct::derive_device_id(fvk) == dev_id) return true;
      }
    }
    return false;
  }

  const Bytes& resolve_signer_key_locked(Decision role, std::size_t index) const {
    if (role == Decision::approve) return policy_.guardians.at(index);
    if (role == Decision::anchor) return policy_.anchor;
    if (role == Decision::veto) return pin_.active_root_verify_key;
    // device_veto: index 0..alert_devices.size()-1 are active devices;
    // indices beyond that map to preauthorized fallback_alert_devices!
    if (index < policy_.alert_devices.size()) return policy_.alert_devices[index];
    const std::size_t fb_idx = index - policy_.alert_devices.size();
    return policy_.notification.fallback_alert_devices.at(fb_idx);
  }

  bool approvals_satisfied_locked() const noexcept {
    if (!anchor_ || votes_.size() < policy_.threshold) return false;
    for (const auto& clause : policy_.clauses) {
      if (!clause.satisfied(votes_)) return false;
    }
    return true;
  }

  void maybe_start_window_locked(std::uint64_t now) {
    if (state_ != State::notifying) return;
    if (accepted_receipts_.size() < required_acceptances_) return;
    if (!approvals_satisfied_locked()) return;
    if (tr_.expires_at < now || tr_.expires_at - now < delay) {
      state_ = State::expired;
      throw Error("insufficient time for veto");
    }
    window_started_at_ = now;
    earliest_ = now + delay;
    start_ = Clock::now();
    state_ = State::pending;
  }

  void check_time_locked(std::uint64_t now) {
    if (state_ == State::applied || state_ == State::vetoed || state_ == State::expired) {
      throw Error("attempt already closed");
    }
    if (now < last_ || now > tr_.expires_at) {
      state_ = State::expired;
      throw Error("recovery clock rollback or expiry");
    }
    last_ = now;
  }

  mutable std::mutex mu_;
  PeerIdentityPin pin_;
  GuardianPolicy policy_;
  RootRecoveryTransition tr_;
  Digest nonce_{};
  Digest attempt_id_{};
  Digest policy_digest_{};
  Digest roster_digest_{};
  Bytes challenge_;
  std::size_t required_acceptances_ = 0;
  std::uint64_t last_ = 0;
  std::uint64_t window_started_at_ = 0;
  std::uint64_t earliest_ = 0;
  typename Clock::time_point start_{};
  bool rebooted_ = false;
  bool external_time_verified_ = false;
  std::map<Digest, Bytes> notices_;
  std::set<Digest> enqueued_;
  std::set<Digest> accepted_receipts_;
  std::set<Digest> lost_active_devices_;
  std::set<std::size_t> votes_;
  bool anchor_ = false;
  bool dispatching_ = false;
  State state_ = State::notifying;
};

}  // namespace sealed::recovery
