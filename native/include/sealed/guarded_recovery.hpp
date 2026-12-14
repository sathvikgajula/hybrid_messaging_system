#pragma once

#include "sealed/recovery.hpp"
#include "sealed/codec.hpp"
#include "sealed/direct_session.hpp"

#include <algorithm>
#include <chrono>
#include <functional>
#include <map>
#include <set>

namespace sealed::recovery {

// One pending transition in a trusted, single-writer coordinator. Destruction
// abandons the attempt. A new coordinator always generates a fresh challenge.
// No legacy wire format or peer policy is silently upgraded.
// All clauses must pass. Unit-weight OR clauses encode monotone CNF.
// Indices are zero-based, sorted by the map and bound into the challenge.
struct GuardianClause {
  std::uint32_t minimum;
  std::map<std::size_t,std::uint16_t> weights;
  bool satisfied(const std::set<std::size_t>& voters) const {
    std::uint64_t count=0;
    for (auto [i,weight]:weights) if (voters.contains(i)) count+=weight;
    return count>=minimum;
  }
};
struct GuardianPolicy {
  std::vector<Bytes> guardians;        // verified ML-DSA-65 public keys, in enrollment order
  std::size_t threshold = 0;
  Bytes anchor;                        // separate signing key, custody checked out of band
  std::vector<Bytes> alert_devices;    // trusted roster of owner device verification keys
  std::vector<GuardianClause> clauses{};
};

enum class Decision { approve, anchor, veto, device_veto };

inline View decision_context(Decision role) {
  std::string_view domain;
  switch (role) {
    case Decision::approve: domain = "sealed.recovery.guardian.v1"; break;
    case Decision::anchor: domain = "sealed.recovery.anchor.v1"; break;
    case Decision::veto: domain = "sealed.recovery.veto.v1"; break;
    case Decision::device_veto: domain = "sealed.recovery.device-veto.v1"; break;
    default: throw Error("unknown recovery role");
  }
  return {reinterpret_cast<const Byte*>(domain.data()), domain.size()};
}

// A sender must verify the transition, roster and account shown to the signer.
// The challenge binds every role to the same signed SLRR1 and enrollment policy.
inline Bytes recovery_challenge(const GuardianPolicy& policy, const RootRecoveryTransition& tr,
                                const Digest& nonce) {
  if (policy.guardians.empty() || policy.guardians.size() > 64 || !policy.threshold ||
      policy.threshold > policy.guardians.size() || policy.alert_devices.empty() ||
      policy.alert_devices.size() > 64) throw Error("invalid guardian or alert threshold");
  Bytes out{'S','G','R','1'};
  auto add = [&](View v) { out.insert(out.end(), v.begin(), v.end()); };
  add(nonce);
  codec::append_u64(out, 604800);
  codec::append_u64(out, policy.threshold);
  codec::append_u64(out, policy.guardians.size());
  std::set<Digest> seen{tr.prev_root_digest, crypto::sha256(tr.new_root_verify_key)};
  auto key = [&](const Bytes& vk) {
    if (vk.size() != direct::kMlDsaPkBytes || !seen.insert(crypto::sha256(vk)).second)
      throw Error("invalid or overlapping recovery keys");
    (void)crypto::VerificationKey::import_raw(vk);
    add(crypto::sha256(vk));
  };
  key(policy.anchor);
  for (const auto& guardian : policy.guardians) key(guardian);
  codec::append_u64(out, policy.alert_devices.size());
  for (const auto& device : policy.alert_devices) key(device);
  if (!policy.clauses.empty()) {
    if (policy.clauses.size()>64) throw Error("too many guardian clauses");
    // Fixed-sized digest avoids enlarging radio alerts for complex policies.
    Bytes rules{'G','C','N','1'};
    codec::append_u64(rules,policy.clauses.size());
    for (const auto& clause:policy.clauses) {
      codec::append_u64(rules,clause.minimum);
      codec::append_u64(rules,clause.weights.size());
      std::uint64_t total=0;
      for (auto [i,weight]:clause.weights) {
        if (!weight || i>=policy.guardians.size()) throw Error("invalid guardian weight");
        total+=weight;
        codec::append_u64(rules,i);
        codec::append_u64(rules,weight);
      }
      if (!clause.minimum || clause.minimum>total) throw Error("unsatisfiable guardian clause");
    }
    add(crypto::sha384(rules));
  }
  // Do not distribute a transferable SLRR1 authorization in an alert.
  add(tr.account_id);
  codec::append_u64(out, tr.recovery_epoch);
  codec::append_u64(out, tr.expires_at);
  add(tr.prev_root_digest);
  add(crypto::sha256(tr.new_root_verify_key));
  add(crypto::sha384(encode_root_recovery_wire(tr)));
  return out;
}

template<class Clock = std::chrono::steady_clock>
class GuardedRecovery {
  static_assert(Clock::is_steady);
 public:
  enum class State { notifying, pending, vetoed, applied, expired };
  GuardedRecovery(PeerIdentityPin pin, GuardianPolicy policy, RootRecoveryTransition tr,
                  std::uint64_t now)
      : pin_(std::move(pin)), policy_(std::move(policy)), tr_(std::move(tr)), last_(now) {
    if (tr_.account_id != pin_.account_id || tr_.recovery_epoch <= pin_.recovery_epoch ||
        tr_.recovery_epoch - pin_.recovery_epoch != 1 || tr_.expires_at < now ||
        tr_.expires_at - now < delay ||
        !verify_root_recovery(tr_, pin_.recovery_verify_key, pin_.active_root_verify_key,
                              pin_.recovery_epoch, now))
      throw Error("invalid or short-lived recovery transition");
    auto random = crypto::random_secret(nonce_.size());
    std::copy_n(random.view().begin(), nonce_.size(), nonce_.begin());
    challenge_ = recovery_challenge(policy_, tr_, nonce_);
  }
  GuardedRecovery(const GuardedRecovery&) = delete;
  GuardedRecovery& operator=(const GuardedRecovery&) = delete;
  State state() const noexcept { return state_; }
  View challenge() const noexcept { return challenge_; }
  const Digest& nonce() const noexcept { return nonce_; }
  const PeerIdentityPin& identity() const noexcept { return pin_; }

  // The adapter must enqueue the complete notice on authenticated channels.
  // Retry failed destinations. Acceptance by the queue is not proof of display.
  using Route = std::function<direct::DirectSession*(const Digest&)>;
  using Queue = std::function<bool(const Digest&, View)>;
  void notify(const Route& route, const Queue& enqueue, std::uint64_t now) {
    check_time(now);
    if (state_ != State::notifying || dispatching_) throw Error("notification unavailable");
    struct Reset { bool& flag; ~Reset() { flag = false; } } reset{dispatching_};
    dispatching_ = true;
    for (const auto& vk : policy_.alert_devices) {
      if (state_ != State::notifying) return;
      const auto d = direct::derive_device_id(vk);
      if (sent_.contains(d)) continue;
      auto* session = route(d);
      if (!session) continue;
      if (session->peer_device_id() != d) throw Error("alert route mismatch");
      // Cache the exact encrypted record on enqueue failure. Never rewind a ratchet.
      auto& wire = notices_[d];
      if (wire.empty()) wire = session->encrypt_message(challenge_);
      if (enqueue(d, wire)) sent_.insert(d);
    }
    if (state_ != State::notifying || sent_.size() != policy_.alert_devices.size()) return;
    if (tr_.expires_at - now < delay) {
      state_ = State::expired;
      throw Error("insufficient time for veto");
    }
    start_ = Clock::now();
    earliest_ = now + delay;
    state_ = State::pending;
  }

  void submit(Decision role, std::size_t index, View signature, std::uint64_t now) {
    check_time(now);
    const bool veto = role == Decision::veto || role == Decision::device_veto;
    if (state_ != State::pending && !(state_ == State::notifying && veto))
      throw Error("attempt not accepting votes");
    if ((role == Decision::veto || role == Decision::anchor) && index != 0) throw Error("unexpected signer index");
    const Bytes& vk = role == Decision::approve ? policy_.guardians.at(index)
                      : role == Decision::device_veto ? policy_.alert_devices.at(index)
                      : role == Decision::anchor ? policy_.anchor : pin_.active_root_verify_key;
    if (!crypto::VerificationKey::import_raw(vk).verify(challenge_, decision_context(role), signature))
      throw Error("invalid recovery vote");
    if (veto) state_ = State::vetoed;
    else if (role == Decision::anchor) anchor_ = true;
    else votes_.insert(index);
  }

  void apply(std::uint64_t now) {
    check_time(now);
    if (state_ != State::pending || !anchor_ || votes_.size() < policy_.threshold ||
        now < earliest_ || Clock::now() - start_ < std::chrono::seconds(delay))
      throw Error("recovery authorization incomplete");
    for (const auto& clause:policy_.clauses)
      if (!clause.satisfied(votes_)) throw Error("guardian access rule incomplete");
    pin_.apply_recovery(tr_, now);
    state_ = State::applied;
  }

 private:
  static constexpr std::uint64_t delay = 7 * 86400;
  void check_time(std::uint64_t now) {
    if (state_ == State::applied || state_ == State::vetoed || state_ == State::expired)
      throw Error("attempt already closed");
    if (now < last_ || now > tr_.expires_at) {
      state_ = State::expired;
      throw Error("recovery clock rollback or expiry");
    }
    last_ = now;
  }
  PeerIdentityPin pin_;
  GuardianPolicy policy_;
  RootRecoveryTransition tr_;
  Digest nonce_{};
  Bytes challenge_;
  std::uint64_t last_, earliest_ = 0;
  typename Clock::time_point start_{};
  std::map<Digest, Bytes> notices_;
  std::set<Digest> sent_;
  std::set<std::size_t> votes_;
  bool anchor_ = false, dispatching_ = false;
  State state_ = State::notifying;
};
}  // namespace sealed::recovery
