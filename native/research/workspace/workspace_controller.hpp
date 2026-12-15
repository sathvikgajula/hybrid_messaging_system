#pragma once
// P1: Strictly Separated Workspace Authority Roles:
//   1. `LocalPreviewWorker`: untrusted speculative UI predictor. Has ZERO network
//      handles, ZERO signing/decryption keys, ZERO recovery/veto approvals, and
//      ZERO access to policy/account history! Produces ONLY `PreviewFrame` marked
//      `unverified_preview = true`.
//   2. `WorkspaceCommitteeVerifier`: authoritative single-writer committee state
//      machine enforcing exact 16-slot kernel constraints, single-writer parent
//      consumption, idempotency cache (same ID + same digest -> cached cert; same
//      ID + changed digest -> fail closed), active committee epoch binding
//      (retiring old committees cleanly on handoff), and ML-DSA-65 threshold cert.
//   3. `TrustedController`: holds authoritative certified state, renders
//      security-critical UI (`SecurityStatusSurface`) strictly OUTSIDE the
//      speculative preview surface, rolls back any mismatched `PreviewFrame` on
//      certified commit, and emits external side effects ONLY into `committed_outbox_`
//      after `verify_workspace_cert` succeeds!

#include "workspace_kernel.hpp"

#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace sealed::research::workspace {

// Sanitized, non-secret local UI observation passed to `LocalPreviewWorker`.
// Contains ZERO keys, ZERO network handles, ZERO approval/recovery state, ZERO history!
struct PreviewObservation {
  std::array<std::uint16_t, kSlotCount> visible_slots{};
  std::size_t pending_slot = 0;
  std::uint16_t pending_value = 0;
};

struct PreviewFrame {
  bool unverified_preview = true;  // ALWAYS true for speculative frames!
  bool abstained = false;
  std::array<std::uint16_t, kSlotCount> predicted_slots{};
  double confidence = 0.0;
};

// Abstract untrusted speculative preview worker interface (P1 & P2).
class LocalPreviewWorker {
 public:
  virtual ~LocalPreviewWorker() = default;
  virtual PreviewFrame speculate(const PreviewObservation& obs) = 0;
};

// Security-critical UI surface rendered STRICTLY by `TrustedController` — NEVER
// driven or modified by `LocalPreviewWorker`!
struct SecurityStatusSurface {
  std::uint64_t active_committee_epoch = 0;
  Digest active_committee_id{};
  bool recovery_alert_active = false;
  bool recovery_vetoed = false;
  bool preview_active = false;
  bool preview_speculative_badge = false;
};

// Authoritative committee service enforcing single-writer parent consumption,
// active committee binding (rejecting stale/retired committees & partial handoffs),
// idempotency cache, and threshold ML-DSA-65 certification.
class WorkspaceCommitteeVerifier {
  WorkspacePolicy policy_;
  Roster active_roster_;
  Digest active_committee_id_{};
  std::uint64_t active_committee_epoch_ = 1;
  Index quorum_needed_ = 0;
  std::vector<const Key*> committee_keys_;  // test-fixture committee signers for active epoch
  bool handoff_in_progress_ = false;

  WorkspaceState head_state_{};
  std::uint64_t head_epoch_ = 0;
  std::set<std::pair<std::uint64_t, Digest>> consumed_parents_;

  struct IdempRecord {
    Digest intent_digest{};
    WorkspaceCert cert{};
    WorkspaceState resulting_state{};
  };
  std::map<Digest, IdempRecord> idemp_cache_;
  std::set<Digest> retired_committees_;

 public:
  WorkspaceCommitteeVerifier(WorkspacePolicy policy, Roster initial_roster,
                             Digest initial_committee_id, std::uint64_t initial_committee_epoch,
                             Index quorum_needed, std::vector<const Key*> initial_keys,
                             WorkspaceState genesis_state)
      : policy_(std::move(policy)),
        active_roster_(std::move(initial_roster)),
        active_committee_id_(initial_committee_id),
        active_committee_epoch_(initial_committee_epoch),
        quorum_needed_(quorum_needed),
        committee_keys_(std::move(initial_keys)),
        head_state_(std::move(genesis_state)) {
    require(quorum_needed_ > 0 && quorum_needed_ <= active_roster_.size() &&
            committee_keys_.size() == active_roster_.size());
  }

  const WorkspacePolicy& policy() const noexcept { return policy_; }
  const Roster& active_roster() const noexcept { return active_roster_; }
  const Digest& active_committee_id() const noexcept { return active_committee_id_; }
  std::uint64_t active_committee_epoch() const noexcept { return active_committee_epoch_; }
  Index quorum_needed() const noexcept { return quorum_needed_; }
  const WorkspaceState& head_state() const noexcept { return head_state_; }
  std::uint64_t head_epoch() const noexcept { return head_epoch_; }
  bool is_committee_retired(const Digest& cid) const { return retired_committees_.contains(cid); }

  // Partial handoff state: while a committee handoff is incomplete, writes fail closed!
  void begin_handoff() { handoff_in_progress_ = true; }
  void abort_handoff() { handoff_in_progress_ = false; }

  void complete_handoff(Roster next_roster, Digest next_committee_id,
                        std::uint64_t next_committee_epoch, Index next_quorum,
                        std::vector<const Key*> next_keys) {
    require(next_committee_epoch == active_committee_epoch_ + 1);
    require(next_committee_id != active_committee_id_);
    require(next_quorum > 0 && next_quorum <= next_roster.size() &&
            next_keys.size() == next_roster.size());
    retired_committees_.insert(active_committee_id_);
    active_roster_ = std::move(next_roster);
    active_committee_id_ = next_committee_id;
    active_committee_epoch_ = next_committee_epoch;
    quorum_needed_ = next_quorum;
    committee_keys_ = std::move(next_keys);
    handoff_in_progress_ = false;
  }

  // Produce a stale/forged certificate signed by an arbitrary (e.g., retired) committee
  // for negative testing against `TrustedController::commit_certified`.
  static WorkspaceCert sign_cert_with_committee(const WorkspacePolicy& pol,
                                                const Digest& committee_id,
                                                std::uint64_t committee_epoch,
                                                const WorkspaceIntent& intent,
                                                const Digest& new_commit,
                                                const std::vector<const Key*>& signers) {
    WorkspaceCert cert{};
    cert.workspace_id = pol.workspace_id;
    cert.policy_digest = pol.digest();
    cert.committee_id = committee_id;
    cert.committee_epoch = committee_epoch;
    cert.parent_epoch = intent.parent_epoch;
    cert.new_epoch = intent.parent_epoch + 1;
    cert.parent_commit = intent.parent_commit;
    cert.new_commit = new_commit;
    cert.intent_digest = intent.digest();
    const Bytes body = cert.body();
    for (Index i = 0; i < signers.size(); ++i) {
      cert.votes.push_back({i + 1, signers[i]->sign(body, workspace_cert_domain())});
    }
    return cert;
  }

  struct ExecuteResult {
    WorkspaceCert cert{};
    WorkspaceState next_state{};
    bool replayed_from_idempotency_cache = false;
  };

  // Decode canonical SWK1 intent wire, enforce idempotency, single-writer parent
  // consumption, active committee readiness, exact 16-slot kernel, and quorum sign!
  ExecuteResult execute_swk1(View intent_wire, const std::array<Byte, 32>& next_salt) {
    if (handoff_in_progress_) {
      throw std::runtime_error("workspace write blocked: partial committee handoff in progress");
    }
    const WorkspaceIntent intent = WorkspaceIntent::decode(intent_wire);
    const Digest idig = intent.digest();

    // 1. Idempotency check BEFORE parent consumption:
    //    Same idempotency_key + SAME intent_digest -> return stored cert without re-executing!
    //    Same idempotency_key + DIFFERENT intent_digest -> FAIL CLOSED!
    if (auto it = idemp_cache_.find(intent.idempotency_key); it != idemp_cache_.end()) {
      if (it->second.intent_digest != idig) {
        throw std::runtime_error("idempotency key reused with conflicting intent digest");
      }
      return {it->second.cert, it->second.resulting_state, true};
    }

    // 2. Single-writer parent consumption & head match!
    const auto parent_key = std::make_pair(intent.parent_epoch, intent.parent_commit);
    if (consumed_parents_.contains(parent_key)) {
      throw std::runtime_error("stale or competing sibling write: parent already consumed");
    }
    if (intent.parent_epoch != head_epoch_ || intent.parent_commit != head_state_.commitment()) {
      throw std::runtime_error("out-of-order or forked parent commit rejected");
    }

    // 3. Evaluate exact oblivious 16-slot uint16 kernel over F_{2^521 - 1}.
    WorkspaceState next_state = evaluate_16slot_kernel(policy_, head_state_, intent, next_salt);
    const Digest new_commit = next_state.commitment();

    // 4. Sign quorum WorkspaceCert under the ACTIVE committee!
    WorkspaceCert cert = sign_cert_with_committee(
        policy_, active_committee_id_, active_committee_epoch_, intent, new_commit, committee_keys_);
    verify_workspace_cert(active_roster_, active_committee_id_, active_committee_epoch_,
                          quorum_needed_, policy_, cert);

    // 5. Commit single-writer parent consumption & idempotency record!
    consumed_parents_.insert(parent_key);
    head_state_ = next_state;
    head_epoch_ = cert.new_epoch;
    idemp_cache_.emplace(intent.idempotency_key, IdempRecord{idig, cert, next_state});
    return {std::move(cert), std::move(next_state), false};
  }
};

// Trusted client-side workspace controller (one per eligible user device).
// Enforces the exact Tamarin `PreviewBoundary` invariant:
//   - Preview frames NEVER enter `committed_outbox_`, NEVER alter certified state,
//     and NEVER alter security status UI.
//   - Any prediction mismatch rolls back cleanly to the exact certified state.
class TrustedController {
  WorkspacePolicy policy_;
  Roster active_roster_;
  Digest active_committee_id_{};
  std::uint64_t active_committee_epoch_ = 1;
  Index quorum_needed_ = 0;

  WorkspaceState certified_state_{};
  std::uint64_t certified_epoch_ = 0;
  std::optional<PreviewFrame> current_preview_;
  LocalPreviewWorker* preview_worker_ = nullptr;  // optional; nullptr on new/disabled device!

  SecurityStatusSurface security_ui_{};
  std::vector<CommittedOutboxEntry> committed_outbox_;
  std::set<Digest> seen_cert_digests_;
  std::size_t preview_mismatches_rolled_back_ = 0;
  std::size_t preview_hits_ = 0;
  std::size_t preview_abstentions_ = 0;

 public:
  TrustedController(WorkspacePolicy policy, Roster roster, Digest committee_id,
                    std::uint64_t committee_epoch, Index quorum_needed,
                    WorkspaceState genesis_state, LocalPreviewWorker* preview_worker = nullptr)
      : policy_(std::move(policy)),
        active_roster_(std::move(roster)),
        active_committee_id_(committee_id),
        active_committee_epoch_(committee_epoch),
        quorum_needed_(quorum_needed),
        certified_state_(std::move(genesis_state)),
        preview_worker_(preview_worker) {
    security_ui_.active_committee_epoch = active_committee_epoch_;
    security_ui_.active_committee_id = active_committee_id_;
  }

  void set_preview_worker(LocalPreviewWorker* w) noexcept { preview_worker_ = w; }
  const WorkspaceState& certified_state() const noexcept { return certified_state_; }
  std::uint64_t certified_epoch() const noexcept { return certified_epoch_; }
  const std::optional<PreviewFrame>& current_preview() const noexcept { return current_preview_; }
  const SecurityStatusSurface& security_surface() const noexcept { return security_ui_; }
  const std::vector<CommittedOutboxEntry>& committed_outbox() const noexcept {
    return committed_outbox_;
  }
  std::size_t preview_mismatches_rolled_back() const noexcept {
    return preview_mismatches_rolled_back_;
  }
  std::size_t preview_hits() const noexcept { return preview_hits_; }
  std::size_t preview_abstentions() const noexcept { return preview_abstentions_; }

  void set_recovery_alert_status(bool active, bool vetoed) noexcept {
    security_ui_.recovery_alert_active = active;
    security_ui_.recovery_vetoed = vetoed;
  }

  void update_active_committee(Roster next_roster, Digest next_committee_id,
                               std::uint64_t next_committee_epoch, Index next_quorum) {
    require(next_committee_epoch == active_committee_epoch_ + 1);
    active_roster_ = std::move(next_roster);
    active_committee_id_ = next_committee_id;
    active_committee_epoch_ = next_committee_epoch;
    quorum_needed_ = next_quorum;
    security_ui_.active_committee_epoch = active_committee_epoch_;
    security_ui_.active_committee_id = active_committee_id_;
  }

  // Produce a speculative local preview ONLY (strictly zero side effects, zero
  // outbox entries, zero state mutations!). Works identically when preview_worker_ == nullptr.
  std::optional<PreviewFrame> request_local_preview(std::size_t pending_slot,
                                                    std::uint16_t pending_value) {
    if (!preview_worker_) {
      current_preview_.reset();
      security_ui_.preview_active = false;
      security_ui_.preview_speculative_badge = false;
      return std::nullopt;
    }
    PreviewObservation obs{certified_state_.slots, pending_slot, pending_value};
    PreviewFrame pf = preview_worker_->speculate(obs);
    // Enforce invariant: a preview frame is ALWAYS marked unverified_preview = true!
    pf.unverified_preview = true;
    if (pf.abstained) {
      ++preview_abstentions_;
      current_preview_.reset();
      security_ui_.preview_active = false;
      security_ui_.preview_speculative_badge = false;
      return pf;
    }
    current_preview_ = pf;
    security_ui_.preview_active = true;
    security_ui_.preview_speculative_badge = true;
    return current_preview_;
  }

  // Authoritative commit from committee: verifies quorum cert under ACTIVE
  // committee, checks parent continuity & commitment match, handles duplicate
  // delivery idempotently, rolls back any mismatched preview, and appends to
  // committed_outbox_!
  bool commit_certified(const WorkspaceCert& cert, const WorkspaceState& certified_next,
                        const Digest& idempotency_key) {
    const Digest cdig = cert.digest();
    if (seen_cert_digests_.contains(cdig)) {
      // Idempotent duplicate certified output delivery: ignore cleanly without double outbox!
      return false;
    }
    verify_workspace_cert(active_roster_, active_committee_id_, active_committee_epoch_,
                          quorum_needed_, policy_, cert);
    require(cert.parent_epoch == certified_epoch_ &&
            cert.parent_commit == certified_state_.commitment());
    require(certified_next.commitment() == cert.new_commit);

    if (current_preview_.has_value()) {
      if (current_preview_->predicted_slots == certified_next.slots) {
        ++preview_hits_;
      } else {
        ++preview_mismatches_rolled_back_;
      }
      current_preview_.reset();
      security_ui_.preview_active = false;
      security_ui_.preview_speculative_badge = false;
    }

    certified_state_ = certified_next;
    certified_epoch_ = cert.new_epoch;
    seen_cert_digests_.insert(cdig);
    committed_outbox_.push_back({certified_epoch_, cdig, cert.new_commit, idempotency_key});
    return true;
  }
};

}  // namespace sealed::research::workspace
