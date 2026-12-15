#pragma once
#include "epoch_security.hpp"
#include "sealed/fs_atomic.hpp"

#include <atomic>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

// Module C1: Crash-Safe Classical Hardware Epoch Ratchet Coordinator, External
// Authenticated Epoch Record Chain, Interruption-Window Reconciliation
// (between TPM2_NV_Increment and TPM2_PCR_Extend), Concurrent Rotation Guard,
// Rollback/Replacement Quarantine, and Independent Offline Attestation Verifier.
//
// HONESTY NOTE (C2): This is a CLASSICAL hardware-enforced retirement protocol
// (TPM 2.0 NV monotonic counter + PCR policy barrier). It is NOT mathematical
// quantum no-cloning and cannot undo prior plaintext copies or exports.
namespace sealed::research::ratchet {
using namespace grid;

inline Digest pcr_extend_sha256(const Digest& current, const Digest& measurement) {
  Bytes b;
  append(b, current);
  append(b, measurement);
  return crypto::sha256(b);
}

struct HardwareIdentity {
  Digest parent_name{};
  Digest nv_name{};
  Digest ak_name{};
  bool operator==(const HardwareIdentity&) const = default;
};

struct HardwareSnapshot {
  HardwareIdentity identity;
  std::uint64_t nv_counter = 0;
  Digest pcr7{};
  Digest pcr15{};
  std::uint32_t pcr_updates = 0;
};

// External authenticated epoch record linking previous record, hardware
// identity, monotonic NV counter, PCR7 boot baseline, PCR15 barrier digest,
// wrapped blob digest, and attestation quote digest. Independently verifiable
// without live TPM access!
struct EpochRecord {
  Digest prev_record_digest{};
  std::uint64_t epoch = 0;
  Digest prev_tip{};
  Digest next_tip{};
  HardwareIdentity hw_id;
  std::uint64_t nv_counter = 0;
  Digest pcr7{};
  Digest pcr15{};
  Digest wrapped_blob_digest{};
  Digest quote_digest{};
  Handle opaque_handle{};
  Signature authority_sig;

  Bytes statement() const {
    Bytes b{'E', 'R', 'C', '1'};
    append(b, prev_record_digest);
    codec::append_u64(b, epoch);
    append(b, prev_tip);
    append(b, next_tip);
    append(b, hw_id.parent_name);
    append(b, hw_id.nv_name);
    append(b, hw_id.ak_name);
    codec::append_u64(b, nv_counter);
    append(b, pcr7);
    append(b, pcr15);
    append(b, wrapped_blob_digest);
    append(b, quote_digest);
    append(b, opaque_handle);
    return b;
  }
  Digest digest() const { return crypto::sha256(statement()); }
};
inline auto record_domain() { return label("sealed.research.ratchet.record.v1"); }

inline void verify_epoch_chain(View authority_vk, const HardwareIdentity& pinned_hw,
                               const Digest& pinned_pcr7,
                               const std::vector<EpochRecord>& chain) {
  require(!chain.empty() && authority_vk.size() == direct::kMlDsaPkBytes);
  const auto vk = crypto::VerificationKey::import_raw(authority_vk);
  Digest expected_prev{};
  for (Index i = 0; i < chain.size(); ++i) {
    const auto& rec = chain[i];
    require(rec.prev_record_digest == expected_prev && rec.hw_id == pinned_hw &&
            rec.pcr7 == pinned_pcr7 && rec.opaque_handle != Handle{} &&
            vk.verify(rec.statement(), record_domain(), rec.authority_sig));
    if (i > 0) {
      require(rec.epoch == chain[i - 1].epoch + 1 && rec.prev_tip == chain[i - 1].next_tip &&
              rec.nv_counter == chain[i - 1].nv_counter + 1 && rec.pcr15 != chain[i - 1].pcr15);
    }
    expected_prev = rec.digest();
  }
}

// Abstract low-level TPM command driver (satisfied by both Linux ESAPI backend
// and cross-platform fault-injecting simulator).
class RatchetDriver {
 public:
  virtual ~RatchetDriver() = default;
  virtual HardwareSnapshot inspect() const = 0;
  virtual bool verify_quote(const HardwareSnapshot& snap, const Transition& t,
                            View quote) const = 0;
  virtual Handle create_nonexportable_child(const Digest& epoch_id, std::uint64_t target_nv,
                                            Digest& out_wrapped_digest) = 0;
  virtual void nv_increment() = 0;
  virtual void pcr15_extend(const Digest& bound_auth) = 0;
};

enum class JournalPhase : Byte { idle = 0, staged = 1, committing = 2, quarantined = 3 };

struct StagedTransition {
  Transition transition{};
  std::uint64_t from_epoch = 0;
  std::uint64_t from_nv = 0;
  Digest from_pcr15{};
  Digest expected_next_pcr15{};
  Digest bound_auth{};
  Digest wrapped_blob_digest{};
  Digest quote_digest{};
  Handle staged_handle{};
};

// Crash-safe single-writer hardware epoch coordinator with WAL staging,
// interruption-window reconciliation, concurrent rotation rejection, and
// TPM replacement quarantine.
class CrashSafeRatchet {
  std::filesystem::path state_path_;
  HardwareIdentity pinned_hw_;
  Digest pinned_pcr7_{};
  Bytes release_authority_vk_;
  std::uint64_t current_epoch_ = 0;
  std::uint64_t current_nv_ = 0;
  Digest current_tip_{};
  Digest current_pcr15_{};
  Digest last_record_digest_{};
  JournalPhase phase_ = JournalPhase::idle;
  std::optional<StagedTransition> staged_;
  std::mutex mu_;
  std::atomic<bool> rotation_in_flight_{false};

  static void append_dig(Bytes& b, const Digest& d) { append(b, d); }
  static Digest read_dig(View in, Index& off) {
    require(off + 32 <= in.size());
    Digest d{};
    std::copy_n(in.begin() + static_cast<std::ptrdiff_t>(off), 32, d.begin());
    off += 32;
    return d;
  }

  void save_journal() const {
    Bytes b{'R', 'W', 'L', '1'};
    b.push_back(static_cast<Byte>(phase_));
    append_dig(b, pinned_hw_.parent_name);
    append_dig(b, pinned_hw_.nv_name);
    append_dig(b, pinned_hw_.ak_name);
    append_dig(b, pinned_pcr7_);
    codec::append_u64(b, current_epoch_);
    codec::append_u64(b, current_nv_);
    append_dig(b, current_tip_);
    append_dig(b, current_pcr15_);
    append_dig(b, last_record_digest_);
    b.push_back(staged_.has_value() ? 1 : 0);
    if (staged_) {
      const auto& s = *staged_;
      append_dig(b, s.transition.previous);
      append_dig(b, s.transition.next);
      append_dig(b, s.transition.statement);
      append_dig(b, s.transition.nonce);
      codec::append_u64(b, s.from_epoch);
      codec::append_u64(b, s.from_nv);
      append_dig(b, s.from_pcr15);
      append_dig(b, s.expected_next_pcr15);
      append_dig(b, s.bound_auth);
      append_dig(b, s.wrapped_blob_digest);
      append_dig(b, s.quote_digest);
      append_dig(b, s.staged_handle);
    }
    fs_atomic::write_file_atomic(state_path_, b);
  }

  void load_journal() {
    if (!std::filesystem::exists(state_path_)) return;
    std::ifstream in(state_path_, std::ios::binary);
    require(bool(in));
    Bytes b((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    require(b.size() >= 4 + 1 + 4 * 32 + 16 + 3 * 32 + 1 &&
            crypto::ct_equal(View(b).first(4), label("RWL1")));
    Index off = 4;
    phase_ = static_cast<JournalPhase>(b[off++]);
    pinned_hw_.parent_name = read_dig(b, off);
    pinned_hw_.nv_name = read_dig(b, off);
    pinned_hw_.ak_name = read_dig(b, off);
    pinned_pcr7_ = read_dig(b, off);
    current_epoch_ = codec::read_u64(b, off);
    current_nv_ = codec::read_u64(b, off);
    current_tip_ = read_dig(b, off);
    current_pcr15_ = read_dig(b, off);
    last_record_digest_ = read_dig(b, off);
    const Byte has_staged = b[off++];
    require(has_staged <= 1);
    if (has_staged) {
      StagedTransition s{};
      s.transition.previous = read_dig(b, off);
      s.transition.next = read_dig(b, off);
      s.transition.statement = read_dig(b, off);
      s.transition.nonce = read_dig(b, off);
      s.from_epoch = codec::read_u64(b, off);
      s.from_nv = codec::read_u64(b, off);
      s.from_pcr15 = read_dig(b, off);
      s.expected_next_pcr15 = read_dig(b, off);
      s.bound_auth = read_dig(b, off);
      s.wrapped_blob_digest = read_dig(b, off);
      s.quote_digest = read_dig(b, off);
      s.staged_handle = read_dig(b, off);
      staged_ = s;
    }
    require(off == b.size());
  }

 public:
  // Initialize new journal or reload existing persisted journal from disk.
  CrashSafeRatchet(std::filesystem::path state_path, const HardwareIdentity& hw_id,
                   const Digest& pcr7, Bytes release_vk, std::uint64_t init_epoch,
                   std::uint64_t init_nv, const Digest& init_tip, const Digest& init_pcr15)
      : state_path_(std::move(state_path)),
        pinned_hw_(hw_id),
        pinned_pcr7_(pcr7),
        release_authority_vk_(std::move(release_vk)),
        current_epoch_(init_epoch),
        current_nv_(init_nv),
        current_tip_(init_tip),
        current_pcr15_(init_pcr15) {
    require(release_authority_vk_.size() == direct::kMlDsaPkBytes && current_tip_ != Digest{});
    if (std::filesystem::exists(state_path_)) {
      load_journal();
    } else {
      std::filesystem::create_directories(state_path_.parent_path());
      save_journal();
    }
  }

  JournalPhase phase() const noexcept { return phase_; }
  std::uint64_t current_epoch() const noexcept { return current_epoch_; }
  std::uint64_t current_nv() const noexcept { return current_nv_; }
  const Digest& current_tip() const noexcept { return current_tip_; }
  const Digest& current_pcr15() const noexcept { return current_pcr15_; }
  const HardwareIdentity& pinned_hardware() const noexcept { return pinned_hw_; }

  enum class RecoveryOutcome : Byte {
    clean_idle = 0,
    rolled_back_pre_increment = 1,
    repaired_pcr15_window = 2,
    finalized_post_barrier = 3,
    quarantined = 4
  };

  // Reconcile persisted WAL journal against actual live TPM hardware state
  // after an unexpected crash or power loss.
  RecoveryOutcome reconcile_after_crash(RatchetDriver& drv) {
    std::lock_guard lk(mu_);
    const auto snap = drv.inspect();
    if (snap.identity != pinned_hw_ || snap.pcr7 != pinned_pcr7_) {
      phase_ = JournalPhase::quarantined;
      save_journal();
      return RecoveryOutcome::quarantined;
    }
    if (phase_ == JournalPhase::quarantined) return RecoveryOutcome::quarantined;
    if (phase_ == JournalPhase::idle) {
      if (snap.nv_counter != current_nv_ || snap.pcr15 != current_pcr15_) {
        // Unexpected external NV increment or journal rollback attack!
        phase_ = JournalPhase::quarantined;
        save_journal();
        return RecoveryOutcome::quarantined;
      }
      return RecoveryOutcome::clean_idle;
    }
    require(staged_.has_value());
    const auto s = *staged_;
    // Case A: Crash happened BEFORE NV_Increment took effect -> clean rollback!
    if (snap.nv_counter == s.from_nv && snap.pcr15 == s.from_pcr15) {
      staged_.reset();
      phase_ = JournalPhase::idle;
      save_journal();
      return RecoveryOutcome::rolled_back_pre_increment;
    }
    // Case B: Crash happened IN THE EXACT WINDOW between NV_Increment and PCR_Extend(15)!
    // Complete the missing PCR_Extend(15, bound_auth) immediately to invalidate
    // any pre-crash cached policy sessions, verify, and advance cleanly!
    if (snap.nv_counter == s.from_nv + 1 && snap.pcr15 == s.from_pcr15) {
      drv.pcr15_extend(s.bound_auth);
      const auto after = drv.inspect();
      if (after.nv_counter != s.from_nv + 1 || after.pcr15 != s.expected_next_pcr15 ||
          after.pcr7 != pinned_pcr7_) {
        phase_ = JournalPhase::quarantined;
        save_journal();
        return RecoveryOutcome::quarantined;
      }
      current_epoch_ = s.from_epoch + 1;
      current_nv_ = s.from_nv + 1;
      current_tip_ = s.transition.next;
      current_pcr15_ = s.expected_next_pcr15;
      staged_.reset();
      phase_ = JournalPhase::idle;
      save_journal();
      return RecoveryOutcome::repaired_pcr15_window;
    }
    // Case C: Both NV_Increment and PCR_Extend(15) succeeded before crash,
    // only final journal commit was interrupted -> finalize without double-increment!
    if (snap.nv_counter == s.from_nv + 1 && snap.pcr15 == s.expected_next_pcr15) {
      current_epoch_ = s.from_epoch + 1;
      current_nv_ = s.from_nv + 1;
      current_tip_ = s.transition.next;
      current_pcr15_ = s.expected_next_pcr15;
      staged_.reset();
      phase_ = JournalPhase::idle;
      save_journal();
      return RecoveryOutcome::finalized_post_barrier;
    }
    // Case D: Unrecognized counter/PCR divergence -> quarantine fail-closed!
    phase_ = JournalPhase::quarantined;
    save_journal();
    return RecoveryOutcome::quarantined;
  }

  // Explicit TPM replacement / hardware loss recovery ceremony (requires fresh
  // hardware identity + release authority ML-DSA signature over replacement).
  void authorize_hardware_replacement(const HardwareIdentity& new_hw, const Digest& new_pcr7,
                                      std::uint64_t new_nv, const Digest& new_pcr15,
                                      const Digest& replacement_nonce, View authority_sig) {
    std::lock_guard lk(mu_);
    require(new_hw != pinned_hw_ && replacement_nonce != Digest{});
    Bytes msg{'T', 'P', 'R', '1'};
    append_dig(msg, pinned_hw_.parent_name);
    append_dig(msg, new_hw.parent_name);
    append_dig(msg, new_hw.nv_name);
    append_dig(msg, new_hw.ak_name);
    append_dig(msg, new_pcr7);
    codec::append_u64(msg, new_nv);
    append_dig(msg, new_pcr15);
    append_dig(msg, current_tip_);
    codec::append_u64(msg, current_epoch_);
    append_dig(msg, replacement_nonce);
    require(crypto::VerificationKey::import_raw(release_authority_vk_)
                .verify(msg, label("sealed.research.ratchet.replace-hw.v1"), authority_sig));
    pinned_hw_ = new_hw;
    pinned_pcr7_ = new_pcr7;
    current_nv_ = new_nv;
    current_pcr15_ = new_pcr15;
    staged_.reset();
    phase_ = JournalPhase::idle;
    save_journal();
  }

  // Optional fault-injection callback for deterministic crash testing at exact
  // protocol boundaries (nullptr in normal operation).
  enum class CrashPoint { none, after_stage, after_nv_increment, after_pcr15_extend };

  // Execute a crash-safe, single-writer epoch advance and produce an externally
  // signable EpochRecord! Rejects concurrent attempts immediately.
  EpochRecord advance(RatchetDriver& drv, const Transition& t, View quote, View release_cert,
                      const std::function<Signature(View)>& sign_record_fn,
                      CrashPoint inject_crash = CrashPoint::none) {
    bool expected_false = false;
    if (!rotation_in_flight_.compare_exchange_strong(expected_false, true)) {
      throw std::runtime_error("concurrent epoch rotation refused");
    }
    struct Guard {
      std::atomic<bool>& flag;
      ~Guard() { flag.store(false); }
    } guard{rotation_in_flight_};

    std::lock_guard lk(mu_);
    require(phase_ == JournalPhase::idle && t.previous == current_tip_ &&
            t.next != current_tip_ && t.next != Digest{});
    const auto bound = authorization(t);
    require(crypto::VerificationKey::import_raw(release_authority_vk_)
                .verify(bound, label("sealed.tpm.advance.v1"), release_cert));

    const auto snap = drv.inspect();
    require(snap.identity == pinned_hw_ && snap.pcr7 == pinned_pcr7_ &&
            snap.nv_counter == current_nv_ && snap.pcr15 == current_pcr15_ &&
            drv.verify_quote(snap, t, quote));

    // Phase 1: Create successor key bound to target_nv = current_nv + 1, then
    // atomically persist STAGED WAL BEFORE touching NV counter!
    Digest wrapped_dig{};
    const auto handle = drv.create_nonexportable_child(t.next, current_nv_ + 1, wrapped_dig);
    require(handle != Handle{} && wrapped_dig != Digest{});

    StagedTransition st{};
    st.transition = t;
    st.from_epoch = current_epoch_;
    st.from_nv = current_nv_;
    st.from_pcr15 = current_pcr15_;
    st.expected_next_pcr15 = pcr_extend_sha256(current_pcr15_, bound);
    st.bound_auth = bound;
    st.wrapped_blob_digest = wrapped_dig;
    st.quote_digest = crypto::sha256(quote);
    st.staged_handle = handle;
    staged_ = st;
    phase_ = JournalPhase::staged;
    save_journal();
    if (inject_crash == CrashPoint::after_stage) throw std::runtime_error("simulated crash after stage");

    // Phase 2: Enter committing, execute NV_Increment then PCR_Extend(15).
    phase_ = JournalPhase::committing;
    save_journal();
    drv.nv_increment();
    if (inject_crash == CrashPoint::after_nv_increment) {
      throw std::runtime_error("simulated crash between NV_Increment and PCR_Extend");
    }
    drv.pcr15_extend(bound);
    if (inject_crash == CrashPoint::after_pcr15_extend) {
      throw std::runtime_error("simulated crash after PCR_Extend before journal commit");
    }

    // Phase 3: Verify hardware post-conditions and atomically commit!
    const auto after = drv.inspect();
    if (after.nv_counter != current_nv_ + 1 || after.pcr15 != st.expected_next_pcr15 ||
        after.pcr7 != pinned_pcr7_) {
      phase_ = JournalPhase::quarantined;
      save_journal();
      throw std::runtime_error("post-advance hardware verification failed; quarantined");
    }

    EpochRecord rec{};
    rec.prev_record_digest = last_record_digest_;
    rec.epoch = current_epoch_ + 1;
    rec.prev_tip = current_tip_;
    rec.next_tip = t.next;
    rec.hw_id = pinned_hw_;
    rec.nv_counter = after.nv_counter;
    rec.pcr7 = pinned_pcr7_;
    rec.pcr15 = after.pcr15;
    rec.wrapped_blob_digest = wrapped_dig;
    rec.quote_digest = st.quote_digest;
    rec.opaque_handle = handle;
    rec.authority_sig = sign_record_fn(rec.statement());

    current_epoch_ = rec.epoch;
    current_nv_ = rec.nv_counter;
    current_tip_ = rec.next_tip;
    current_pcr15_ = rec.pcr15;
    last_record_digest_ = rec.digest();
    staged_.reset();
    phase_ = JournalPhase::idle;
    save_journal();
    return rec;
  }
};

}  // namespace sealed::research::ratchet
