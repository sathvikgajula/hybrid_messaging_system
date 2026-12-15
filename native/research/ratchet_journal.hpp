#pragma once
#include "epoch_security.hpp"
#include "sealed/fs_atomic.hpp"

#include <atomic>
#include <filesystem>
#include <fstream>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#else
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

// Module C1: Crash-Safe Classical Hardware Epoch Ratchet Coordinator, External
// Authenticated Epoch Record Chain, Interruption-Window Reconciliation
// (between TPM2_NV_Increment and TPM2_PCR_Extend), Cross-Process Writer Lock,
// Independent Hardware Pin Verification, Authenticated Staged WAL, and ONE
// Idempotent Finalization Routine for both normal execution and crash recovery.
//
// HONESTY NOTE (C2): This is a CLASSICAL hardware-enforced retirement protocol
// (TPM 2.0 NV monotonic counter + PCR policy barrier). It is NOT mathematical
// quantum no-cloning and CANNOT revoke previously exported plaintext copies.
// Simulator results, software TPM (libtpms/ESAPI) results, and physical TPM 2.0
// results are strictly separated.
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
  Signature authority_sig{};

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

inline bool verify_single_epoch_record(View authority_vk, const HardwareIdentity& pinned_hw,
                                       const Digest& pinned_pcr7, const Digest& expected_prev_dig,
                                       const EpochRecord& rec) {
  if (authority_vk.size() != direct::kMlDsaPkBytes) return false;
  if (rec.prev_record_digest != expected_prev_dig || rec.hw_id != pinned_hw ||
      rec.pcr7 != pinned_pcr7 || rec.opaque_handle == Handle{}) {
    return false;
  }
  return crypto::VerificationKey::import_raw(authority_vk)
      .verify(rec.statement(), record_domain(), rec.authority_sig);
}

inline void verify_epoch_chain(View authority_vk, const HardwareIdentity& pinned_hw,
                               const Digest& pinned_pcr7,
                               const std::vector<EpochRecord>& chain) {
  require(!chain.empty() && authority_vk.size() == direct::kMlDsaPkBytes);
  Digest expected_prev{};
  for (Index i = 0; i < chain.size(); ++i) {
    const auto& rec = chain[i];
    require(verify_single_epoch_record(authority_vk, pinned_hw, pinned_pcr7, expected_prev, rec));
    if (i > 0) {
      require(rec.epoch == chain[i - 1].epoch + 1 && rec.prev_tip == chain[i - 1].next_tip &&
              rec.nv_counter == chain[i - 1].nv_counter + 1 && rec.pcr15 != chain[i - 1].pcr15);
    }
    expected_prev = rec.digest();
  }
}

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

class CrashSafeRatchet {
  std::filesystem::path state_path_;
  std::filesystem::path lock_path_;
#ifndef _WIN32
  int lock_fd_ = -1;
#else
  HANDLE lock_handle_ = INVALID_HANDLE_VALUE;
#endif
  HardwareIdentity pinned_hw_;
  Digest pinned_pcr7_{};
  Bytes release_authority_vk_;
  Digest journal_mac_key_{};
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

  void acquire_writer_lock() {
    std::filesystem::create_directories(lock_path_.parent_path());
#ifndef _WIN32
    lock_fd_ = ::open(lock_path_.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (lock_fd_ < 0) throw std::runtime_error("failed to open ratchet writer lock");
    if (::flock(lock_fd_, LOCK_EX | LOCK_NB) != 0) {
      ::close(lock_fd_);
      lock_fd_ = -1;
      throw std::runtime_error("ratchet writer lock already held by another writer");
    }
#else
    const std::wstring wpath = lock_path_.wstring();
    lock_handle_ = ::CreateFileW(wpath.c_str(), GENERIC_READ | GENERIC_WRITE,
                                 0 /* exclusive: no sharing */, nullptr, OPEN_ALWAYS,
                                 FILE_ATTRIBUTE_NORMAL, nullptr);
    if (lock_handle_ == INVALID_HANDLE_VALUE) {
      throw std::runtime_error("ratchet writer lock already held by another writer");
    }
#endif
  }

  void release_writer_lock() noexcept {
#ifndef _WIN32
    if (lock_fd_ >= 0) {
      (void)::flock(lock_fd_, LOCK_UN);
      ::close(lock_fd_);
      lock_fd_ = -1;
    }
#else
    if (lock_handle_ != INVALID_HANDLE_VALUE) {
      ::CloseHandle(lock_handle_);
      lock_handle_ = INVALID_HANDLE_VALUE;
    }
#endif
  }

  Digest compute_journal_mac(View body) const {
    Bytes msg;
    append(msg, label("sealed.research.ratchet.wal.v2"));
    append(msg, release_authority_vk_);
    append(msg, body);
    return crypto::hmac_sha256(journal_mac_key_, msg);
  }

  void save_journal() const {
    Bytes b{'R', 'W', 'L', '2'};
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
    const Digest mac = compute_journal_mac(b);
    Bytes file = std::move(b);
    append_dig(file, mac);
    fs_atomic::write_file_atomic(state_path_, file);
  }

  void load_journal() {
    if (!std::filesystem::exists(state_path_)) return;
    std::ifstream in(state_path_, std::ios::binary);
    require(bool(in));
    Bytes file((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    require(file.size() >= 4 + 1 + 4 * 32 + 16 + 3 * 32 + 1 + 32);
    View body(file.data(), file.size() - 32);
    View saved_mac(file.data() + file.size() - 32, 32);
    // Authenticate the persisted WAL BEFORE trusting ANY field!
    const Digest expected_mac = compute_journal_mac(body);
    if (!crypto::ct_equal(expected_mac, saved_mac)) {
      throw std::runtime_error("ratchet journal MAC verification failed");
    }
    require(crypto::ct_equal(body.first(4), label("RWL2")));
    Index off = 4;
    const auto loaded_phase = static_cast<JournalPhase>(body[off++]);
    HardwareIdentity saved_hw{};
    saved_hw.parent_name = read_dig(body, off);
    saved_hw.nv_name = read_dig(body, off);
    saved_hw.ak_name = read_dig(body, off);
    const Digest saved_pcr7 = read_dig(body, off);
    // NEVER overwrite caller-pinned hardware identity or PCR7 from untrusted journal bytes!
    if (saved_hw != pinned_hw_ || saved_pcr7 != pinned_pcr7_) {
      throw std::runtime_error("ratchet journal hardware/PCR7 pin substitution detected");
    }
    phase_ = loaded_phase;
    current_epoch_ = codec::read_u64(body, off);
    current_nv_ = codec::read_u64(body, off);
    current_tip_ = read_dig(body, off);
    current_pcr15_ = read_dig(body, off);
    last_record_digest_ = read_dig(body, off);
    const Byte has_staged = body[off++];
    require(has_staged <= 1);
    if (has_staged) {
      StagedTransition s{};
      s.transition.previous = read_dig(body, off);
      s.transition.next = read_dig(body, off);
      s.transition.statement = read_dig(body, off);
      s.transition.nonce = read_dig(body, off);
      s.from_epoch = codec::read_u64(body, off);
      s.from_nv = codec::read_u64(body, off);
      s.from_pcr15 = read_dig(body, off);
      s.expected_next_pcr15 = read_dig(body, off);
      s.bound_auth = read_dig(body, off);
      s.wrapped_blob_digest = read_dig(body, off);
      s.quote_digest = read_dig(body, off);
      s.staged_handle = read_dig(body, off);
      // Staged state MUST bind to the exact persisted parent tip & counter!
      require(s.transition.previous == current_tip_ && s.from_epoch == current_epoch_ &&
              s.from_nv == current_nv_ && s.from_pcr15 == current_pcr15_);
      staged_ = s;
    }
    require(off == body.size());
  }

  static Digest default_journal_key(const HardwareIdentity& hw, View release_vk) {
    Bytes b;
    append(b, label("sealed.research.ratchet.default-wal-key.v2"));
    append(b, hw.parent_name);
    append(b, hw.nv_name);
    append(b, hw.ak_name);
    append(b, release_vk);
    return crypto::sha256(b);
  }

 public:
  // Initialize new journal or reload existing persisted journal from disk.
  // Caller pins `hw_id` and `pcr7` independently; journal bytes can NEVER
  // overwrite them. Acquires an exclusive cross-process OS writer lock!
  CrashSafeRatchet(std::filesystem::path state_path, const HardwareIdentity& hw_id,
                   const Digest& pcr7, Bytes release_vk, std::uint64_t init_epoch,
                   std::uint64_t init_nv, const Digest& init_tip, const Digest& init_pcr15,
                   std::optional<Digest> mac_key = std::nullopt)
      : state_path_(std::move(state_path)),
        lock_path_(state_path_.string() + ".lock"),
        pinned_hw_(hw_id),
        pinned_pcr7_(pcr7),
        release_authority_vk_(std::move(release_vk)),
        journal_mac_key_(mac_key ? *mac_key : default_journal_key(hw_id, release_authority_vk_)),
        current_epoch_(init_epoch),
        current_nv_(init_nv),
        current_tip_(init_tip),
        current_pcr15_(init_pcr15) {
    require(release_authority_vk_.size() == direct::kMlDsaPkBytes && current_tip_ != Digest{});
    acquire_writer_lock();
    try {
      if (std::filesystem::exists(state_path_)) {
        load_journal();
      } else {
        std::filesystem::create_directories(state_path_.parent_path());
        save_journal();
      }
    } catch (...) {
      release_writer_lock();
      throw;
    }
  }

  CrashSafeRatchet(const CrashSafeRatchet&) = delete;
  CrashSafeRatchet& operator=(const CrashSafeRatchet&) = delete;
  ~CrashSafeRatchet() { release_writer_lock(); }

  JournalPhase phase() const noexcept { return phase_; }
  std::uint64_t current_epoch() const noexcept { return current_epoch_; }
  std::uint64_t current_nv() const noexcept { return current_nv_; }
  const Digest& current_tip() const noexcept { return current_tip_; }
  const Digest& current_pcr15() const noexcept { return current_pcr15_; }
  const Digest& last_record_digest() const noexcept { return last_record_digest_; }
  const HardwareIdentity& pinned_hardware() const noexcept { return pinned_hw_; }

  enum class RecoveryOutcome : Byte {
    clean_idle = 0,
    rolled_back_pre_increment = 1,
    repaired_pcr15_window = 2,
    finalized_post_barrier = 3,
    pending_authority_record = 4,
    quarantined = 5
  };

  struct ReconciliationResult {
    RecoveryOutcome outcome = RecoveryOutcome::quarantined;
    std::optional<EpochRecord> finalized_record;
  };

 private:
  // ONE idempotent finalization routine shared by BOTH normal `advance()` AND
  // post-crash `reconcile_after_crash()`!
  // Obtains & locally verifies the signed EpochRecord, updates `last_record_digest_`
  // ONCE, and ONLY THEN activates the new epoch. If authority is offline or returns
  // an invalid signature, leaves state safely pending in JournalPhase::committing
  // without activating or double-incrementing NV!
  std::optional<EpochRecord> finalize_staged_locked(
      RatchetDriver& drv, const std::function<Signature(View)>& sign_record_fn) {
    require(staged_.has_value());
    const auto s = *staged_;
    const auto after = drv.inspect();
    if (after.identity != pinned_hw_ || after.nv_counter != s.from_nv + 1 ||
        after.pcr15 != s.expected_next_pcr15 || after.pcr7 != pinned_pcr7_) {
      phase_ = JournalPhase::quarantined;
      save_journal();
      return std::nullopt;
    }

    if (!sign_record_fn) {
      // Authority offline: remain safely pending in committing phase (do NOT activate!).
      phase_ = JournalPhase::committing;
      save_journal();
      return std::nullopt;
    }

    EpochRecord rec{};
    rec.prev_record_digest = last_record_digest_;
    rec.epoch = s.from_epoch + 1;
    rec.prev_tip = s.transition.previous;
    rec.next_tip = s.transition.next;
    rec.hw_id = pinned_hw_;
    rec.nv_counter = after.nv_counter;
    rec.pcr7 = pinned_pcr7_;
    rec.pcr15 = after.pcr15;
    rec.wrapped_blob_digest = s.wrapped_blob_digest;
    rec.quote_digest = s.quote_digest;
    rec.opaque_handle = s.staged_handle;
    try {
      rec.authority_sig = sign_record_fn(rec.statement());
    } catch (const std::exception&) {
      // Authority unreachable: remain pending without advancing!
      phase_ = JournalPhase::committing;
      save_journal();
      return std::nullopt;
    }

    // Verify authority signature LOCALLY before updating chain digest or activating!
    if (!verify_single_epoch_record(release_authority_vk_, pinned_hw_, pinned_pcr7_,
                                    last_record_digest_, rec)) {
      phase_ = JournalPhase::committing;
      save_journal();
      return std::nullopt;
    }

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

 public:
  // Reconcile persisted WAL journal against actual live TPM hardware state
  // after an unexpected crash or process restart.
  // Distinguishes process restart (PCR7 intact) from TPM reset (PCR7 changed ->
  // quarantine fail-closed). Uses the SAME idempotent finalization routine as
  // advance(), never incrementing NV twice and never activating without a locally
  // verified signed EpochRecord!
  ReconciliationResult reconcile_after_crash(
      RatchetDriver& drv, const std::function<Signature(View)>& sign_record_fn = nullptr) {
    std::lock_guard lk(mu_);
    const auto snap = drv.inspect();
    if (snap.identity != pinned_hw_ || snap.pcr7 != pinned_pcr7_) {
      phase_ = JournalPhase::quarantined;
      save_journal();
      return {RecoveryOutcome::quarantined, std::nullopt};
    }
    if (phase_ == JournalPhase::quarantined) {
      return {RecoveryOutcome::quarantined, std::nullopt};
    }
    if (phase_ == JournalPhase::idle) {
      if (snap.nv_counter != current_nv_ || snap.pcr15 != current_pcr15_) {
        phase_ = JournalPhase::quarantined;
        save_journal();
        return {RecoveryOutcome::quarantined, std::nullopt};
      }
      return {RecoveryOutcome::clean_idle, std::nullopt};
    }
    require(staged_.has_value());
    const auto s = *staged_;

    // Case A: Crash happened BEFORE NV_Increment took effect -> clean rollback!
    if (snap.nv_counter == s.from_nv && snap.pcr15 == s.from_pcr15) {
      staged_.reset();
      phase_ = JournalPhase::idle;
      save_journal();
      return {RecoveryOutcome::rolled_back_pre_increment, std::nullopt};
    }

    // Case B: Crash happened IN THE EXACT WINDOW between NV_Increment and PCR_Extend(15)!
    // Complete missing PCR_Extend(15, bound_auth) ONCE (NEVER call nv_increment again!),
    // then run the unified idempotent finalization routine!
    if (snap.nv_counter == s.from_nv + 1 && snap.pcr15 == s.from_pcr15) {
      drv.pcr15_extend(s.bound_auth);
      auto rec = finalize_staged_locked(drv, sign_record_fn);
      if (phase_ == JournalPhase::quarantined) {
        return {RecoveryOutcome::quarantined, std::nullopt};
      }
      if (!rec) {
        return {RecoveryOutcome::pending_authority_record, std::nullopt};
      }
      return {RecoveryOutcome::repaired_pcr15_window, std::move(rec)};
    }

    // Case C: Both NV_Increment and PCR_Extend(15) succeeded before crash,
    // only signed EpochRecord + journal commit was interrupted -> unified idempotent finalize!
    if (snap.nv_counter == s.from_nv + 1 && snap.pcr15 == s.expected_next_pcr15) {
      auto rec = finalize_staged_locked(drv, sign_record_fn);
      if (phase_ == JournalPhase::quarantined) {
        return {RecoveryOutcome::quarantined, std::nullopt};
      }
      if (!rec) {
        return {RecoveryOutcome::pending_authority_record, std::nullopt};
      }
      return {RecoveryOutcome::finalized_post_barrier, std::move(rec)};
    }

    // Case D: Unrecognized counter/PCR divergence (e.g. TPM reset cleared volatile PCR15) -> quarantine!
    phase_ = JournalPhase::quarantined;
    save_journal();
    return {RecoveryOutcome::quarantined, std::nullopt};
  }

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

  enum class CrashPoint { none, after_stage, after_nv_increment, after_pcr15_extend };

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

    auto rec = finalize_staged_locked(drv, sign_record_fn);
    if (!rec) {
      throw std::runtime_error("finalization failed: authority record missing/invalid or hardware mismatch");
    }
    return *rec;
  }
};

}  // namespace sealed::research::ratchet
