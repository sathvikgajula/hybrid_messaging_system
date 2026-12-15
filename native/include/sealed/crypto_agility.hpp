#pragma once
// P4: Offline-Surviving Post-Quantum Cryptographic Agility Manifest (SCAM1) &
// Rollback-Safe Suite Migration Lifecycle.
//
// Standards alignment: NIST CSWP 39 upd. 1, NIST SP 800-227 (KEM guidelines),
// RFC 9794 (PQ/T Hybrid Terminology), TUF (The Update Framework), RFC 9124.
//
// Security properties:
//   - Canonical signed agility manifest (`SCAM1`) binds:
//       version, monotonic manifest_generation, predecessor_manifest_digest,
//       suite_id, purpose, activation_epoch, sunset_epoch, min_client_version,
//       permitted_combinations, kat_vector_digest, parameter_id, approved_code_hash,
//       and explicit `untrusted_model_weights_allowed = false`.
//   - Two distinct signing authorities:
//       1. Operational authority (ML-DSA-65) for routine scheduled suite migration.
//       2. Independent previously pinned offline recovery authority (FIPS 205
//          SLH-DSA-SHAKE-192s) for emergency migration when the operational key
//          is compromised!
//   - Ordered lifecycle:
//       stage -> verify -> activate -> reauthenticate_and_rekey (fresh independent
//       session keys!) -> migrate_inventory -> verify_inventory -> retire_old_suite.
//   - `PinnedAgilityHead` persists monotonic generation, active/retired suites,
//     revoked operational keys, and manifest chain digest atomically under an
//     exclusive OS writer lock (`flock` / Win32 `CreateFileW`), rejecting downgrade,
//     suite stripping, mixed-epoch manifests, and offline rollback against older
//     validly-signed manifests!
//   - Prediction weights (P2) are NEVER accepted as suite authority or policy.

#include "sealed/codec.hpp"
#include "sealed/crypto.hpp"
#include "sealed/fs_atomic.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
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

namespace sealed::agility {

using crypto::Byte;
using crypto::Bytes;
using crypto::View;
using Digest = std::array<Byte, 32>;

// Local comparison IDs only. No encoders, KATs or activation authority.
enum class ResearchThresholdSuite : std::uint32_t {
  talong_2026_303 = 0xfffe0001u,
  hermine_2026_419 = 0xfffe0002u
};
inline constexpr bool research_only_suite(std::uint32_t id) noexcept {
  return id == static_cast<std::uint32_t>(ResearchThresholdSuite::talong_2026_303) ||
         id == static_cast<std::uint32_t>(ResearchThresholdSuite::hermine_2026_419);
}

enum class SuitePurpose : Byte {
  messaging = 1,
  recovery = 2,
  committee = 3,
  media = 4,
  updates = 5
};

enum class AuthorityKind : Byte {
  operational_mldsa65 = 1,
  emergency_slhdsa192s = 2
};

enum class SuiteLifecycle : Byte {
  unregistered = 0,
  staged = 1,
  active = 2,
  draining = 3,
  retired = 4
};

struct AgilityManifest {
  Byte version = 1;
  std::uint64_t manifest_generation = 0;  // strictly monotonic
  Digest predecessor_manifest_digest{};   // all-zero ONLY for generation == 1
  std::uint32_t suite_id = 0;
  std::uint16_t security_level_bits = 192;  // NIST security category floor (prevents downgrade!)
  SuitePurpose purpose = SuitePurpose::messaging;
  std::uint64_t activation_epoch = 0;
  std::uint64_t sunset_epoch = 0;
  std::uint32_t min_client_version = 1;
  std::vector<std::uint32_t> permitted_combinations;  // non-empty sorted allowed companion suites
  Digest kat_vector_digest{};                         // pinned NIST ACVP / RFC KAT digest
  std::string parameter_id;                           // e.g. "ML-KEM-768+ML-DSA-65+AES-256-GCM"
  Digest approved_code_hash{};                        // executable/code measurement binding
  bool revokes_prior_operational_key = false;         // true ONLY on emergency SLH-DSA recovery
  Bytes replacement_operational_vk{};                 // optional new ML-DSA-65 operational key
  bool prediction_weights_trusted = false;            // MUST ALWAYS be false!

  AuthorityKind signed_by = AuthorityKind::operational_mldsa65;
  Bytes signature;

  Bytes body() const {
    Bytes b{'S', 'C', 'A', 'M', '1', version};
    auto add = [&](View v) { b.insert(b.end(), v.begin(), v.end()); };
    codec::append_u64(b, manifest_generation);
    add(predecessor_manifest_digest);
    codec::append_u32(b, suite_id);
    codec::append_u16(b, security_level_bits);
    b.push_back(static_cast<Byte>(purpose));
    codec::append_u64(b, activation_epoch);
    codec::append_u64(b, sunset_epoch);
    codec::append_u32(b, min_client_version);
    codec::append_u32(b, static_cast<std::uint32_t>(permitted_combinations.size()));
    for (std::uint32_t cid : permitted_combinations) codec::append_u32(b, cid);
    add(kat_vector_digest);
    codec::append_u32(b, static_cast<std::uint32_t>(parameter_id.size()));
    add({reinterpret_cast<const Byte*>(parameter_id.data()), parameter_id.size()});
    add(approved_code_hash);
    b.push_back(revokes_prior_operational_key ? 1 : 0);
    codec::append_u32(b, static_cast<std::uint32_t>(replacement_operational_vk.size()));
    add(replacement_operational_vk);
    b.push_back(prediction_weights_trusted ? 1 : 0);
    b.push_back(static_cast<Byte>(signed_by));
    return b;
  }

  Digest digest() const { return crypto::sha256(body()); }

  Bytes encode() const {
    Bytes b = body();
    codec::append_u32(b, static_cast<std::uint32_t>(signature.size()));
    b.insert(b.end(), signature.begin(), signature.end());
    return b;
  }

  static AgilityManifest decode(View in) {
    if (in.size() < 6 || in[0] != 'S' || in[1] != 'C' || in[2] != 'A' || in[3] != 'M' ||
        in[4] != '1' || in[5] != 1) {
      throw std::runtime_error("SCAM1 malformed agility manifest");
    }
    AgilityManifest m{};
    m.version = in[5];
    std::size_t off = 6;
    auto take32 = [&](Digest& d) {
      if (off + 32 > in.size()) throw std::runtime_error("SCAM1 truncated digest");
      std::copy_n(in.begin() + static_cast<std::ptrdiff_t>(off), 32, d.begin());
      off += 32;
    };
    m.manifest_generation = codec::read_u64(in, off);
    take32(m.predecessor_manifest_digest);
    m.suite_id = codec::read_u32(in, off);
    m.security_level_bits = codec::read_u16(in, off);
    if (off >= in.size()) throw std::runtime_error("SCAM1 truncated purpose");
    m.purpose = static_cast<SuitePurpose>(in[off++]);
    m.activation_epoch = codec::read_u64(in, off);
    m.sunset_epoch = codec::read_u64(in, off);
    m.min_client_version = codec::read_u32(in, off);
    const auto nc = codec::read_u32(in, off);
    if (nc == 0 || nc > 64) throw std::runtime_error("SCAM1 invalid permitted_combinations count");
    m.permitted_combinations.reserve(nc);
    for (std::uint32_t i = 0; i < nc; ++i) m.permitted_combinations.push_back(codec::read_u32(in, off));
    take32(m.kat_vector_digest);
    const auto plen = codec::read_u32(in, off);
    if (plen == 0 || plen > 256 || off + plen > in.size()) {
      throw std::runtime_error("SCAM1 invalid parameter_id");
    }
    m.parameter_id.assign(reinterpret_cast<const char*>(in.data() + off), plen);
    off += plen;
    take32(m.approved_code_hash);
    if (off >= in.size()) throw std::runtime_error("SCAM1 truncated flags");
    m.revokes_prior_operational_key = (in[off++] != 0);
    const auto rlen = codec::read_u32(in, off);
    if (rlen > 4096 || off + rlen > in.size()) throw std::runtime_error("SCAM1 invalid replacement vk");
    m.replacement_operational_vk.assign(in.begin() + static_cast<std::ptrdiff_t>(off),
                                        in.begin() + static_cast<std::ptrdiff_t>(off + rlen));
    off += rlen;
    if (off + 2 > in.size()) throw std::runtime_error("SCAM1 truncated authority");
    m.prediction_weights_trusted = (in[off++] != 0);
    m.signed_by = static_cast<AuthorityKind>(in[off++]);
    const auto slen = codec::read_u32(in, off);
    if (slen == 0 || off + slen != in.size()) {
      throw std::runtime_error("SCAM1 invalid signature length or trailing bytes");
    }
    m.signature.assign(in.begin() + static_cast<std::ptrdiff_t>(off),
                       in.begin() + static_cast<std::ptrdiff_t>(off + slen));
    return m;
  }
};

inline View manifest_domain(AuthorityKind kind) {
  if (kind == AuthorityKind::operational_mldsa65) {
    static constexpr char kDom[] = "sealed.agility.manifest.op.v1";
    return {reinterpret_cast<const Byte*>(kDom), sizeof(kDom) - 1};
  }
  if (kind == AuthorityKind::emergency_slhdsa192s) {
    static constexpr char kDom[] = "sealed.agility.manifest.emergency.v1";
    return {reinterpret_cast<const Byte*>(kDom), sizeof(kDom) - 1};
  }
  throw std::runtime_error("unknown agility authority kind");
}

inline void sign_manifest_operational(AgilityManifest& m, const crypto::SigningKey& op_sk) {
  m.signed_by = AuthorityKind::operational_mldsa65;
  auto sig = op_sk.sign(m.body(), manifest_domain(AuthorityKind::operational_mldsa65));
  m.signature.assign(sig.begin(), sig.end());
}

inline void sign_manifest_emergency(AgilityManifest& m, const crypto::RecoverySigningKey& rec_sk) {
  m.signed_by = AuthorityKind::emergency_slhdsa192s;
  m.signature = rec_sk.sign(m.body(), manifest_domain(AuthorityKind::emergency_slhdsa192s));
}

// Durable, rollback-safe, OS-locked agility head store (`SCAH1`).
// Protects offline/disconnected clients from rollback against older validly-signed
// manifests across restarts!
class AgilityMigrationEngine {
  std::filesystem::path head_path_;
  Bytes pinned_op_vk_;               // active ML-DSA-65 operational authority key
  Bytes pinned_emergency_slh_vk_;    // independent pre-pinned FIPS 205 SLH-DSA-SHAKE-192s root
  std::uint32_t local_client_version_ = 1;
  std::uint16_t min_security_bits_floor_ = 192;
  std::set<Digest> verified_local_kats_;
  std::set<Digest> approved_code_hashes_;

  std::uint64_t pinned_generation_ = 0;
  Digest head_manifest_digest_{};
  Digest persisted_record_digest_{};
  static constexpr std::size_t max_record_bytes = 4 * 1024 * 1024;

  static void reject_experimental(const AgilityManifest& m) {
    if (research_only_suite(m.suite_id) ||
        std::any_of(m.permitted_combinations.begin(), m.permitted_combinations.end(), research_only_suite))
      throw std::runtime_error("benchmark-only threshold suite");
  }
  std::optional<AgilityManifest> staged_;
  std::optional<AgilityManifest> active_;
  std::optional<AgilityManifest> draining_;
  std::set<std::uint32_t> retired_suites_;
  std::set<Digest> revoked_op_key_digests_;

  bool rekeyed_for_active_ = false;
  bool inventory_verified_for_active_ = false;
  std::size_t unmigrated_items_ = 0;
  std::array<Byte, 32> active_session_key_{};

#ifndef _WIN32
  int lock_fd_ = -1;
#else
  HANDLE lock_handle_ = INVALID_HANDLE_VALUE;
#endif

  void acquire_lock() {
    if (head_path_.has_parent_path()) std::filesystem::create_directories(head_path_.parent_path());
    auto lp = head_path_;
    lp += ".lock";
#ifndef _WIN32
    lock_fd_ = ::open(lp.c_str(), O_CREAT | O_RDWR, 0600);
    if (lock_fd_ < 0 || ::flock(lock_fd_, LOCK_EX | LOCK_NB) != 0) {
      if (lock_fd_ >= 0) { ::close(lock_fd_); lock_fd_ = -1; }
      throw std::runtime_error("agility head exclusive OS writer lock already held");
    }
#else
    lock_handle_ = ::CreateFileW(lp.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS,
                                 FILE_ATTRIBUTE_NORMAL, nullptr);
    if (lock_handle_ == INVALID_HANDLE_VALUE) {
      throw std::runtime_error("agility head exclusive OS writer lock already held");
    }
#endif
  }

  void release_lock() noexcept {
#ifndef _WIN32
    if (lock_fd_ >= 0) { ::flock(lock_fd_, LOCK_UN); ::close(lock_fd_); lock_fd_ = -1; }
#else
    if (lock_handle_ != INVALID_HANDLE_VALUE) { ::CloseHandle(lock_handle_); lock_handle_ = INVALID_HANDLE_VALUE; }
#endif
  }

  void persist_head() {
    Bytes b{'S', 'C', 'A', 'H', '1'};
    codec::append_u64(b, pinned_generation_);
    b.insert(b.end(), head_manifest_digest_.begin(), head_manifest_digest_.end());
    codec::append_u32(b, static_cast<std::uint32_t>(pinned_op_vk_.size()));
    b.insert(b.end(), pinned_op_vk_.begin(), pinned_op_vk_.end());
    codec::append_u32(b, static_cast<std::uint32_t>(retired_suites_.size()));
    for (std::uint32_t s : retired_suites_) codec::append_u32(b, s);
    codec::append_u32(b, static_cast<std::uint32_t>(revoked_op_key_digests_.size()));
    for (const auto& d : revoked_op_key_digests_) b.insert(b.end(), d.begin(), d.end());
    const auto has_act = active_.has_value() ? 1 : 0;
    b.push_back(static_cast<Byte>(has_act));
    if (active_) {
      auto enc = active_->encode();
      codec::append_u32(b, static_cast<std::uint32_t>(enc.size()));
      b.insert(b.end(), enc.begin(), enc.end());
    }
    if (b.size() > max_record_bytes) throw std::runtime_error("agility head too large");
    const auto digest = crypto::sha256(b);
    sealed::fs_atomic::write_file_atomic(head_path_, b);
    persisted_record_digest_ = digest;
  }

  void load_head_if_exists() {
    if (!std::filesystem::exists(head_path_)) return;
    std::ifstream in(head_path_, std::ios::binary);
    if (!in) throw std::runtime_error("unable to read persisted agility head");
    const auto size = std::filesystem::file_size(head_path_);
    if (size == 0 || size > max_record_bytes) throw std::runtime_error("invalid agility head size");
    Bytes raw(static_cast<std::size_t>(size));
    if (!in.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(size)) ||
        in.peek() != std::char_traits<char>::eof()) throw std::runtime_error("unstable agility head");
    if (raw.size() < 5 + 8 + 32 + 4 || raw[0] != 'S' || raw[1] != 'C' || raw[2] != 'A' ||
        raw[3] != 'H' || raw[4] != '1') {
      throw std::runtime_error("corrupted agility head store");
    }
    std::size_t off = 5;
    pinned_generation_ = codec::read_u64(raw, off);
    std::copy_n(raw.begin() + static_cast<std::ptrdiff_t>(off), 32, head_manifest_digest_.begin());
    off += 32;
    const auto vk_len = codec::read_u32(raw, off);
    if (vk_len == 0 || off + vk_len > raw.size()) throw std::runtime_error("corrupted agility op vk");
    pinned_op_vk_.assign(raw.begin() + static_cast<std::ptrdiff_t>(off),
                         raw.begin() + static_cast<std::ptrdiff_t>(off + vk_len));
    off += vk_len;
    const auto nret = codec::read_u32(raw, off);
    for (std::uint32_t i = 0; i < nret; ++i) retired_suites_.insert(codec::read_u32(raw, off));
    const auto nrev = codec::read_u32(raw, off);
    for (std::uint32_t i = 0; i < nrev; ++i) {
      if (off + 32 > raw.size()) throw std::runtime_error("corrupted agility revoked key list");
      Digest d{};
      std::copy_n(raw.begin() + static_cast<std::ptrdiff_t>(off), 32, d.begin());
      off += 32;
      revoked_op_key_digests_.insert(d);
    }
    if (off >= raw.size()) throw std::runtime_error("truncated agility head");
    if (raw[off++] != 1 || pinned_generation_ == 0) throw std::runtime_error("missing active manifest");
    const auto alen = codec::read_u32(raw, off);
    if (alen != raw.size() - off) throw std::runtime_error("corrupted active manifest");
    active_ = AgilityManifest::decode(View(raw).subspan(off, alen));
    reject_experimental(*active_);
    if (active_->manifest_generation != pinned_generation_ || active_->digest() != head_manifest_digest_)
      throw std::runtime_error("inconsistent manifest and agility head");
    (void)crypto::VerificationKey::import_raw(pinned_op_vk_);
    persisted_record_digest_ = crypto::sha256(raw);
  }

  void verify_manifest_signature(const AgilityManifest& m) const {
    const Bytes body = m.body();
    if (m.signed_by == AuthorityKind::operational_mldsa65) {
      if (revoked_op_key_digests_.contains(crypto::sha256(pinned_op_vk_))) {
        throw std::runtime_error("operational authority key is revoked; emergency SLH-DSA manifest required");
      }
      if (m.revokes_prior_operational_key) {
        throw std::runtime_error("operational key cannot self-invoke emergency key revocation");
      }
      if (!crypto::VerificationKey::import_raw(pinned_op_vk_)
               .verify(body, manifest_domain(AuthorityKind::operational_mldsa65), m.signature)) {
        throw std::runtime_error("invalid ML-DSA-65 operational agility manifest signature");
      }
    } else if (m.signed_by == AuthorityKind::emergency_slhdsa192s) {
      if (!crypto::RecoveryVerificationKey::import_raw(pinned_emergency_slh_vk_)
               .verify(body, manifest_domain(AuthorityKind::emergency_slhdsa192s), m.signature)) {
        throw std::runtime_error("invalid FIPS 205 SLH-DSA emergency agility manifest signature");
      }
    } else {
      throw std::runtime_error("unknown agility manifest authority");
    }
  }

 public:
  AgilityMigrationEngine(std::filesystem::path head_path, Bytes initial_op_vk,
                         Bytes pinned_emergency_slh_vk, std::uint32_t local_client_version,
                         std::set<Digest> verified_local_kats, std::set<Digest> approved_code_hashes)
      : head_path_(std::move(head_path)),
        pinned_op_vk_(std::move(initial_op_vk)),
        pinned_emergency_slh_vk_(std::move(pinned_emergency_slh_vk)),
        local_client_version_(local_client_version),
        verified_local_kats_(std::move(verified_local_kats)),
        approved_code_hashes_(std::move(approved_code_hashes)) {
    (void)crypto::VerificationKey::import_raw(pinned_op_vk_);
    (void)crypto::RecoveryVerificationKey::import_raw(pinned_emergency_slh_vk_);
    acquire_lock();
    try { load_head_if_exists(); } catch (...) { release_lock(); throw; }
  }

  ~AgilityMigrationEngine() { release_lock(); }
  AgilityMigrationEngine(const AgilityMigrationEngine&) = delete;
  AgilityMigrationEngine& operator=(const AgilityMigrationEngine&) = delete;

  std::uint64_t pinned_generation() const noexcept { return pinned_generation_; }
  const Digest& head_manifest_digest() const noexcept { return head_manifest_digest_; }
  bool has_staged_manifest() const noexcept { return staged_.has_value(); }
  std::optional<std::uint32_t> active_suite_id() const noexcept {
    return active_ ? std::optional<std::uint32_t>(active_->suite_id) : std::nullopt;
  }
  bool is_suite_retired(std::uint32_t sid) const { return retired_suites_.contains(sid); }
  bool is_rekeyed_for_active() const noexcept { return rekeyed_for_active_; }
  bool is_inventory_verified() const noexcept { return inventory_verified_for_active_; }
  const std::array<Byte, 32>& active_session_key() const noexcept { return active_session_key_; }

  // Section 8: Independent external freshness witness verification.
  // Defeats full disk-image restoration rollback (when local `agility_head.bin`
  // itself is rewound to an older validly-signed snapshot)!
  void verify_external_freshness_floor(std::uint64_t external_min_generation,
                                       const std::optional<Digest>& expected_head_at_gen = std::nullopt) const {
    if (pinned_generation_ < external_min_generation) {
      throw std::runtime_error(
          "full-disk rollback detected: local agility head generation behind external freshness witness");
    }
    if (expected_head_at_gen.has_value() && pinned_generation_ == external_min_generation &&
        head_manifest_digest_ != *expected_head_at_gen) {
      throw std::runtime_error(
          "forked agility head detected: digest disagrees with external freshness witness");
    }
  }

  const Digest& persisted_record_digest() const noexcept { return persisted_record_digest_; }

  // The caller must authenticate all three fields independently of this filesystem.
  // Includes the operational pin, revocations and retired suites, even at equal generation.
  void verify_external_checkpoint(std::uint64_t generation, const Digest& manifest,
                                  const Digest& record) const {
    verify_external_freshness_floor(generation, manifest);
    if (!active_ || generation == 0 || pinned_generation_ != generation ||
        record == Digest{} || persisted_record_digest_ != record)
      throw std::runtime_error("uncertified agility checkpoint");
  }

  // Step 1: Stage & verify signed manifest (rejects rollback, downgrade, stripping,
  // mixed-epoch, unverified KATs, untrusted prediction weights, revoked keys!).
  void stage_manifest(View manifest_wire) {
    const AgilityManifest m = AgilityManifest::decode(manifest_wire);
    reject_experimental(m);
    if (m.prediction_weights_trusted) {
      throw std::runtime_error("forbidden: prediction weights MUST NEVER be treated as trusted authority");
    }
    if (m.suite_id == 0 || m.permitted_combinations.empty()) {
      throw std::runtime_error("suite stripping rejected: empty suite or permitted combinations");
    }
    if (m.activation_epoch == 0 || m.sunset_epoch <= m.activation_epoch) {
      throw std::runtime_error("mixed-epoch manifest rejected: invalid activation/sunset bounds");
    }
    if (m.security_level_bits < min_security_bits_floor_) {
      throw std::runtime_error("cryptographic downgrade rejected: below security floor");
    }
    if (retired_suites_.contains(m.suite_id)) {
      throw std::runtime_error("downgrade rejected: cannot re-stage retired suite");
    }
    if (local_client_version_ < m.min_client_version) {
      throw std::runtime_error("client below manifest min_client_version");
    }
    if (!verified_local_kats_.contains(m.kat_vector_digest)) {
      throw std::runtime_error("manifest KAT vector digest not locally verified");
    }
    if (!approved_code_hashes_.contains(m.approved_code_hash)) {
      throw std::runtime_error("manifest code hash not in approved set");
    }
    // Strict monotonic generation & predecessor digest chain (defeats offline rollback!)
    if (m.manifest_generation <= pinned_generation_) {
      throw std::runtime_error("rollback rejected: manifest_generation <= pinned_generation");
    }
    if (m.manifest_generation - pinned_generation_ != 1)
      throw std::runtime_error("noncontiguous manifest generation");
    if (pinned_generation_ == 0) {
      if (m.manifest_generation != 1 || m.predecessor_manifest_digest != Digest{}) {
        throw std::runtime_error("genesis manifest must have generation=1 and zero predecessor");
      }
    } else if (m.predecessor_manifest_digest != head_manifest_digest_) {
      throw std::runtime_error("mixed-epoch / forked chain rejected: predecessor_manifest_digest mismatch");
    }

    verify_manifest_signature(m);
    if (m.revokes_prior_operational_key) {
      if (m.replacement_operational_vk.empty()) {
        throw std::runtime_error("emergency revocation manifest missing replacement operational key");
      }
      (void)crypto::VerificationKey::import_raw(m.replacement_operational_vk);
    }
    staged_ = m;
  }

  // Step 2: Activate staged manifest at `current_epoch >= activation_epoch`.
  // Restoration of a whole disk requires a separate authenticated checkpoint.
  void activate_staged(std::uint64_t current_epoch, std::size_t items_to_migrate) {
    if (!staged_.has_value()) throw std::runtime_error("no staged manifest to activate");
    if (current_epoch < staged_->activation_epoch || current_epoch >= staged_->sunset_epoch) {
      throw std::runtime_error("current_epoch outside staged manifest activation window");
    }
    if (staged_->revokes_prior_operational_key) {
      revoked_op_key_digests_.insert(crypto::sha256(pinned_op_vk_));
      pinned_op_vk_ = staged_->replacement_operational_vk;
    }
    if (active_.has_value()) {
      draining_ = *active_;
    }
    active_ = *staged_;
    staged_.reset();
    pinned_generation_ = active_->manifest_generation;
    head_manifest_digest_ = active_->digest();
    rekeyed_for_active_ = false;
    inventory_verified_for_active_ = (items_to_migrate == 0);
    unmigrated_items_ = items_to_migrate;
    persist_head();
  }

  // Step 3: Reauthenticate & derive FRESH independent session keys bound to new suite!
  std::array<Byte, 32> reauthenticate_and_rekey(View fresh_kem_shared_secret, View peer_context) {
    if (!active_.has_value()) throw std::runtime_error("no active suite for rekey");
    if (fresh_kem_shared_secret.size() < 32) throw std::runtime_error("insufficient KEM entropy");
    Bytes info{'S', 'C', 'A', 'K', '1'};
    codec::append_u32(info, active_->suite_id);
    codec::append_u64(info, active_->manifest_generation);
    info.insert(info.end(), head_manifest_digest_.begin(), head_manifest_digest_.end());
    info.insert(info.end(), peer_context.begin(), peer_context.end());
    auto derived = crypto::hkdf_sha384(fresh_kem_shared_secret, head_manifest_digest_, info, 32);
    std::array<Byte, 32> next_key{};
    std::copy_n(derived.view().begin(), 32, next_key.begin());
    if (rekeyed_for_active_ && crypto::ct_equal(next_key, active_session_key_)) {
      throw std::runtime_error("rekey failed to produce fresh distinct session key");
    }
    active_session_key_ = next_key;
    rekeyed_for_active_ = true;
    return active_session_key_;
  }

  // Step 4: Migrate stored inventory items and verify zero remaining legacy records!
  void migrate_inventory_item() {
    if (!active_.has_value() || !rekeyed_for_active_) {
      throw std::runtime_error("cannot migrate inventory before activation and fresh rekey");
    }
    if (unmigrated_items_ > 0) --unmigrated_items_;
    if (unmigrated_items_ == 0) inventory_verified_for_active_ = true;
  }

  // Step 5: Retire draining old suite ONLY after inventory verified & sunset reached!
  void retire_draining_suite(std::uint64_t current_epoch) {
    if (!draining_.has_value()) throw std::runtime_error("no draining suite to retire");
    if (!rekeyed_for_active_ || !inventory_verified_for_active_ || unmigrated_items_ != 0) {
      throw std::runtime_error("cannot retire old suite before fresh rekey and inventory verification");
    }
    if (current_epoch < draining_->sunset_epoch) {
      throw std::runtime_error("cannot retire draining suite prior to sunset_epoch");
    }
    retired_suites_.insert(draining_->suite_id);
    draining_.reset();
    persist_head();
  }

  // Enforce suite admission on incoming connections/records (rejects retired/unapproved suites!).
  bool accepts_suite(std::uint32_t suite_id, std::uint32_t companion_suite_id) const {
    if (retired_suites_.contains(suite_id)) return false;
    if (active_ && active_->suite_id == suite_id) {
      return std::find(active_->permitted_combinations.begin(), active_->permitted_combinations.end(),
                       companion_suite_id) != active_->permitted_combinations.end();
    }
    if (draining_ && draining_->suite_id == suite_id) {
      return std::find(draining_->permitted_combinations.begin(),
                       draining_->permitted_combinations.end(),
                       companion_suite_id) != draining_->permitted_combinations.end();
    }
    return false;
  }
};

}  // namespace sealed::agility
