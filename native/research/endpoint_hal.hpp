#pragma once
#include "off_grid.hpp"

#include <openssl/crypto.h>
#include <chrono>
#include <filesystem>
#include <string>
#include <vector>

#if defined(__unix__) || defined(__APPLE__)
#include <sys/mman.h>
#include <sys/resource.h>
#endif

// Module D: Capability-Based Stateless Endpoint & Confidential Hardware HAL.
// Probes real host OS capabilities honestly, parses and verifies fresh signed
// attestation evidence envelopes, enforces memory protection admission and
// secure media buffer lifecycles, handles trusted-path failure with immediate
// cleanup, and documents every commodity exposure + photon-to-eye / acoustic
// boundaries. Research only.
namespace sealed::research::endpoint {
using namespace grid;

enum class CapStatus : Byte {
  verified = 1,
  unavailable = 2,
  unverified = 3,
  failed_closed = 4
};

inline const char* status_name(CapStatus s) {
  switch (s) {
    case CapStatus::verified: return "verified";
    case CapStatus::unavailable: return "unavailable";
    case CapStatus::unverified: return "unverified";
    case CapStatus::failed_closed: return "failed_closed";
  }
  return "unknown";
}

struct CapabilityReport {
  CapStatus read_only_measured_boot = CapStatus::unavailable;
  CapStatus volatile_execution = CapStatus::unverified;
  CapStatus locked_sensitive_memory = CapStatus::unverified;
  CapStatus no_swap_hibernation = CapStatus::unverified;
  CapStatus no_crash_dumps = CapStatus::unverified;
  CapStatus zero_persistent_plaintext = CapStatus::unverified;
  CapStatus hw_memory_encryption = CapStatus::unavailable;
  CapStatus puf_boot_memory = CapStatus::unavailable;
  CapStatus secure_capture_render = CapStatus::unavailable;
  CapStatus protected_cpu_gpu_transfer = CapStatus::unavailable;
  CapStatus confidential_gpu = CapStatus::unavailable;
  CapStatus protected_display_scanout = CapStatus::unavailable;
  CapStatus authenticated_display_link = CapStatus::unavailable;
  CapStatus hw_side_channel_mitigations = CapStatus::unavailable;
  bool tpm_device_present = false;
  bool nvidia_device_present = false;
  std::uint64_t memlock_limit_bytes = 0;

  bool qualifies_strict_profile() const noexcept {
    return read_only_measured_boot == CapStatus::verified &&
           volatile_execution == CapStatus::verified &&
           locked_sensitive_memory == CapStatus::verified &&
           no_swap_hibernation == CapStatus::verified &&
           no_crash_dumps == CapStatus::verified &&
           zero_persistent_plaintext == CapStatus::verified &&
           hw_memory_encryption == CapStatus::verified &&
           puf_boot_memory == CapStatus::verified &&
           secure_capture_render == CapStatus::verified &&
           protected_cpu_gpu_transfer == CapStatus::verified &&
           confidential_gpu == CapStatus::verified &&
           protected_display_scanout == CapStatus::verified &&
           authenticated_display_link == CapStatus::verified &&
           hw_side_channel_mitigations == CapStatus::verified;
  }

  std::vector<std::string> unavailable_hardware_gaps() const {
    std::vector<std::string> gaps;
    auto check = [&](CapStatus s, const char* name) {
      if (s != CapStatus::verified) gaps.emplace_back(name);
    };
    check(read_only_measured_boot, "read-only measured boot");
    check(hw_memory_encryption, "hardware-backed memory encryption");
    check(puf_boot_memory, "PUF-derived boot memory protection");
    check(secure_capture_render, "secure capture and rendering");
    check(protected_cpu_gpu_transfer, "protected CPU-to-GPU transfers");
    check(confidential_gpu, "confidential GPU execution");
    check(protected_display_scanout, "protected display scanout");
    check(authenticated_display_link, "authenticated HDCP 2.3 / DP display-link encryption");
    check(hw_side_channel_mitigations, "hardware side-channel countermeasures");
    return gaps;
  }
};

// Honest local host capability discovery (never fabricates hardware properties!).
inline CapabilityReport discover_local_host_capabilities() {
  CapabilityReport rep{};
#if defined(__unix__) || defined(__APPLE__)
  rlimit core{};
  if (::getrlimit(RLIMIT_CORE, &core) == 0 && core.rlim_cur == 0) {
    rep.no_crash_dumps = CapStatus::verified;
  }
  rlimit mlock_lim{};
  if (::getrlimit(RLIMIT_MEMLOCK, &mlock_lim) == 0) {
    rep.memlock_limit_bytes = (mlock_lim.rlim_cur == RLIM_INFINITY)
                                  ? std::numeric_limits<std::uint64_t>::max()
                                  : static_cast<std::uint64_t>(mlock_lim.rlim_cur);
    if (rep.memlock_limit_bytes >= 64 * 1024) {
      rep.locked_sensitive_memory = CapStatus::unverified;  // mlock available; not yet locked
    }
  }
  rep.tpm_device_present = std::filesystem::exists("/dev/tpmrm0");
  rep.nvidia_device_present = std::filesystem::exists("/dev/nvidia0");
#endif
  // Commodity Linux/macOS/Windows hosts cannot self-attest PUF memory,
  // confidential GPU scanout, or authenticated panel controllers without
  // external hardware attestation evidence!
  return rep;
}

// Signed attestation evidence envelope independently verified by relying party.
struct AttestationEnvelope {
  Binding binding{};
  Digest boot_measurement{};
  std::uint64_t issued_at_s = 0;
  std::uint64_t ttl_s = 0;
  std::uint64_t revocation_epoch = 0;
  Assurance assurance{};
  Signature verifier_signature;

  Bytes statement() const {
    Bytes b{'E', 'A', 'T', '1'};
    append(b, binding.session);
    append(b, binding.peer);
    append(b, binding.nonce);
    append(b, boot_measurement);
    codec::append_u64(b, issued_at_s);
    codec::append_u64(b, ttl_s);
    codec::append_u64(b, revocation_epoch);
    b.push_back(assurance.complete() ? 1 : 0);
    b.push_back(assurance.graphics.production_cc ? 1 : 0);
    b.push_back(assurance.graphics.protected_pcie ? 1 : 0);
    b.push_back(assurance.graphics.verified_vram_encryption ? 1 : 0);
    b.push_back(static_cast<Byte>(assurance.graphics.fabric));
    b.push_back(static_cast<Byte>(assurance.graphics.link));
    b.push_back(assurance.graphics.authenticated_sink ? 1 : 0);
    b.push_back(assurance.graphics.protected_scanout ? 1 : 0);
    b.push_back(assurance.graphics.capture_blocked ? 1 : 0);
    return b;
  }
};
inline auto attestation_domain() { return label("sealed.research.endpoint.attest.v1"); }

struct AttestationPolicy {
  Bytes pinned_verifier_vk;
  Digest expected_boot_measurement{};
  std::uint64_t min_revocation_epoch = 0;
  std::uint64_t max_clock_skew_s = 30;
  bool require_complete_display_pipeline = true;
};

// Independently verifies signature, nonce binding, freshness TTL, boot
// measurement, revocation epoch, AND explicitly checks that neither NVIDIA CC
// alone nor HDCP alone suffices without the complete protected display pipeline!
inline bool verify_attestation_envelope(const AttestationPolicy& policy, const Binding& expected,
                                        const AttestationEnvelope& env, std::uint64_t now_s) {
  if (policy.pinned_verifier_vk.size() != direct::kMlDsaPkBytes) return false;
  if (env.binding != expected || env.assurance.bound != expected) return false;
  if (env.boot_measurement != policy.expected_boot_measurement) return false;
  if (env.revocation_epoch < policy.min_revocation_epoch) return false;
  if (env.ttl_s == 0 || env.ttl_s > 3600) return false;
  if (env.issued_at_s > now_s + policy.max_clock_skew_s) return false;
  if (now_s > env.issued_at_s + env.ttl_s) return false;
  if (!crypto::VerificationKey::import_raw(policy.pinned_verifier_vk)
           .verify(env.statement(), attestation_domain(), env.verifier_signature))
    return false;
  if (policy.require_complete_display_pipeline) {
    // Explicit check: NVIDIA CC without protected scanout/HDCP sink, or HDCP
    // without CC/capture-blocking, MUST be rejected!
    if (!env.assurance.complete() || !env.assurance.graphics.complete()) return false;
  }
  return true;
}

// Non-copyable memory-locked sensitive media buffer with deterministic zeroing
// on destruction or trusted-path revocation.
class SecureMediaBuffer {
  Bytes buf_;
  bool locked_ = false;
  bool revoked_ = false;

 public:
  explicit SecureMediaBuffer(Index size, bool require_mlock = false) : buf_(size, 0) {
    require(size > 0 && size <= 16 * 1024 * 1024);
#if defined(__unix__) || defined(__APPLE__)
    if (::mlock(buf_.data(), buf_.size()) == 0) {
      locked_ = true;
    } else if (require_mlock) {
      OPENSSL_cleanse(buf_.data(), buf_.size());
      buf_.clear();
      throw std::runtime_error("mlock admission failed");
    }
#else
    if (require_mlock) throw std::runtime_error("mlock unavailable on platform");
#endif
  }
  SecureMediaBuffer(const SecureMediaBuffer&) = delete;
  SecureMediaBuffer& operator=(const SecureMediaBuffer&) = delete;
  ~SecureMediaBuffer() { wipe(); }

  bool is_locked() const noexcept { return locked_; }
  bool is_revoked() const noexcept { return revoked_; }
  Index size() const noexcept { return buf_.size(); }

  std::span<Byte> writable() {
    require(!revoked_ && !buf_.empty());
    return buf_;
  }
  View view() const {
    require(!revoked_ && !buf_.empty());
    return buf_;
  }

  void wipe() noexcept {
    revoked_ = true;
    if (!buf_.empty()) {
      OPENSSL_cleanse(buf_.data(), buf_.size());
#if defined(__unix__) || defined(__APPLE__)
      if (locked_) {
        (void)::munlock(buf_.data(), buf_.size());
        locked_ = false;
      }
#endif
      buf_.clear();
    }
  }
};

// Manages protected media buffers bound to an active ProtectedSession;
// immediately wipes all buffers if trusted-path health or display link fails!
class ProtectedOutputController {
  ProtectedSession& session_;
  std::vector<std::unique_ptr<SecureMediaBuffer>> buffers_;
  bool terminated_ = false;

 public:
  explicit ProtectedOutputController(ProtectedSession& s) : session_(s) {}
  ~ProtectedOutputController() { terminate_and_wipe(); }

  SecureMediaBuffer& allocate_buffer(Index bytes, bool require_mlock = false) {
    require(!terminated_);
    (void)session_.checked();
    buffers_.push_back(std::make_unique<SecureMediaBuffer>(bytes, require_mlock));
    return *buffers_.back();
  }

  void present_checked(Handle surface_handle) {
    require(!terminated_);
    try {
      session_.present(surface_handle);
    } catch (...) {
      terminate_and_wipe();
      throw;
    }
  }

  void terminate_and_wipe() noexcept {
    terminated_ = true;
    for (auto& b : buffers_) if (b) b->wipe();
    buffers_.clear();
    session_.close();
  }

  bool is_terminated() const noexcept { return terminated_; }
  Index active_buffers() const noexcept { return buffers_.size(); }
};

// Explicit deployment profile separation (docs/PHOTON_TO_EYE_MASTER_SPEC.md §1).
// Silent downgrade from P2 to P1/P0 is forbidden and fails closed.
enum class DeploymentProfile : Byte {
  P0_OrdinaryPreview = 0,
  P1_VolatileLinuxTerminal = 1,
  P2_StrictPhotonToEye = 2,
};

inline const char* profile_name(DeploymentProfile p) noexcept {
  switch (p) {
    case DeploymentProfile::P0_OrdinaryPreview: return "P0_OrdinaryPreview";
    case DeploymentProfile::P1_VolatileLinuxTerminal: return "P1_VolatileLinuxTerminal";
    case DeploymentProfile::P2_StrictPhotonToEye: return "P2_StrictPhotonToEye";
  }
  return "unknown";
}

// Identifies the exact first unqualified component in the Photon-to-Eye chain.
// The actual enforceable security boundary ends at this first unqualified link.
inline std::string first_unqualified_boundary(const CapabilityReport& rep) {
  if (rep.read_only_measured_boot != CapStatus::verified) return "read_only_measured_boot";
  if (rep.volatile_execution != CapStatus::verified) return "volatile_execution";
  if (rep.locked_sensitive_memory != CapStatus::verified) return "locked_sensitive_memory";
  if (rep.no_swap_hibernation != CapStatus::verified) return "no_swap_hibernation";
  if (rep.no_crash_dumps != CapStatus::verified) return "no_crash_dumps";
  if (rep.zero_persistent_plaintext != CapStatus::verified) return "zero_persistent_plaintext";
  if (rep.hw_memory_encryption != CapStatus::verified) return "hw_memory_encryption";
  if (rep.puf_boot_memory != CapStatus::verified) return "puf_boot_memory";
  if (rep.secure_capture_render != CapStatus::verified) return "secure_capture_render";
  if (rep.protected_cpu_gpu_transfer != CapStatus::verified) return "protected_cpu_gpu_transfer";
  if (rep.confidential_gpu != CapStatus::verified) return "confidential_gpu";
  if (rep.protected_display_scanout != CapStatus::verified) return "protected_display_scanout";
  if (rep.authenticated_display_link != CapStatus::verified) return "authenticated_display_link";
  if (rep.hw_side_channel_mitigations != CapStatus::verified) return "hw_side_channel_mitigations";
  return "photon_to_eye_gap";
}

struct StrictAdmissionDecision {
  bool admitted = false;
  bool silent_downgrade_attempted = false;
  DeploymentProfile requested_profile = DeploymentProfile::P2_StrictPhotonToEye;
  DeploymentProfile effective_profile = DeploymentProfile::P2_StrictPhotonToEye;
  std::string first_unqualified_link;
  std::string reason;
};

// Fail-closed strict P2 Photon-to-Eye session admission gate:
// Requires EVERY link in CapabilityReport to be verified, a fresh verified EAT1 attestation
// envelope bound to the session/nonce, AND a valid, active, off-grid PhysicalLease (zero public IP).
// Never silently downgrades a P2 request to P1 or P0.
inline StrictAdmissionDecision admit_strict_session(
    DeploymentProfile requested, const CapabilityReport& host_caps,
    const AttestationPolicy& att_policy, const Binding& expected_binding,
    const AttestationEnvelope& att_env, const PhysicalLease* off_grid_lease, std::uint64_t now_s) {
  StrictAdmissionDecision out{};
  out.requested_profile = requested;
  out.effective_profile = requested;
  out.first_unqualified_link = first_unqualified_boundary(host_caps);

  if (requested != DeploymentProfile::P2_StrictPhotonToEye) {
    out.admitted = false;
    out.reason = "admit_strict_session only governs P2_StrictPhotonToEye";
    return out;
  }
  if (!host_caps.qualifies_strict_profile()) {
    out.admitted = false;
    out.reason = "P2_DENIED_UNQUALIFIED_HOST: first unqualified link = " +
                 out.first_unqualified_link + " (no silent downgrade to P1/P0 permitted)";
    return out;
  }
  if (!verify_attestation_envelope(att_policy, expected_binding, att_env, now_s)) {
    out.admitted = false;
    out.reason = "P2_DENIED_ATTESTATION: fresh EAT1 attestation or complete display pipeline invalid";
    return out;
  }
  if (off_grid_lease == nullptr) {
    out.admitted = false;
    out.reason = "P2_DENIED_TRANSPORT: valid off-grid PhysicalLease required (zero public IP/ISP)";
    return out;
  }
  try {
    off_grid_lease->validate(expected_binding, off_grid_lease->route);
  } catch (const std::exception&) {
    out.admitted = false;
    out.reason = "P2_DENIED_TRANSPORT: PhysicalLease failed binding/QKD/calibration validation";
    return out;
  }
  out.admitted = true;
  out.first_unqualified_link = "photon_to_eye_gap";
  out.reason = "P2_ADMITTED: full-chain attested hardware + off-grid lease verified";
  return out;
}

// Explicit physical boundary documentation (honesty invariant).
struct PhysicalBoundaryManifest {
  static constexpr const char* intended_boundary =
      "Distributed committee storage -> volatile locked endpoint -> confidential CPU/GPU -> "
      "authenticated HDCP 2.3/DP link -> panel controller";
  static constexpr const char* photon_to_eye_gap =
      "Begins at light emission from the display panel; external cameras/observers are outside "
      "electronic protection.";
  static constexpr const char* acoustic_gap =
      "Begins at sound emission from speaker/transducer; external microphones are outside "
      "electronic protection.";
};

}  // namespace sealed::research::endpoint
