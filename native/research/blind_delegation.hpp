#pragma once
#include "off_grid.hpp"

#include <openssl/crypto.h>
#include <algorithm>
#include <array>
#include <cmath>
#include <random>
#include <string>
#include <vector>

// Module F: Provider-Independent Architecture for Blind and Verifiable
// Delegated Computation.
//
// Evaluated constructions:
//   - UBQC (Broadbent-Fitzsimons-Kashefi, arXiv:0807.4154): information-theoretic
//     blindness, requires quantum client preparing single-qubit rotated states;
//     no built-in verifiability.
//   - VBQC (Fitzsimons-Kashefi, arXiv:1203.5217): adds randomized isolated trap
//     qubits for unconditional verifiability; still requires quantum client.
//   - Leichtle et al. (arXiv:2109.04042): verifiable delegated quantum computation
//     in the presence of bounded hardware noise via repeated trap/computation rounds
//     and majority-vote / threshold acceptance rules (trades repetitions for noise tolerance).
//   - CVQC (Mahadev, arXiv:1804.01082): purely classical client under LWE
//     post-quantum assumption; verifies quantum computation but not blind alone.
//   - UVCQC (ePrint 2025/734): classical-client universal blind & verifiable
//     delegated quantum computation under LWE + trap/QFHE/measurement protocol.
//
// HONESTY INVARIANT:
//   No real quantum hardware provider exists in this repository. Production
//   delegation MUST remain disabled whenever an attested provider cannot
//   establish its required guarantees. The QOTP/trap verification engine below
//   is a provider-independent client state machine + classical shuffled-bit
//   reference harness. For one uniformly chosen flipped output position among
//   `d` data wires and `t` trap wires, EXACTLY `d` positions corrupt data
//   without hitting any trap (accepted-wrong fraction = d / (d + t), e.g.,
//   128 / 256 = 1/2 at d = t = 128 — NEVER 2^(-t)!). Exponential soundness in
//   real VBQC requires quantum graph hiding and independent repetition rounds.
namespace sealed::research::blind_compute {
using namespace grid;

enum class DelegationProtocol : Byte {
  ubqc_bfk09 = 1,       // Quantum client, blind only (not verifiable!)
  vbqc_fk17 = 2,        // Quantum client, blind + trap verifiable
  cvqc_mahadev18 = 3,   // Classical client (LWE), verifiable only (not circuit-blind alone!)
  uvcqc_2025_734 = 4    // Classical client (LWE), blind + verifiable
};

struct ProviderCapabilities {
  DelegationProtocol protocol = DelegationProtocol::vbqc_fk17;
  bool input_privacy = false;
  bool circuit_privacy = false;
  bool trap_verification = false;
  bool authenticated_transcript = false;
  bool quantum_hardware_attested = false;  // MUST be true for operational use!
  bool classical_client_supported = false;
  unsigned max_soundness_bits = 0;
};

struct DelegationPolicy {
  bool require_input_privacy = true;
  bool require_circuit_privacy = true;
  bool require_verifiability = true;
  bool require_classical_client = false;
  bool allow_non_quantum_reference_sim = false;  // MUST remain false outside unit tests!
  unsigned min_soundness_bits = 128;
};

// Fail-closed capability negotiation (Module F): disables delegation whenever
// any required privacy, verifiability, soundness, or hardware guarantee is unmet.
inline bool negotiate_provider(const DelegationPolicy& policy, const ProviderCapabilities& caps,
                               std::string* reject_reason = nullptr) {
  auto fail = [&](const char* msg) {
    if (reject_reason) *reject_reason = msg;
    return false;
  };
  if (policy.require_input_privacy && !caps.input_privacy)
    return fail("provider lacks input privacy");
  if (policy.require_circuit_privacy && !caps.circuit_privacy)
    return fail("provider lacks circuit privacy");
  if (policy.require_verifiability && !caps.trap_verification)
    return fail("provider lacks verifiability / trap verification");
  if (!caps.authenticated_transcript) return fail("provider lacks authenticated transcript");
  if (caps.max_soundness_bits < policy.min_soundness_bits)
    return fail("provider soundness bits below policy minimum");
  if (policy.require_classical_client && !caps.classical_client_supported)
    return fail("provider requires quantum client capability");
  if (!caps.quantum_hardware_attested && !policy.allow_non_quantum_reference_sim)
    return fail("delegation disabled: no attested quantum provider available");
  return true;
}

// QOTP Pauli key (X^a Z^b) for one wire.
struct QotpKey {
  Byte x_pad = 0;  // 0 or 1 (bit-flip mask)
  Byte z_pad = 0;  // 0 or 1 (phase-flip mask)
};

// Blinded job request sent to the untrusted remote executor: contains ONLY
// QOTP-masked wire bits (shuffled data + randomized trap positions), a circuit
// commitment, and a fresh random routing token.
struct BlindedRequest {
  Digest job_nonce{};
  Digest circuit_commitment{};
  Digest input_commitment{};
  Index total_wires = 0;
  Bytes blinded_wire_bits;  // 0/1 per wire (shuffled data + traps)
  Signature client_sig;

  Bytes statement() const {
    Bytes b{'B', 'D', 'Q', '1'};
    append(b, job_nonce);
    append(b, circuit_commitment);
    append(b, input_commitment);
    codec::append_u32(b, static_cast<std::uint32_t>(total_wires));
    append(b, blinded_wire_bits);
    return b;
  }
};
inline auto req_domain() { return label("sealed.research.blind-req.v1"); }

struct BlindedResponse {
  Digest job_nonce{};
  Digest request_digest{};
  Bytes blinded_output_bits;
  Signature remote_sig;

  Bytes statement() const {
    Bytes b{'B', 'D', 'R', '1'};
    append(b, job_nonce);
    append(b, request_digest);
    append(b, blinded_output_bits);
    return b;
  }
};
inline auto resp_domain() { return label("sealed.research.blind-resp.v1"); }

// Client-side QOTP state, randomized trap placement, authenticated transcript,
// and strict fail-closed verification gate BEFORE output release!
class QotpTrapClient {
  DelegationPolicy policy_;
  ProviderCapabilities provider_caps_;
  Bytes remote_vk_;
  const Key& client_key_;

  Digest job_nonce_{};
  Digest circuit_commit_{};
  Digest req_digest_{};
  Digest input_salt_{};             // fresh 256-bit blinding salt for hiding input commitment
  Index data_len_ = 0;
  Index trap_count_ = 0;
  std::vector<QotpKey> qotp_keys_;
  std::vector<Index> perm_;         // logical index -> physical wire index
  std::vector<bool> is_trap_wire_;  // physical wire -> true if trap
  Bytes expected_trap_plain_;       // physical wire -> expected unmasked trap bit (0/1)
  bool prepared_ = false;
  bool completed_ = false;

  void zeroize() noexcept {
    for (auto& k : qotp_keys_) {
      k.x_pad = 0;
      k.z_pad = 0;
    }
    qotp_keys_.clear();
    OPENSSL_cleanse(input_salt_.data(), input_salt_.size());
    if (!expected_trap_plain_.empty()) {
      OPENSSL_cleanse(expected_trap_plain_.data(), expected_trap_plain_.size());
      expected_trap_plain_.clear();
    }
    perm_.clear();
    is_trap_wire_.clear();
    prepared_ = false;
  }

 public:
  QotpTrapClient(DelegationPolicy policy, ProviderCapabilities caps, Bytes remote_vk,
                 const Key& client_key)
      : policy_(policy),
        provider_caps_(caps),
        remote_vk_(std::move(remote_vk)),
        client_key_(client_key) {
    std::string reason;
    if (!negotiate_provider(policy_, provider_caps_, &reason)) {
      throw std::runtime_error("delegation refused: " + reason);
    }
    require(remote_vk_.size() == direct::kMlDsaPkBytes);
  }
  QotpTrapClient(const QotpTrapClient&) = delete;
  ~QotpTrapClient() { zeroize(); }

  // Exact single-flip accepted-wrong probability for this classical shuffled-wire
  // harness: flipping 1 uniformly chosen wire among `d` data wires and `t` trap
  // wires hits a data wire (accepted wrong!) with probability d / (d + t), and
  // hits a trap wire (detected!) with probability t / (d + t). At d = t = 128
  // this is 128/256 = 0.5 — NEVER 2^(-t)!
  double single_flip_accepted_wrong_prob() const noexcept {
    const Index total = data_len_ + trap_count_;
    return (total == 0) ? 1.0 : static_cast<double>(data_len_) / static_cast<double>(total);
  }
  double single_flip_detection_prob() const noexcept {
    return 1.0 - single_flip_accepted_wrong_prob();
  }

  // Prepare a QOTP-blinded + trap-embedded request for binary input bits.
  BlindedRequest prepare(const Digest& circuit_commit, View plain_input_bits,
                         unsigned soundness_bits) {
    require(!prepared_ && !completed_ && circuit_commit != Digest{} && !plain_input_bits.empty() &&
            plain_input_bits.size() <= 4096 && soundness_bits >= policy_.min_soundness_bits &&
            soundness_bits <= provider_caps_.max_soundness_bits);
    for (Byte b : plain_input_bits) require(b <= 1);

    job_nonce_ = challenge();
    circuit_commit_ = circuit_commit;
    data_len_ = plain_input_bits.size();
    trap_count_ = soundness_bits;
    const Index total = data_len_ + trap_count_;

    // Generate cryptographically random permutation of wires (hiding trap positions!).
    perm_.resize(total);
    for (Index i = 0; i < total; ++i) perm_[i] = i;
    auto rand_bytes = crypto::random_secret(total * 4);
    for (Index i = total - 1; i > 0; --i) {
      Index off = i * 4;
      const auto r = codec::read_u32(rand_bytes.view(), off);
      std::swap(perm_[i], perm_[r % (i + 1)]);
    }

    // Generate fresh QOTP Pauli keys (X^a Z^b) and random trap plaintexts.
    auto pad_rand = crypto::random_secret(total * 3);
    qotp_keys_.resize(total);
    is_trap_wire_.assign(total, false);
    expected_trap_plain_.assign(total, 0);
    Bytes blinded(total, 0);

    for (Index wire = 0; wire < total; ++wire) {
      qotp_keys_[wire] = {static_cast<Byte>(pad_rand.view()[wire * 3] & 1u),
                          static_cast<Byte>(pad_rand.view()[wire * 3 + 1] & 1u)};
    }
    for (Index logical = 0; logical < total; ++logical) {
      const Index wire = perm_[logical];
      if (logical < data_len_) {
        is_trap_wire_[wire] = false;
        blinded[wire] = static_cast<Byte>(plain_input_bits[logical] ^ qotp_keys_[wire].x_pad);
      } else {
        is_trap_wire_[wire] = true;
        const Byte trap_val = static_cast<Byte>(pad_rand.view()[wire * 3 + 2] & 1u);
        expected_trap_plain_[wire] = trap_val;
        blinded[wire] = static_cast<Byte>(trap_val ^ qotp_keys_[wire].x_pad);
      }
    }

    // Hiding commitment using a fresh 256-bit secret blinding salt so an
    // adversary observing (job_nonce, input_commitment) cannot offline-guess
    // low-entropy plain_input_bits!
    auto salt_sec = crypto::random_secret(32);
    std::copy_n(salt_sec.view().begin(), 32, input_salt_.begin());
    Bytes in_com_buf;
    append(in_com_buf, label("sealed.research.blind-commit.v2"));
    append(in_com_buf, job_nonce_);
    append(in_com_buf, input_salt_);
    append(in_com_buf, plain_input_bits);
    BlindedRequest req{job_nonce_, circuit_commit_, crypto::sha256(in_com_buf), total,
                       std::move(blinded), {}};
    req.client_sig = client_key_.sign(req.statement(), req_domain());
    req_digest_ = crypto::sha256(req.statement());
    prepared_ = true;
    return req;
  }

  // Strictly verify remote transcript signature AND every single trap qubit
  // BEFORE unblinding or releasing ANY output bit! Zeroizes job state on both
  // success and failure.
  Bytes verify_and_unblind(const BlindedResponse& resp) {
    struct Cleanup {
      QotpTrapClient& self;
      ~Cleanup() {
        self.completed_ = true;
        self.zeroize();
      }
    } cleanup{*this};

    require(prepared_ && !completed_ && resp.job_nonce == job_nonce_ &&
            resp.request_digest == req_digest_ &&
            resp.blinded_output_bits.size() == data_len_ + trap_count_);
    for (Byte b : resp.blinded_output_bits) require(b <= 1);
    require(crypto::VerificationKey::import_raw(remote_vk_)
                .verify(resp.statement(), resp_domain(), resp.remote_sig));

    // Gate 1: Verify ALL trap qubits BEFORE touching data wires!
    const Index total = data_len_ + trap_count_;
    for (Index wire = 0; wire < total; ++wire) {
      if (!is_trap_wire_[wire]) continue;
      const Byte unmasked = static_cast<Byte>(resp.blinded_output_bits[wire] ^ qotp_keys_[wire].x_pad);
      if (unmasked != expected_trap_plain_[wire]) {
        throw std::runtime_error("trap verification failed: aborting without releasing output");
      }
    }

    // Gate 2: All traps passed -> unblind data wires in logical order!
    Bytes out(data_len_, 0);
    for (Index logical = 0; logical < data_len_; ++logical) {
      const Index wire = perm_[logical];
      out[logical] = static_cast<Byte>(resp.blinded_output_bits[wire] ^ qotp_keys_[wire].x_pad);
    }
    return out;
  }
};

// Honest reference executor for testing the QOTP/trap protocol mechanics
// (executes an oblivious identity/Pauli-commuting test circuit; NEVER a real
// quantum computer!).
class SimulatedReferenceExecutor {
  const Key& remote_key_;

 public:
  explicit SimulatedReferenceExecutor(const Key& k) : remote_key_(k) {}

  BlindedResponse execute(const BlindedRequest& req, View client_vk,
                          std::optional<Index> tamper_wire = std::nullopt) const {
    require(crypto::VerificationKey::import_raw(client_vk)
                .verify(req.statement(), req_domain(), req.client_sig));
    Bytes out = req.blinded_wire_bits;
    if (tamper_wire && *tamper_wire < out.size()) out[*tamper_wire] ^= 1u;
    BlindedResponse resp{req.job_nonce, crypto::sha256(req.statement()), std::move(out), {}};
    resp.remote_sig = remote_key_.sign(resp.statement(), resp_domain());
    return resp;
  }
};

}  // namespace sealed::research::blind_compute
