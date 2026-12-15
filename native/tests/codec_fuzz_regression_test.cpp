// Sealed V3 — Multi-Codec & Persistence Boundary / Mutation Fuzz-Regression Suite (P6)
//
// Deterministically exercises EVERY newly introduced wire codec and persistence parser
// against malformed, truncated, oversized, trailing-byte, integer-overflow, all-0x00,
// all-0xFF, non-canonical, and seeded bit-flip/splice mutation inputs (designed to run
// cleanly under both Release and Clang ASan/UBSan across macOS, Linux, and Windows):
//   - SCAM1  : AgilityManifest::decode (crypto_agility.hpp)
//   - URI    : decode_pairing_uri (security_status.hpp)
//   - RREC1  : decode_delivery_receipt (guarded_recovery.hpp)
//   - SGN2   : decode_sgr2_notice_envelope (guarded_recovery.hpp)
//   - SWK1   : WorkspaceIntent::decode (research/workspace/workspace_kernel.hpp)
//   - CPKA1  : decode_kem_adv (research/committee_peer_channel.hpp)
//   - CPKC1  : decode_kem_conn (research/committee_peer_channel.hpp)
//   - RAK1   : decode_sack_frame (research/mesh_reliable.hpp, when SEALED_HAVE_MEDIA_CALL)
//   - SOVS2  : CanonicalEnrollmentStatement::decode (research/oprf_relation_checker.hpp, when SEALED_HAVE_SODIUM)
//   - SPWO1  : PendingWireOutbox::decode_entry (preview_transport.hpp, when SEALED_HAVE_SERVICES)

#include "sealed/crypto_agility.hpp"
#include "sealed/guarded_recovery.hpp"
#include "sealed/security_status.hpp"
#include "committee_peer_channel.hpp"
#include "workspace/workspace_kernel.hpp"
#if defined(SEALED_HAVE_MEDIA_CALL)
#include "mesh_reliable.hpp"
#endif
#if defined(SEALED_HAVE_SODIUM)
#include "oprf_relation_checker.hpp"
#endif
#if defined(SEALED_HAVE_SERVICES)
#include "sealed/preview_transport.hpp"
#endif

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using sealed::crypto::Byte;
using sealed::crypto::Bytes;
using sealed::crypto::View;
using Digest = std::array<Byte, 32>;

void require(bool ok, const char* msg) {
  if (!ok) {
    throw std::runtime_error(std::string("codec-fuzz-regression FAILED: ") + msg);
  }
}

template <class ParseFn>
void fuzz_binary_codec(const char* name, const Bytes& valid_seed, ParseFn&& parse,
                       bool strict_reject_mutated = true, std::size_t iters = 1500) {
  // 1. Valid seed MUST parse cleanly
  require(parse(valid_seed), (std::string(name) + ": valid seed must parse").c_str());

  // 2. Empty, 1-byte, all-0x00, all-0xFF, and huge-length boundary inputs MUST NOT crash
  require(!parse(Bytes{}), (std::string(name) + ": empty must reject").c_str());
  require(!parse(Bytes{0x00}), (std::string(name) + ": 1-byte zero must reject").c_str());
  require(!parse(Bytes{0xff}), (std::string(name) + ": 1-byte 0xff must reject").c_str());
  require(!parse(Bytes(valid_seed.size(), 0x00)),
          (std::string(name) + ": all-zero same-len must reject").c_str());
  require(!parse(Bytes(valid_seed.size(), 0xff)),
          (std::string(name) + ": all-0xff same-len must reject").c_str());

  // 3. Every strict prefix truncation MUST reject
  const std::size_t trunc_step = valid_seed.size() > 256 ? (valid_seed.size() / 64) : 1;
  for (std::size_t len = 0; len < valid_seed.size(); len += trunc_step) {
    Bytes sub(valid_seed.begin(), valid_seed.begin() + static_cast<std::ptrdiff_t>(len));
    require(!parse(sub), (std::string(name) + ": truncated prefix must reject").c_str());
  }
  if (!valid_seed.empty()) {
    Bytes minus_one(valid_seed.begin(), valid_seed.end() - 1);
    require(!parse(minus_one), (std::string(name) + ": valid_seed-1 must reject").c_str());
  }

  // 4. Trailing garbage bytes (+1 and +32) MUST reject
  {
    Bytes plus1 = valid_seed;
    plus1.push_back(0x00);
    require(!parse(plus1), (std::string(name) + ": +1 trailing byte must reject").c_str());
    Bytes plus32 = valid_seed;
    plus32.insert(plus32.end(), 32, 0xA5);
    require(!parse(plus32), (std::string(name) + ": +32 trailing bytes must reject").c_str());
  }

  // 5. Magic byte flip MUST reject
  if (valid_seed.size() >= 4) {
    for (std::size_t i = 0; i < 4; ++i) {
      Bytes bad_magic = valid_seed;
      bad_magic[i] ^= 0x01;
      require(!parse(bad_magic), (std::string(name) + ": corrupted magic must reject").c_str());
    }
  }

  // 6. Seeded deterministic PRNG mutations (bit flips, splice, length-field overflow, random blobs)
  std::mt19937_64 rng(0x5EA1ED00ULL ^ static_cast<std::uint64_t>(valid_seed.size()));
  std::size_t rejected = 0;
  for (std::size_t it = 0; it < iters; ++it) {
    Bytes buf;
    const std::uint64_t mode = rng() % 6;
    if (mode == 0) {
      // Single bit flip
      buf = valid_seed;
      const std::size_t idx = rng() % buf.size();
      buf[idx] ^= static_cast<Byte>(1U << (rng() % 8));
    } else if (mode == 1) {
      // Multi-byte overwrite with 0xFF (length overflow probe)
      buf = valid_seed;
      const std::size_t pos = rng() % buf.size();
      const std::size_t span = std::min<std::size_t>(8, buf.size() - pos);
      for (std::size_t k = 0; k < span; ++k) buf[pos + k] = 0xff;
    } else if (mode == 2) {
      // Random truncation
      const std::size_t cut = rng() % valid_seed.size();
      buf.assign(valid_seed.begin(), valid_seed.begin() + static_cast<std::ptrdiff_t>(cut));
    } else if (mode == 3) {
      // Random insertion
      buf = valid_seed;
      const std::size_t pos = rng() % (buf.size() + 1);
      const std::size_t ins = 1 + (rng() % 16);
      buf.insert(buf.begin() + static_cast<std::ptrdiff_t>(pos), ins,
                 static_cast<Byte>(rng() & 0xff));
    } else if (mode == 4) {
      // Keep 4-byte magic, randomize rest
      const std::size_t sz = 4 + (rng() % (valid_seed.size() + 64));
      buf.resize(sz);
      for (std::size_t i = 0; i < std::min<std::size_t>(4, valid_seed.size()); ++i) {
        buf[i] = valid_seed[i];
      }
      for (std::size_t i = 4; i < sz; ++i) buf[i] = static_cast<Byte>(rng() & 0xff);
    } else {
      // Completely random bytes
      const std::size_t sz = rng() % 512;
      buf.resize(sz);
      for (auto& b : buf) b = static_cast<Byte>(rng() & 0xff);
    }

    const bool ok = parse(buf);
    if (!ok) ++rejected;
    // Integrity-checked codecs MUST reject random bit-flips (mode 0) 100% of the time!
    if (strict_reject_mutated && mode == 0) {
      require(!ok, (std::string(name) + ": integrity-protected codec accepted 1-bit flip").c_str());
    }
  }
  require(rejected > 0, (std::string(name) + ": fuzzer rejected zero inputs").c_str());
  std::cout << "ok fuzz " << name << " (seed=" << valid_seed.size() << " B, iters=" << iters
            << ", rejected=" << rejected << ")\n";
}

}  // namespace

int main() {
  try {
    // 1. SCAM1: AgilityManifest::decode
    {
      using namespace sealed::agility;
      auto sk = sealed::crypto::SigningKey::generate();
      AgilityManifest m{};
      m.manifest_generation = 1;
      m.suite_id = 0x1001u;
      m.security_level_bits = 192;
      m.purpose = SuitePurpose::messaging;
      m.activation_epoch = 100;
      m.sunset_epoch = 500;
      m.min_client_version = 1;
      m.permitted_combinations = {0x0005u, 0x0101u};
      m.kat_vector_digest.fill(0x11);
      m.parameter_id = "ML-KEM-768+ML-DSA-65+AES-256-GCM";
      m.approved_code_hash.fill(0x22);
      m.prediction_weights_trusted = false;
      sign_manifest_operational(m, sk);
      const Bytes seed = m.encode();
      const auto vk = sk.export_public();
      fuzz_binary_codec(
          "SCAM1 (AgilityManifest)", seed,
          [&](View v) {
            try {
              auto dec = AgilityManifest::decode(v);
              return sealed::crypto::VerificationKey::import_raw(vk).verify(
                  dec.body(), manifest_domain(AuthorityKind::operational_mldsa65), dec.signature);
            } catch (const std::exception&) {
              return false;
            }
          },
          true);
    }

    // 2. Pairing URI: sealed://pair/v1?... (checksummed string codec)
    {
      using namespace sealed::security;
      PairingUriPayload p{};
      p.account_id.fill(0x11);
      p.device_id.fill(0x22);
      p.root_vk_sha256.fill(0x33);
      p.label = "alice";
      const std::string uri = encode_pairing_uri(p);
      const Bytes seed(reinterpret_cast<const Byte*>(uri.data()),
                       reinterpret_cast<const Byte*>(uri.data()) + uri.size());
      fuzz_binary_codec(
          "PairingUri (sealed://pair/v1)", seed,
          [](View v) {
            try {
              std::string_view sv(reinterpret_cast<const char*>(v.data()), v.size());
              (void)decode_pairing_uri(sv);
              return true;
            } catch (const std::exception&) {
              return false;
            }
          },
          true);
    }

    // 3. RREC1: decode_delivery_receipt
    {
      using namespace sealed::recovery;
      DeliveryReceipt r{};
      r.logical_id.fill(0x41);
      r.wire_digest.fill(0x42);
      r.control_class = 4;
      r.sender_device_id.fill(0x43);
      r.recipient_device_id.fill(0x44);
      r.attempt_id.fill(0x45);
      r.epoch = 7;
      r.disposition = ReceiptDisposition::accepted;
      const Bytes seed = encode_delivery_receipt(r);
      fuzz_binary_codec(
          "RREC1 (DeliveryReceipt)", seed,
          [](View v) {
            try {
              (void)decode_delivery_receipt(v);
              return true;
            } catch (const std::exception&) {
              return false;
            }
          },
          false);
    }

    // 4. SGN2 + SGR2: decode_sgr2_notice_envelope + parse_sgr2_challenge_header
    {
      using namespace sealed::recovery;
      Digest nid{};
      nid.fill(0x55);
      // Exact SGR2 canonical challenge length = 332 B (parse_sgr2_challenge_header::kMinLen)
      Bytes inner(332, 0x66);
      inner[0] = 'S';
      inner[1] = 'G';
      inner[2] = 'R';
      inner[3] = '2';
      const Bytes seed = encode_sgr2_notice_envelope(nid, inner);
      fuzz_binary_codec(
          "SGN2+SGR2 (NoticeEnvelope+ChallengeHeader)", seed,
          [](View v) {
            Digest out_id{};
            View out_inner{};
            if (!decode_sgr2_notice_envelope(v, out_id, out_inner) || out_id == Digest{}) {
              return false;
            }
            Digest aid{};
            std::uint64_t ep = 0, exp = 0;
            return parse_sgr2_challenge_header(out_inner, aid, ep, exp) && aid != Digest{};
          },
          false);
    }

    // 5. SWK1: WorkspaceIntent::decode
    {
      using namespace sealed::research::workspace;
      WorkspaceIntent in{};
      in.version = 1;
      in.account_id.fill(0x70);
      in.workspace_id.fill(0x71);
      in.app_id.fill(0x72);
      in.policy_digest.fill(0x73);
      in.parent_epoch = 3;
      in.parent_commit.fill(0x74);
      in.idempotency_key.fill(0x75);
      in.new_value = 4242;
      in.one_hot[5] = 1;
      for (std::size_t k = 0; k < kValueBits; ++k) {
        in.value_bits[k] = static_cast<Byte>((in.new_value >> k) & 1u);
      }
      const Bytes seed = in.encode();
      fuzz_binary_codec(
          "SWK1 (WorkspaceIntent)", seed,
          [](View v) {
            try {
              (void)WorkspaceIntent::decode(v);
              return true;
            } catch (const std::exception&) {
              return false;
            }
          },
          false);
    }

    // 6. CPCH1 & CPKE1: Committee encrypted peer-channel handshake codecs
    {
      using namespace sealed::research::peer_channel;
      auto sk = sealed::crypto::SigningKey::generate();
      const auto vk = sk.export_public();
      auto kem = sealed::crypto::KemPrivate::generate();
      const auto kem_pub = kem.export_public();
      Digest cdig{};
      cdig.fill(0x81);
      Digest pdig{};
      pdig.fill(0x82);
      KemAdv adv{};
      adv.ctx.committee_digest = cdig;
      adv.ctx.parent_digest = pdig;
      adv.ctx.epoch = 2;
      adv.peer_id = 1;
      adv.kem_pk = kem_pub;
      adv.signature = sk.sign(adv.body(), adv_domain());
      fuzz_binary_codec(
          "CPCH1 (CommitteeKemAdv)", encode_kem_adv(adv),
          [&](View v) {
            try {
              auto dec = decode_kem_adv(v);
              return sealed::crypto::VerificationKey::import_raw(vk).verify(
                  dec.body(), adv_domain(), dec.signature);
            } catch (const std::exception&) {
              return false;
            }
          },
          true);

      auto enc = sealed::crypto::KemPublic::import_raw(kem_pub).encapsulate();
      KemConn conn{};
      conn.ctx.committee_digest = cdig;
      conn.ctx.parent_digest = pdig;
      conn.ctx.epoch = 2;
      conn.sender_id = 1;
      conn.recipient_id = 2;
      conn.recipient_kem_pk_digest = sealed::crypto::sha256(kem_pub);
      conn.kem_ct.assign(enc.ciphertext.begin(), enc.ciphertext.end());
      conn.signature = sk.sign(conn.body(), conn_domain());
      fuzz_binary_codec(
          "CPKE1 (CommitteeKemConn)", encode_kem_conn(conn),
          [&](View v) {
            try {
              auto dec = decode_kem_conn(v);
              return sealed::crypto::VerificationKey::import_raw(vk).verify(
                  dec.body(), conn_domain(), dec.signature);
            } catch (const std::exception&) {
              return false;
            }
          },
          true);
    }

    // 7. RAK1: decode_sack_frame (when media/off_grid enabled)
#if defined(SEALED_HAVE_MEDIA_CALL)
    {
      using namespace sealed::research::mesh_reliable;
      SackFrame sf{};
      sf.wire_digest.fill(0x91);
      sf.total_frags = 12;
      sf.received_mask.assign(12, true);
      sf.reassembled_hint = true;
      const Bytes seed = encode_sack_frame(sf);
      fuzz_binary_codec(
          "RAK1 (MeshSackFrame)", seed,
          [](View v) {
            try {
              (void)decode_sack_frame(v);
              return true;
            } catch (const std::exception&) {
              return false;
            }
          },
          false);
    }
#endif

    // 8. SOVS2: CanonicalEnrollmentStatement::decode (when libsodium enabled)
#if defined(SEALED_HAVE_SODIUM)
    {
      using namespace sealed::research::oprf_vss;
      require(sodium_init() >= 0, "sodium_init");
      auto dev_sk = sealed::crypto::SigningKey::generate();
      CanonicalEnrollmentStatement st{};
      st.account_id.fill(0xA1);
      st.ordered_roster_digest.fill(0xA2);
      st.committee_id.fill(0xA3);
      st.epoch = 1;
      st.ceremony_nonce.fill(0xA4);
      st.member_id = 1;
      st.device_enrollment_digest.fill(0xA5);
      st.policy_digest.fill(0xA7);
      st.threshold = 2;
      st.vss_commit_list_digest.fill(0xA8);
      st.verifier_image_id.fill(0xA9);
      // Canonical non-identity Ristretto255 points (generator multiples)
      unsigned char s1[32] = {1};
      unsigned char s2[32] = {2};
      unsigned char s3[32] = {3};
      unsigned char s4[32] = {4};
      unsigned char s5[32] = {5};
      crypto_scalarmult_ristretto255_base(st.server_pin.bytes.data(), s1);
      crypto_scalarmult_ristretto255_base(st.blinded_element.bytes.data(), s2);
      crypto_scalarmult_ristretto255_base(st.evaluated_element.bytes.data(), s3);
      crypto_scalarmult_ristretto255_base(st.pedersen_commitment.bytes.data(), s4);
      crypto_scalarmult_ristretto255_base(st.vss_constant_commit.bytes.data(), s5);
      st.dleq_proof.c.bytes[0] = 7;
      st.dleq_proof.s.bytes[0] = 9;
      const auto ub = st.unsigned_body();
      st.ceremony_auth_sig = dev_sk.sign(ub, sovs2_ceremony_auth_domain());
      const Bytes seed = st.encode();
      const auto dev_vk = dev_sk.export_public();
      fuzz_binary_codec(
          "SOVS2 (CanonicalEnrollmentStatement)", seed,
          [&](View v) {
            try {
              auto dec = CanonicalEnrollmentStatement::decode(v);
              auto body = dec.unsigned_body();
              return sealed::crypto::VerificationKey::import_raw(dev_vk).verify(
                  body, sovs2_ceremony_auth_domain(), dec.ceremony_auth_sig);
            } catch (const std::exception&) {
              return false;
            }
          },
          true);
    }
#endif

    // 9. SPWO1: PendingWireOutbox::decode_entry (when services enabled)
#if defined(SEALED_HAVE_SERVICES)
    {
      using namespace sealed::preview_transport;
      std::array<Byte, 32> peer{};
      peer.fill(0xB1);
      Bytes wire(128, 0xB2);
      const Bytes seed = PendingWireOutbox::encode_entry(peer, 42, wire);
      fuzz_binary_codec(
          "SPWO1 (PendingWireOutbox)", seed,
          [](View v) {
            try {
              (void)PendingWireOutbox::decode_entry(v);
              return true;
            } catch (const std::exception&) {
              return false;
            }
          },
          true);
    }
#endif

    std::cout << "PASS: codec-fuzz-regression (all codecs survived boundary + PRNG mutation fuzzing)\n";
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "FATAL: " << ex.what() << '\n';
    return 1;
  }
}
