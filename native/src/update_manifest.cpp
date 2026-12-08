#include "sealed/update_manifest.hpp"

#include "sealed/codec.hpp"
#include "sealed/fs_atomic.hpp"

#include <openssl/evp.h>

#include <cstring>
#include <set>

namespace sealed::release_update {

namespace {

constexpr char kRootMagic[5] = {'S', 'L', 'U', 'R', '2'};
constexpr char kSnapshotMagic[5] = {'S', 'L', 'U', 'N', '2'};
constexpr char kTimestampMagic[5] = {'S', 'L', 'U', 'M', '2'};
constexpr char kTargetsMagic[5] = {'S', 'L', 'U', 'T', '2'};
constexpr char kStateMagic[5] = {'S', 'L', 'U', 'S', '2'};

constexpr char kRootCtx[] = "sealed.v3.update.root.slhdsa192s.v2";
constexpr char kSnapshotCtx[] = "sealed.v3.update.snapshot.mldsa65.v2";
constexpr char kTimestampCtx[] = "sealed.v3.update.timestamp.mldsa65.v2";
constexpr char kTargetsCtx[] = "sealed.v3.update.targets.mldsa65.v2";

View ctx_view(const char* s) noexcept {
  return {reinterpret_cast<const Byte*>(s), std::strlen(s)};
}

void need(bool ok, const char* msg) {
  if (!ok) throw Error(msg);
}

void put_blob(Bytes& out, View v) {
  need(v.size() <= 0x100000U, "blob too large");
  codec::append_u32(out, static_cast<std::uint32_t>(v.size()));
  out.insert(out.end(), v.begin(), v.end());
}

Bytes get_blob(View in, std::size_t& off, std::size_t max_len) {
  const auto n = codec::read_u32(in, off);
  need(n <= max_len && off + n <= in.size(), "truncated or oversized blob");
  Bytes out(in.begin() + static_cast<std::ptrdiff_t>(off),
            in.begin() + static_cast<std::ptrdiff_t>(off + n));
  off += n;
  return out;
}

void validate_ident(std::string_view s, std::size_t max_len, const char* what) {
  need(!s.empty() && s.size() <= max_len, what);
  need(s.find("..") == std::string_view::npos, "path traversal rejected");
  for (char c : s) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
    need(ok, what);
  }
}

void validate_root_keyset(std::uint32_t threshold, const std::vector<Bytes>& vks) {
  need(!vks.empty() && vks.size() <= kMaxRootKeys, "root key count out of bounds");
  need(threshold >= 1 && threshold <= vks.size(), "root threshold out of bounds");
  std::set<std::array<Byte, 32>> seen;
  for (const auto& vk : vks) {
    need(vk.size() == crypto::kSlhDsa192sPublicBytes, "invalid SLH-DSA root_vk length");
    need(seen.insert(root_key_id(vk)).second, "duplicate root key in keyset");
  }
}

Bytes root_body(std::uint64_t root_version, std::uint64_t expires_at, std::uint32_t root_threshold,
                const std::vector<Bytes>& root_vks, View snapshot_vk, View timestamp_vk,
                View targets_vk) {
  need(root_version >= 1, "root_version must be >= 1");
  validate_root_keyset(root_threshold, root_vks);
  need(snapshot_vk.size() == 1952 && timestamp_vk.size() == 1952 && targets_vk.size() == 1952,
       "invalid delegated ML-DSA-65 key length");
  need(!crypto::ct_equal(snapshot_vk, timestamp_vk) &&
           !crypto::ct_equal(snapshot_vk, targets_vk) &&
           !crypto::ct_equal(timestamp_vk, targets_vk),
       "snapshot, timestamp, and targets ML-DSA-65 keys must be pairwise distinct");

  Bytes out;
  out.insert(out.end(), reinterpret_cast<const Byte*>(kRootMagic),
             reinterpret_cast<const Byte*>(kRootMagic) + 5);
  codec::append_u64(out, root_version);
  codec::append_u64(out, expires_at);
  codec::append_u32(out, root_threshold);
  codec::append_u32(out, static_cast<std::uint32_t>(root_vks.size()));
  for (const auto& vk : root_vks) {
    put_blob(out, vk);
  }
  put_blob(out, snapshot_vk);
  put_blob(out, timestamp_vk);
  put_blob(out, targets_vk);
  return out;
}

Bytes snapshot_body(std::uint64_t snapshot_version, std::uint64_t expires_at,
                    std::uint64_t targets_version, const Sha384& targets_sha384) {
  need(snapshot_version >= 1 && targets_version >= 1, "snapshot/targets versions must be >= 1");
  Bytes out;
  out.insert(out.end(), reinterpret_cast<const Byte*>(kSnapshotMagic),
             reinterpret_cast<const Byte*>(kSnapshotMagic) + 5);
  codec::append_u64(out, snapshot_version);
  codec::append_u64(out, expires_at);
  codec::append_u64(out, targets_version);
  out.insert(out.end(), targets_sha384.begin(), targets_sha384.end());
  return out;
}

Bytes timestamp_body(std::uint64_t timestamp_version, std::uint64_t expires_at,
                     std::uint64_t snapshot_version, const Sha384& snapshot_sha384) {
  need(timestamp_version >= 1 && snapshot_version >= 1,
       "timestamp/snapshot versions must be >= 1");
  Bytes out;
  out.insert(out.end(), reinterpret_cast<const Byte*>(kTimestampMagic),
             reinterpret_cast<const Byte*>(kTimestampMagic) + 5);
  codec::append_u64(out, timestamp_version);
  codec::append_u64(out, expires_at);
  codec::append_u64(out, snapshot_version);
  out.insert(out.end(), snapshot_sha384.begin(), snapshot_sha384.end());
  return out;
}

Bytes targets_body(std::uint64_t targets_version, std::uint64_t expires_at,
                   const std::vector<ArtifactEntry>& artifacts) {
  need(targets_version >= 1, "targets_version must be >= 1");
  need(!artifacts.empty() && artifacts.size() <= 64, "invalid artifact count");
  std::set<std::pair<std::string, std::string>> seen;
  Bytes out;
  out.insert(out.end(), reinterpret_cast<const Byte*>(kTargetsMagic),
             reinterpret_cast<const Byte*>(kTargetsMagic) + 5);
  codec::append_u64(out, targets_version);
  codec::append_u64(out, expires_at);
  codec::append_u32(out, static_cast<std::uint32_t>(artifacts.size()));
  for (const auto& a : artifacts) {
    validate_ident(a.name, 128, "invalid artifact name");
    validate_ident(a.platform, 48, "invalid artifact platform");
    need(seen.insert({a.name, a.platform}).second, "duplicate (artifact, platform) entry");
    put_blob(out, View{reinterpret_cast<const Byte*>(a.name.data()), a.name.size()});
    put_blob(out, View{reinterpret_cast<const Byte*>(a.platform.data()), a.platform.size()});
    codec::append_u64(out, a.size);
    out.insert(out.end(), a.sha384.begin(), a.sha384.end());
  }
  return out;
}

// Counts valid distinct SLH-DSA-SHAKE-192s signatures from `authorized_vks` over `body`.
// Rejects duplicate key_ids in the signature list (never counts the same signer twice).
std::uint32_t count_valid_root_sigs(View body, const std::vector<RootSignature>& sigs,
                                    const std::vector<Bytes>& authorized_vks) {
  std::set<std::array<Byte, 32>> seen_sig_kids;
  std::uint32_t valid = 0;
  for (const auto& s : sigs) {
    need(seen_sig_kids.insert(s.key_id).second, "duplicate signer key_id in root signatures");
    if (s.signature.size() != crypto::kSlhDsa192sSignatureBytes) continue;
    for (const auto& vk_raw : authorized_vks) {
      if (root_key_id(vk_raw) == s.key_id) {
        const auto vk = crypto::RecoveryVerificationKey::import_raw(vk_raw);
        if (vk.verify(body, ctx_view(kRootCtx), s.signature)) {
          ++valid;
        }
        break;
      }
    }
  }
  return valid;
}

}  // namespace

Sha384 compute_sha384(View data) {
  Sha384 out{};
  unsigned int out_len = 0;
  auto* md_ctx = EVP_MD_CTX_new();
  need(md_ctx != nullptr, "EVP_MD_CTX_new failed");
  const bool ok = EVP_DigestInit_ex(md_ctx, EVP_sha384(), nullptr) == 1 &&
                  EVP_DigestUpdate(md_ctx, data.data(), data.size()) == 1 &&
                  EVP_DigestFinal_ex(md_ctx, out.data(), &out_len) == 1 && out_len == out.size();
  EVP_MD_CTX_free(md_ctx);
  need(ok, "SHA-384 digest failed");
  return out;
}

std::array<Byte, 32> root_key_id(View slh_vk) {
  need(slh_vk.size() == crypto::kSlhDsa192sPublicBytes, "invalid slh_vk size");
  return crypto::sha256(slh_vk);
}

RootMetadata sign_root_metadata(
    std::uint64_t root_version, std::uint64_t expires_at, std::uint32_t root_threshold,
    std::vector<Bytes> next_root_vks, View snapshot_vk, View timestamp_vk, View targets_vk,
    const std::vector<const crypto::RecoverySigningKey*>& signing_keys) {
  const auto body = root_body(root_version, expires_at, root_threshold, next_root_vks, snapshot_vk,
                              timestamp_vk, targets_vk);
  need(!signing_keys.empty() && signing_keys.size() <= 2 * kMaxRootKeys, "bad signer list size");
  RootMetadata m{};
  m.root_version = root_version;
  m.expires_at = expires_at;
  m.root_threshold = root_threshold;
  m.root_verify_keys = std::move(next_root_vks);
  m.snapshot_verify_key.assign(snapshot_vk.begin(), snapshot_vk.end());
  m.timestamp_verify_key.assign(timestamp_vk.begin(), timestamp_vk.end());
  m.targets_verify_key.assign(targets_vk.begin(), targets_vk.end());
  std::set<std::array<Byte, 32>> signed_kids;
  for (const auto* sk : signing_keys) {
    need(sk != nullptr, "null root signing key");
    const auto kid = root_key_id(sk->export_public());
    if (!signed_kids.insert(kid).second) continue;  // deduplicate overlapping old/new signers
    m.signatures.push_back(RootSignature{kid, sk->sign(body, ctx_view(kRootCtx))});
  }
  return m;
}

Bytes encode_root_metadata(const RootMetadata& m) {
  auto out = root_body(m.root_version, m.expires_at, m.root_threshold, m.root_verify_keys,
                       m.snapshot_verify_key, m.timestamp_verify_key, m.targets_verify_key);
  need(!m.signatures.empty() && m.signatures.size() <= 2 * kMaxRootKeys, "bad root sig count");
  codec::append_u32(out, static_cast<std::uint32_t>(m.signatures.size()));
  for (const auto& s : m.signatures) {
    need(s.signature.size() == crypto::kSlhDsa192sSignatureBytes, "bad SLH-DSA sig length");
    out.insert(out.end(), s.key_id.begin(), s.key_id.end());
    put_blob(out, s.signature);
  }
  return out;
}

RootMetadata decode_root_metadata(View wire) {
  need(wire.size() > 5 && wire.size() <= kMaxMetadataWireBytes &&
           std::memcmp(wire.data(), kRootMagic, 5) == 0,
       "bad SLUR2 magic or size");
  std::size_t off = 5;
  RootMetadata m{};
  m.root_version = codec::read_u64(wire, off);
  m.expires_at = codec::read_u64(wire, off);
  m.root_threshold = codec::read_u32(wire, off);
  const auto nkeys = codec::read_u32(wire, off);
  need(nkeys >= 1 && nkeys <= kMaxRootKeys, "root key count out of bounds");
  m.root_verify_keys.reserve(nkeys);
  for (std::uint32_t i = 0; i < nkeys; ++i) {
    m.root_verify_keys.push_back(get_blob(wire, off, crypto::kSlhDsa192sPublicBytes));
  }
  m.snapshot_verify_key = get_blob(wire, off, 1952);
  m.timestamp_verify_key = get_blob(wire, off, 1952);
  m.targets_verify_key = get_blob(wire, off, 1952);
  const auto nsigs = codec::read_u32(wire, off);
  need(nsigs >= 1 && nsigs <= 2 * kMaxRootKeys, "root sig count out of bounds");
  m.signatures.reserve(nsigs);
  for (std::uint32_t i = 0; i < nsigs; ++i) {
    need(off + 32 <= wire.size(), "truncated sig key_id");
    RootSignature rs{};
    std::memcpy(rs.key_id.data(), wire.data() + off, 32);
    off += 32;
    rs.signature = get_blob(wire, off, crypto::kSlhDsa192sSignatureBytes);
    need(rs.signature.size() == crypto::kSlhDsa192sSignatureBytes, "bad sig length");
    m.signatures.push_back(std::move(rs));
  }
  need(off == wire.size(), "trailing bytes in SLUR2");
  (void)root_body(m.root_version, m.expires_at, m.root_threshold, m.root_verify_keys,
                  m.snapshot_verify_key, m.timestamp_verify_key, m.targets_verify_key);
  return m;
}

SnapshotMetadata sign_snapshot_metadata(std::uint64_t snapshot_version, std::uint64_t expires_at,
                                        std::uint64_t targets_version, View targets_wire,
                                        const crypto::SigningKey& snapshot_key) {
  const auto digest = compute_sha384(targets_wire);
  const auto body = snapshot_body(snapshot_version, expires_at, targets_version, digest);
  SnapshotMetadata m{};
  m.snapshot_version = snapshot_version;
  m.expires_at = expires_at;
  m.targets_version = targets_version;
  m.targets_wire_sha384 = digest;
  m.snapshot_signature = snapshot_key.sign(body, ctx_view(kSnapshotCtx));
  return m;
}

Bytes encode_snapshot_metadata(const SnapshotMetadata& m) {
  auto out = snapshot_body(m.snapshot_version, m.expires_at, m.targets_version,
                           m.targets_wire_sha384);
  out.insert(out.end(), m.snapshot_signature.begin(), m.snapshot_signature.end());
  return out;
}

SnapshotMetadata decode_snapshot_metadata(View wire) {
  need(wire.size() > 5 && wire.size() <= kMaxMetadataWireBytes &&
           std::memcmp(wire.data(), kSnapshotMagic, 5) == 0,
       "bad SLUN2 magic or size");
  std::size_t off = 5;
  SnapshotMetadata m{};
  m.snapshot_version = codec::read_u64(wire, off);
  m.expires_at = codec::read_u64(wire, off);
  m.targets_version = codec::read_u64(wire, off);
  need(off + 48 + sizeof(crypto::Signature) == wire.size(), "SLUN2 len/trailing");
  std::memcpy(m.targets_wire_sha384.data(), wire.data() + off, 48);
  off += 48;
  std::memcpy(m.snapshot_signature.data(), wire.data() + off, sizeof(crypto::Signature));
  need(m.snapshot_version >= 1 && m.targets_version >= 1, "invalid snapshot versions");
  return m;
}

TimestampMetadata sign_timestamp_metadata(std::uint64_t timestamp_version, std::uint64_t expires_at,
                                          std::uint64_t snapshot_version, View snapshot_wire,
                                          const crypto::SigningKey& timestamp_key) {
  const auto digest = compute_sha384(snapshot_wire);
  const auto body = timestamp_body(timestamp_version, expires_at, snapshot_version, digest);
  TimestampMetadata m{};
  m.timestamp_version = timestamp_version;
  m.expires_at = expires_at;
  m.snapshot_version = snapshot_version;
  m.snapshot_wire_sha384 = digest;
  m.timestamp_signature = timestamp_key.sign(body, ctx_view(kTimestampCtx));
  return m;
}

Bytes encode_timestamp_metadata(const TimestampMetadata& m) {
  auto out = timestamp_body(m.timestamp_version, m.expires_at, m.snapshot_version,
                            m.snapshot_wire_sha384);
  out.insert(out.end(), m.timestamp_signature.begin(), m.timestamp_signature.end());
  return out;
}

TimestampMetadata decode_timestamp_metadata(View wire) {
  need(wire.size() > 5 && wire.size() <= kMaxMetadataWireBytes &&
           std::memcmp(wire.data(), kTimestampMagic, 5) == 0,
       "bad SLUM2 magic or size");
  std::size_t off = 5;
  TimestampMetadata m{};
  m.timestamp_version = codec::read_u64(wire, off);
  m.expires_at = codec::read_u64(wire, off);
  m.snapshot_version = codec::read_u64(wire, off);
  need(off + 48 + sizeof(crypto::Signature) == wire.size(), "SLUM2 len/trailing");
  std::memcpy(m.snapshot_wire_sha384.data(), wire.data() + off, 48);
  off += 48;
  std::memcpy(m.timestamp_signature.data(), wire.data() + off, sizeof(crypto::Signature));
  need(m.timestamp_version >= 1 && m.snapshot_version >= 1, "invalid timestamp versions");
  return m;
}

TargetsMetadata sign_targets_metadata(std::uint64_t targets_version, std::uint64_t expires_at,
                                      std::vector<ArtifactEntry> artifacts,
                                      const crypto::SigningKey& targets_key) {
  const auto body = targets_body(targets_version, expires_at, artifacts);
  TargetsMetadata m{};
  m.targets_version = targets_version;
  m.expires_at = expires_at;
  m.artifacts = std::move(artifacts);
  m.targets_signature = targets_key.sign(body, ctx_view(kTargetsCtx));
  return m;
}

Bytes encode_targets_metadata(const TargetsMetadata& m) {
  auto out = targets_body(m.targets_version, m.expires_at, m.artifacts);
  out.insert(out.end(), m.targets_signature.begin(), m.targets_signature.end());
  return out;
}

TargetsMetadata decode_targets_metadata(View wire) {
  need(wire.size() > 5 && wire.size() <= kMaxMetadataWireBytes &&
           std::memcmp(wire.data(), kTargetsMagic, 5) == 0,
       "bad SLUT2 magic or size");
  std::size_t off = 5;
  TargetsMetadata m{};
  m.targets_version = codec::read_u64(wire, off);
  m.expires_at = codec::read_u64(wire, off);
  const auto count = codec::read_u32(wire, off);
  need(count >= 1 && count <= 64, "invalid targets artifact count");
  m.artifacts.reserve(count);
  for (std::uint32_t i = 0; i < count; ++i) {
    const auto nb = get_blob(wire, off, 128);
    const auto pb = get_blob(wire, off, 48);
    ArtifactEntry e{};
    e.name.assign(reinterpret_cast<const char*>(nb.data()), nb.size());
    e.platform.assign(reinterpret_cast<const char*>(pb.data()), pb.size());
    validate_ident(e.name, 128, "invalid artifact name");
    validate_ident(e.platform, 48, "invalid artifact platform");
    e.size = codec::read_u64(wire, off);
    need(off + 48 <= wire.size(), "truncated artifact sha384");
    std::memcpy(e.sha384.data(), wire.data() + off, 48);
    off += 48;
    m.artifacts.push_back(std::move(e));
  }
  need(off + sizeof(crypto::Signature) == wire.size(), "SLUT2 sig len/trailing");
  std::memcpy(m.targets_signature.data(), wire.data() + off, sizeof(crypto::Signature));
  (void)targets_body(m.targets_version, m.expires_at, m.artifacts);
  return m;
}

void save_verifier_state(const std::filesystem::path& path, const VerifierState& st) {
  validate_root_keyset(st.root_threshold, st.pinned_root_vks);
  Bytes out;
  out.insert(out.end(), reinterpret_cast<const Byte*>(kStateMagic),
             reinterpret_cast<const Byte*>(kStateMagic) + 5);
  codec::append_u64(out, st.root_version);
  codec::append_u64(out, st.snapshot_version);
  codec::append_u64(out, st.timestamp_version);
  codec::append_u64(out, st.targets_version);
  codec::append_u32(out, st.root_threshold);
  codec::append_u32(out, static_cast<std::uint32_t>(st.pinned_root_vks.size()));
  for (const auto& vk : st.pinned_root_vks) {
    put_blob(out, vk);
  }
  out.insert(out.end(), st.last_root_sha384.begin(), st.last_root_sha384.end());
  out.insert(out.end(), st.last_snapshot_sha384.begin(), st.last_snapshot_sha384.end());
  out.insert(out.end(), st.last_timestamp_sha384.begin(), st.last_timestamp_sha384.end());
  out.insert(out.end(), st.last_targets_sha384.begin(), st.last_targets_sha384.end());
  fs_atomic::write_file_atomic(path, out);
}

VerifierState load_verifier_state(const std::filesystem::path& path) {
  const auto wire = fs_atomic::read_file_bounded_no_symlink(path, 65536);
  need(wire.size() > 5 && std::memcmp(wire.data(), kStateMagic, 5) == 0, "bad SLUS2 magic");
  std::size_t off = 5;
  VerifierState st{};
  st.root_version = codec::read_u64(wire, off);
  st.snapshot_version = codec::read_u64(wire, off);
  st.timestamp_version = codec::read_u64(wire, off);
  st.targets_version = codec::read_u64(wire, off);
  st.root_threshold = codec::read_u32(wire, off);
  const auto nkeys = codec::read_u32(wire, off);
  need(nkeys >= 1 && nkeys <= kMaxRootKeys, "bad persisted root key count");
  st.pinned_root_vks.reserve(nkeys);
  for (std::uint32_t i = 0; i < nkeys; ++i) {
    st.pinned_root_vks.push_back(get_blob(wire, off, crypto::kSlhDsa192sPublicBytes));
  }
  need(off + 4 * 48 == wire.size(), "truncated or trailing SLUS2 digests");
  std::memcpy(st.last_root_sha384.data(), wire.data() + off, 48);
  off += 48;
  std::memcpy(st.last_snapshot_sha384.data(), wire.data() + off, 48);
  off += 48;
  std::memcpy(st.last_timestamp_sha384.data(), wire.data() + off, 48);
  off += 48;
  std::memcpy(st.last_targets_sha384.data(), wire.data() + off, 48);
  validate_root_keyset(st.root_threshold, st.pinned_root_vks);
  return st;
}

ArtifactEntry verify_release_artifact(VerifierState& state,
                                      const std::filesystem::path& state_path, View root_wire,
                                      View timestamp_wire, View snapshot_wire, View targets_wire,
                                      std::string_view artifact_name,
                                      std::string_view expected_platform, View artifact_bytes,
                                      std::uint64_t now_s) {
  // Defend against stale in-memory state: if persisted SLUS2 state exists on disk, reload it and
  // refuse to regress behind disk state!
  std::error_code ec;
  if (!state_path.empty() && std::filesystem::exists(state_path, ec)) {
    const auto disk = load_verifier_state(state_path);
    if (disk.root_version > state.root_version ||
        disk.snapshot_version > state.snapshot_version ||
        disk.timestamp_version > state.timestamp_version ||
        disk.targets_version > state.targets_version) {
      state = disk;
    }
  }
  validate_root_keyset(state.root_threshold, state.pinned_root_vks);

  // 1. Verify Root metadata (`SLUR2`): threshold SLH-DSA-SHAKE-192s, strict sequential step
  //    (N or N+1 ONLY), dual old+new authorization on rotation, exact SHA-384 pin on equal version.
  const auto root = decode_root_metadata(root_wire);
  const auto root_sha384 = compute_sha384(root_wire);
  const auto rbody = root_body(root.root_version, root.expires_at, root.root_threshold,
                               root.root_verify_keys, root.snapshot_verify_key,
                               root.timestamp_verify_key, root.targets_verify_key);

  if (state.root_version == 0) {
    need(root.root_version == 1, "initial bootstrap root must be version 1");
  } else if (root.root_version == state.root_version) {
    need(crypto::ct_equal(root_sha384, state.last_root_sha384),
         "conflicting signed Root metadata at identical version rejected");
  } else {
    need(root.root_version == state.root_version + 1,
         "non-sequential Root version jump or rollback rejected (must step N -> N+1)");
  }
  need(now_s <= root.expires_at, "Root metadata expired");

  const auto valid_old = count_valid_root_sigs(rbody, root.signatures, state.pinned_root_vks);
  need(valid_old >= state.root_threshold,
       "Root metadata failed pinned SLH-DSA-SHAKE-192s threshold");

  const bool rotating_root = (state.root_version == 0) || (root.root_version == state.root_version + 1);
  if (rotating_root) {
    const auto valid_new = count_valid_root_sigs(rbody, root.signatures, root.root_verify_keys);
    need(valid_new >= root.root_threshold,
         "Root rotation failed incoming SLH-DSA-SHAKE-192s threshold (TUF 5.3.5)");
  }

  // 2. Verify Timestamp metadata (`SLUM2`): distinct ML-DSA-65 key, freshness, anti-rollback &
  //    equal-version anti-equivocation.
  const auto ts = decode_timestamp_metadata(timestamp_wire);
  const auto ts_sha384 = compute_sha384(timestamp_wire);
  if (state.timestamp_version > 0 && ts.timestamp_version == state.timestamp_version) {
    need(crypto::ct_equal(ts_sha384, state.last_timestamp_sha384),
         "conflicting signed Timestamp metadata at identical version rejected");
  } else {
    need(ts.timestamp_version > state.timestamp_version, "Timestamp version rollback rejected");
  }
  need(now_s <= ts.expires_at, "Timestamp metadata expired (freeze attack rejected)");
  const auto ts_vk = crypto::VerificationKey::import_raw(root.timestamp_verify_key);
  const auto ts_body = timestamp_body(ts.timestamp_version, ts.expires_at, ts.snapshot_version,
                                      ts.snapshot_wire_sha384);
  need(ts_vk.verify(ts_body, ctx_view(kTimestampCtx), ts.timestamp_signature),
       "ML-DSA-65 Timestamp signature invalid");

  // 3. Verify Snapshot metadata (`SLUN2`): matches Timestamp SHA-384 & version, distinct key,
  //    anti-rollback & equal-version anti-equivocation.
  const auto snap_sha384 = compute_sha384(snapshot_wire);
  need(crypto::ct_equal(snap_sha384, ts.snapshot_wire_sha384),
       "Snapshot SHA-384 mismatch against signed Timestamp");
  const auto snap = decode_snapshot_metadata(snapshot_wire);
  need(snap.snapshot_version == ts.snapshot_version, "Snapshot version mismatch against Timestamp");
  if (state.snapshot_version > 0 && snap.snapshot_version == state.snapshot_version) {
    need(crypto::ct_equal(snap_sha384, state.last_snapshot_sha384),
         "conflicting signed Snapshot metadata at identical version rejected");
  } else {
    need(snap.snapshot_version > state.snapshot_version, "Snapshot version rollback rejected");
  }
  need(now_s <= snap.expires_at, "Snapshot metadata expired");
  const auto snap_vk = crypto::VerificationKey::import_raw(root.snapshot_verify_key);
  const auto snap_body = snapshot_body(snap.snapshot_version, snap.expires_at, snap.targets_version,
                                       snap.targets_wire_sha384);
  need(snap_vk.verify(snap_body, ctx_view(kSnapshotCtx), snap.snapshot_signature),
       "ML-DSA-65 Snapshot signature invalid");

  // 4. Verify Targets metadata (`SLUT2`): matches Snapshot SHA-384 & version, distinct key,
  //    anti-rollback & equal-version anti-equivocation.
  const auto tgt_sha384 = compute_sha384(targets_wire);
  need(crypto::ct_equal(tgt_sha384, snap.targets_wire_sha384),
       "Targets SHA-384 mismatch against signed Snapshot");
  const auto targets = decode_targets_metadata(targets_wire);
  need(targets.targets_version == snap.targets_version,
       "Targets version mismatch against Snapshot");
  if (state.targets_version > 0 && targets.targets_version == state.targets_version) {
    need(crypto::ct_equal(tgt_sha384, state.last_targets_sha384),
         "conflicting signed Targets metadata at identical version rejected");
  } else {
    need(targets.targets_version > state.targets_version, "Targets version rollback rejected");
  }
  need(now_s <= targets.expires_at, "Targets metadata expired");
  const auto tgt_vk = crypto::VerificationKey::import_raw(root.targets_verify_key);
  const auto tgt_body = targets_body(targets.targets_version, targets.expires_at, targets.artifacts);
  need(tgt_vk.verify(tgt_body, ctx_view(kTargetsCtx), targets.targets_signature),
       "ML-DSA-65 Targets signature invalid");

  // 5. Match exact (artifact_name, expected_platform, byte_size, SHA-384).
  const ArtifactEntry* matched = nullptr;
  for (const auto& a : targets.artifacts) {
    if (a.name == artifact_name && a.platform == expected_platform) {
      matched = &a;
      break;
    }
  }
  need(matched != nullptr, "requested (artifact, platform) absent from signed Targets manifest");
  need(artifact_bytes.size() == matched->size, "artifact byte size mismatch");
  const auto actual_art_sha384 = compute_sha384(artifact_bytes);
  need(crypto::ct_equal(actual_art_sha384, matched->sha384),
       "artifact SHA-384 digest mismatch (tampering detected)");

  // 6. Commit monotonic anti-rollback + anti-equivocation state atomically ONLY on full pass.
  VerifierState next{};
  next.root_version = root.root_version;
  next.snapshot_version = snap.snapshot_version;
  next.timestamp_version = ts.timestamp_version;
  next.targets_version = targets.targets_version;
  next.root_threshold = root.root_threshold;
  next.pinned_root_vks = root.root_verify_keys;
  next.last_root_sha384 = root_sha384;
  next.last_snapshot_sha384 = snap_sha384;
  next.last_timestamp_sha384 = ts_sha384;
  next.last_targets_sha384 = tgt_sha384;
  save_verifier_state(state_path, next);
  state = std::move(next);
  return *matched;
}

ArtifactEntry verify_and_stage_release_file(
    VerifierState& state, const std::filesystem::path& state_path, View root_wire,
    View timestamp_wire, View snapshot_wire, View targets_wire, std::string_view artifact_name,
    std::string_view expected_platform, const std::filesystem::path& downloaded_artifact_path,
    const std::filesystem::path& verified_out_path, std::uint64_t now_s,
    std::size_t max_artifact_bytes) {
  // Single read via symlink-safe bounded reader closes verification-to-install TOCTOU:
  // the exact verified bytes in memory are atomically staged to verified_out_path.
  const auto bytes =
      fs_atomic::read_file_bounded_no_symlink(downloaded_artifact_path, max_artifact_bytes);
  const auto entry = verify_release_artifact(state, state_path, root_wire, timestamp_wire,
                                             snapshot_wire, targets_wire, artifact_name,
                                             expected_platform, bytes, now_s);
  fs_atomic::write_file_atomic(verified_out_path, bytes, 0600U, max_artifact_bytes);
  return entry;
}

}  // namespace sealed::release_update
