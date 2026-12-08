#include "sealed/update_manifest.hpp"

#include "sealed/codec.hpp"
#include "sealed/fs_atomic.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <cstring>
#include <fstream>
#include <set>

namespace sealed::release_update {

namespace {

constexpr char kRootMagic[5] = {'S', 'L', 'U', 'R', '1'};
constexpr char kTargetsMagic[5] = {'S', 'L', 'U', 'T', '1'};
constexpr char kTimestampMagic[5] = {'S', 'L', 'U', 'M', '1'};
constexpr char kStateMagic[5] = {'S', 'L', 'U', 'S', '1'};

constexpr char kRootCtx[] = "sealed.v2.update.root.slhdsa192s.v1";
constexpr char kTargetsCtx[] = "sealed.v2.update.targets.mldsa65.v1";
constexpr char kTimestampCtx[] = "sealed.v2.update.timestamp.mldsa65.v1";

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

void validate_artifact_name(std::string_view name) {
  need(!name.empty() && name.size() <= 128, "artifact name length invalid");
  need(name.find("..") == std::string_view::npos, "artifact name traversal rejected");
  for (char c : name) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
    need(ok, "artifact name contains disallowed character");
  }
}

Bytes root_body(std::uint64_t root_version, std::uint64_t expires_at, View next_root_vk,
                View targets_vk, View timestamp_vk) {
  need(root_version >= 1, "root_version must be >= 1");
  need(next_root_vk.size() == crypto::kSlhDsa192sPublicBytes, "invalid root_vk length");
  need(targets_vk.size() == 1952, "invalid targets_vk length");
  need(timestamp_vk.size() == 1952, "invalid timestamp_vk length");
  need(!crypto::ct_equal(targets_vk, timestamp_vk),
       "targets and timestamp signing keys must be strictly distinct");
  Bytes out;
  out.insert(out.end(), reinterpret_cast<const Byte*>(kRootMagic),
             reinterpret_cast<const Byte*>(kRootMagic) + 5);
  codec::append_u64(out, root_version);
  codec::append_u64(out, expires_at);
  put_blob(out, next_root_vk);
  put_blob(out, targets_vk);
  put_blob(out, timestamp_vk);
  return out;
}

Bytes targets_body(std::uint64_t targets_version, std::uint64_t expires_at,
                   const std::vector<ArtifactEntry>& artifacts) {
  need(targets_version >= 1, "targets_version must be >= 1");
  need(!artifacts.empty() && artifacts.size() <= 64, "invalid artifact count");
  std::set<std::string> seen;
  Bytes out;
  out.insert(out.end(), reinterpret_cast<const Byte*>(kTargetsMagic),
             reinterpret_cast<const Byte*>(kTargetsMagic) + 5);
  codec::append_u64(out, targets_version);
  codec::append_u64(out, expires_at);
  codec::append_u32(out, static_cast<std::uint32_t>(artifacts.size()));
  for (const auto& a : artifacts) {
    validate_artifact_name(a.name);
    need(seen.insert(a.name).second, "duplicate artifact name");
    put_blob(out, View{reinterpret_cast<const Byte*>(a.name.data()), a.name.size()});
    codec::append_u64(out, a.size);
    out.insert(out.end(), a.sha384.begin(), a.sha384.end());
  }
  return out;
}

Bytes timestamp_body(std::uint64_t timestamp_version, std::uint64_t expires_at,
                     std::uint64_t targets_version, const Sha384& targets_sha384) {
  need(timestamp_version >= 1 && targets_version >= 1, "versions must be >= 1");
  Bytes out;
  out.insert(out.end(), reinterpret_cast<const Byte*>(kTimestampMagic),
             reinterpret_cast<const Byte*>(kTimestampMagic) + 5);
  codec::append_u64(out, timestamp_version);
  codec::append_u64(out, expires_at);
  codec::append_u64(out, targets_version);
  out.insert(out.end(), targets_sha384.begin(), targets_sha384.end());
  return out;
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

RootMetadata sign_root_metadata(std::uint64_t root_version, std::uint64_t expires_at,
                                View next_root_vk, View targets_vk, View timestamp_vk,
                                const crypto::RecoverySigningKey& signing_root_key) {
  const auto body = root_body(root_version, expires_at, next_root_vk, targets_vk, timestamp_vk);
  RootMetadata m{};
  m.root_version = root_version;
  m.expires_at = expires_at;
  m.root_verify_key.assign(next_root_vk.begin(), next_root_vk.end());
  m.targets_verify_key.assign(targets_vk.begin(), targets_vk.end());
  m.timestamp_verify_key.assign(timestamp_vk.begin(), timestamp_vk.end());
  m.root_signature = signing_root_key.sign(body, ctx_view(kRootCtx));
  return m;
}

Bytes encode_root_metadata(const RootMetadata& m) {
  auto out = root_body(m.root_version, m.expires_at, m.root_verify_key, m.targets_verify_key,
                       m.timestamp_verify_key);
  need(m.root_signature.size() == crypto::kSlhDsa192sSignatureBytes, "bad root sig len");
  out.insert(out.end(), m.root_signature.begin(), m.root_signature.end());
  return out;
}

RootMetadata decode_root_metadata(View wire) {
  need(wire.size() > 5 && std::memcmp(wire.data(), kRootMagic, 5) == 0, "bad SLUR1 magic");
  std::size_t off = 5;
  RootMetadata m{};
  m.root_version = codec::read_u64(wire, off);
  m.expires_at = codec::read_u64(wire, off);
  m.root_verify_key = get_blob(wire, off, crypto::kSlhDsa192sPublicBytes);
  m.targets_verify_key = get_blob(wire, off, 1952);
  m.timestamp_verify_key = get_blob(wire, off, 1952);
  need(off + crypto::kSlhDsa192sSignatureBytes == wire.size(), "SLUR1 sig len/trailing");
  m.root_signature.assign(wire.begin() + static_cast<std::ptrdiff_t>(off), wire.end());
  (void)root_body(m.root_version, m.expires_at, m.root_verify_key, m.targets_verify_key,
                  m.timestamp_verify_key);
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
  need(wire.size() > 5 && std::memcmp(wire.data(), kTargetsMagic, 5) == 0, "bad SLUT1 magic");
  std::size_t off = 5;
  TargetsMetadata m{};
  m.targets_version = codec::read_u64(wire, off);
  m.expires_at = codec::read_u64(wire, off);
  const auto count = codec::read_u32(wire, off);
  need(count >= 1 && count <= 64, "invalid targets artifact count");
  m.artifacts.reserve(count);
  for (std::uint32_t i = 0; i < count; ++i) {
    const auto nb = get_blob(wire, off, 128);
    ArtifactEntry e{};
    e.name.assign(reinterpret_cast<const char*>(nb.data()), nb.size());
    validate_artifact_name(e.name);
    e.size = codec::read_u64(wire, off);
    need(off + 48 <= wire.size(), "truncated artifact sha384");
    std::memcpy(e.sha384.data(), wire.data() + off, 48);
    off += 48;
    m.artifacts.push_back(std::move(e));
  }
  need(off + sizeof(crypto::Signature) == wire.size(), "SLUT1 sig len/trailing");
  std::memcpy(m.targets_signature.data(), wire.data() + off, sizeof(crypto::Signature));
  (void)targets_body(m.targets_version, m.expires_at, m.artifacts);
  return m;
}

TimestampMetadata sign_timestamp_metadata(std::uint64_t timestamp_version, std::uint64_t expires_at,
                                          std::uint64_t targets_version, View targets_wire,
                                          const crypto::SigningKey& timestamp_key) {
  const auto digest = compute_sha384(targets_wire);
  const auto body = timestamp_body(timestamp_version, expires_at, targets_version, digest);
  TimestampMetadata m{};
  m.timestamp_version = timestamp_version;
  m.expires_at = expires_at;
  m.targets_version = targets_version;
  m.targets_wire_sha384 = digest;
  m.timestamp_signature = timestamp_key.sign(body, ctx_view(kTimestampCtx));
  return m;
}

Bytes encode_timestamp_metadata(const TimestampMetadata& m) {
  auto out = timestamp_body(m.timestamp_version, m.expires_at, m.targets_version,
                            m.targets_wire_sha384);
  out.insert(out.end(), m.timestamp_signature.begin(), m.timestamp_signature.end());
  return out;
}

TimestampMetadata decode_timestamp_metadata(View wire) {
  need(wire.size() > 5 && std::memcmp(wire.data(), kTimestampMagic, 5) == 0, "bad SLUM1 magic");
  std::size_t off = 5;
  TimestampMetadata m{};
  m.timestamp_version = codec::read_u64(wire, off);
  m.expires_at = codec::read_u64(wire, off);
  m.targets_version = codec::read_u64(wire, off);
  need(off + 48 + sizeof(crypto::Signature) == wire.size(), "SLUM1 len/trailing");
  std::memcpy(m.targets_wire_sha384.data(), wire.data() + off, 48);
  off += 48;
  std::memcpy(m.timestamp_signature.data(), wire.data() + off, sizeof(crypto::Signature));
  need(m.timestamp_version >= 1 && m.targets_version >= 1, "invalid timestamp versions");
  return m;
}

void save_verifier_state(const std::filesystem::path& path, const VerifierState& st) {
  need(st.pinned_root_vk.size() == crypto::kSlhDsa192sPublicBytes, "invalid pinned_root_vk");
  Bytes out;
  out.insert(out.end(), reinterpret_cast<const Byte*>(kStateMagic),
             reinterpret_cast<const Byte*>(kStateMagic) + 5);
  codec::append_u64(out, st.root_version);
  codec::append_u64(out, st.targets_version);
  codec::append_u64(out, st.timestamp_version);
  put_blob(out, st.pinned_root_vk);
  fs_atomic::write_file_atomic(path, out);
}

VerifierState load_verifier_state(const std::filesystem::path& path) {
  std::ifstream in(path, std::ios::binary);
  need(static_cast<bool>(in), "cannot read verifier state");
  const Bytes wire((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  need(wire.size() > 5 && std::memcmp(wire.data(), kStateMagic, 5) == 0, "bad SLUS1 magic");
  std::size_t off = 5;
  VerifierState st{};
  st.root_version = codec::read_u64(wire, off);
  st.targets_version = codec::read_u64(wire, off);
  st.timestamp_version = codec::read_u64(wire, off);
  st.pinned_root_vk = get_blob(wire, off, crypto::kSlhDsa192sPublicBytes);
  need(off == wire.size() && st.pinned_root_vk.size() == crypto::kSlhDsa192sPublicBytes,
       "corrupt SLUS1 state");
  return st;
}

ArtifactEntry verify_release_artifact(VerifierState& state,
                                      const std::filesystem::path& state_path, View root_wire,
                                      View timestamp_wire, View targets_wire,
                                      std::string_view artifact_name, View artifact_bytes,
                                      std::uint64_t now_s) {
  need(state.pinned_root_vk.size() == crypto::kSlhDsa192sPublicBytes,
       "missing pinned SLH-DSA-SHAKE-192s root key");
  const auto root = decode_root_metadata(root_wire);
  need(root.root_version >= state.root_version, "root metadata rollback rejected");
  need(now_s <= root.expires_at, "root metadata expired");
  const auto root_vk = crypto::RecoveryVerificationKey::import_raw(state.pinned_root_vk);
  const auto rbody = root_body(root.root_version, root.expires_at, root.root_verify_key,
                               root.targets_verify_key, root.timestamp_verify_key);
  need(root_vk.verify(rbody, ctx_view(kRootCtx), root.root_signature),
       "SLH-DSA-SHAKE-192s root signature invalid");

  // Verify Timestamp role with delegated ML-DSA-65 timestamp key.
  const auto ts = decode_timestamp_metadata(timestamp_wire);
  need(ts.timestamp_version >= state.timestamp_version, "timestamp rollback rejected");
  need(now_s <= ts.expires_at, "timestamp metadata expired (freeze attack rejected)");
  const auto ts_vk = crypto::VerificationKey::import_raw(root.timestamp_verify_key);
  const auto ts_body =
      timestamp_body(ts.timestamp_version, ts.expires_at, ts.targets_version, ts.targets_wire_sha384);
  need(ts_vk.verify(ts_body, ctx_view(kTimestampCtx), ts.timestamp_signature),
       "ML-DSA-65 timestamp signature invalid");

  // Verify Targets wire matches Timestamp SHA-384 digest and delegated ML-DSA-65 targets key.
  const auto actual_targets_sha384 = compute_sha384(targets_wire);
  need(crypto::ct_equal(actual_targets_sha384, ts.targets_wire_sha384),
       "targets metadata SHA-384 mismatch against signed timestamp");
  const auto targets = decode_targets_metadata(targets_wire);
  need(targets.targets_version == ts.targets_version, "targets version mismatch against timestamp");
  need(targets.targets_version >= state.targets_version, "targets metadata rollback rejected");
  need(now_s <= targets.expires_at, "targets metadata expired");
  const auto tgt_vk = crypto::VerificationKey::import_raw(root.targets_verify_key);
  const auto tgt_body = targets_body(targets.targets_version, targets.expires_at, targets.artifacts);
  need(tgt_vk.verify(tgt_body, ctx_view(kTargetsCtx), targets.targets_signature),
       "ML-DSA-65 targets signature invalid");

  // Match exact artifact entry, byte size, and SHA-384 digest!
  const ArtifactEntry* matched = nullptr;
  for (const auto& a : targets.artifacts) {
    if (a.name == artifact_name) {
      matched = &a;
      break;
    }
  }
  need(matched != nullptr, "requested artifact absent from signed targets manifest");
  need(artifact_bytes.size() == matched->size, "artifact byte size mismatch");
  const auto actual_art_sha384 = compute_sha384(artifact_bytes);
  need(crypto::ct_equal(actual_art_sha384, matched->sha384),
       "artifact SHA-384 digest mismatch (tampering detected)");

  // Commit monotonic anti-rollback state atomically ONLY after full verification passes!
  VerifierState next{};
  next.root_version = root.root_version;
  next.targets_version = targets.targets_version;
  next.timestamp_version = ts.timestamp_version;
  next.pinned_root_vk = root.root_verify_key;
  save_verifier_state(state_path, next);
  state = std::move(next);
  return *matched;
}

}  // namespace sealed::release_update
