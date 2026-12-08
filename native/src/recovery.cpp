#include "sealed/recovery.hpp"
#include "sealed/codec.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>

namespace sealed::recovery {
namespace {

constexpr std::size_t kMlDsaVkLen = 1952;
constexpr std::size_t kMlDsaSigLen = 3309;
constexpr std::size_t kMaxReasonLen = 64;
constexpr char kAnchorMagic[5] = {'S', 'L', 'R', 'A', '1'};
constexpr char kRecoveryMagic[5] = {'S', 'L', 'R', 'R', '1'};

const View kAnchorRootCtx{reinterpret_cast<const Byte*>("sealed.v2.recovery.anchor.root.v1"), 33};
const View kAnchorRecCtx{reinterpret_cast<const Byte*>("sealed.v2.recovery.anchor.slh.v1"), 32};
const View kRecSlhCtx{reinterpret_cast<const Byte*>("sealed.v2.recovery.root.slh.v1"), 30};
const View kRecPopCtx{reinterpret_cast<const Byte*>("sealed.v2.recovery.root.pop.v1"), 30};

void need(bool ok, const std::string& msg) {
  if (!ok) throw Error(msg);
}

void append_bytes(Bytes& out, const char* p, std::size_t n) {
  out.insert(out.end(), reinterpret_cast<const Byte*>(p), reinterpret_cast<const Byte*>(p) + n);
}

Bytes anchor_body(const RecoveryAnchor& a) {
  need(a.root_verify_key.size() == kMlDsaVkLen, "invalid root_verify_key length");
  need(a.recovery_verify_key.size() == crypto::kSlhDsa192sPublicBytes,
       "invalid recovery_verify_key length");
  Bytes out;
  out.reserve(5 + 32 + 8 + kMlDsaVkLen + crypto::kSlhDsa192sPublicBytes);
  append_bytes(out, kAnchorMagic, sizeof(kAnchorMagic));
  out.insert(out.end(), a.account_id.begin(), a.account_id.end());
  codec::append_u64(out, a.created_at);
  out.insert(out.end(), a.root_verify_key.begin(), a.root_verify_key.end());
  out.insert(out.end(), a.recovery_verify_key.begin(), a.recovery_verify_key.end());
  return out;
}

Bytes recovery_body(const RootRecoveryTransition& tr) {
  need(tr.recovery_epoch >= 1, "recovery_epoch must be >= 1");
  need(tr.expires_at > tr.issued_at, "invalid recovery validity window");
  need(tr.new_root_verify_key.size() == kMlDsaVkLen, "invalid new_root_verify_key length");
  need(tr.reason.size() <= kMaxReasonLen, "recovery reason exceeds bound");
  for (unsigned char c : tr.reason) {
    need(c >= 0x20 && c <= 0x7E, "recovery reason must be printable ASCII");
  }
  Bytes out;
  out.reserve(5 + 32 + 8 + 8 + 8 + 32 + kMlDsaVkLen + 4 + tr.reason.size());
  append_bytes(out, kRecoveryMagic, sizeof(kRecoveryMagic));
  out.insert(out.end(), tr.account_id.begin(), tr.account_id.end());
  codec::append_u64(out, tr.recovery_epoch);
  codec::append_u64(out, tr.issued_at);
  codec::append_u64(out, tr.expires_at);
  out.insert(out.end(), tr.prev_root_digest.begin(), tr.prev_root_digest.end());
  out.insert(out.end(), tr.new_root_verify_key.begin(), tr.new_root_verify_key.end());
  codec::append_u32(out, static_cast<std::uint32_t>(tr.reason.size()));
  append_bytes(out, tr.reason.data(), tr.reason.size());
  return out;
}

}  // namespace

RecoveryAnchor create_recovery_anchor(const AccountId& account_id,
                                      const crypto::SigningKey& root_key,
                                      const crypto::RecoverySigningKey& recovery_key,
                                      std::uint64_t created_at) {
  RecoveryAnchor a;
  a.account_id = account_id;
  a.created_at = created_at;
  a.root_verify_key = root_key.export_public();
  a.recovery_verify_key = recovery_key.export_public();
  const Bytes body = anchor_body(a);
  a.root_signature = root_key.sign(body, kAnchorRootCtx);
  a.recovery_signature = recovery_key.sign(body, kAnchorRecCtx);
  return a;
}

bool verify_recovery_anchor(const RecoveryAnchor& anchor) {
  if (anchor.root_verify_key.size() != kMlDsaVkLen ||
      anchor.recovery_verify_key.size() != crypto::kSlhDsa192sPublicBytes ||
      anchor.recovery_signature.size() != crypto::kSlhDsa192sSignatureBytes) {
    return false;
  }
  try {
    const Bytes body = anchor_body(anchor);
    const auto rvk = crypto::VerificationKey::import_raw(anchor.root_verify_key);
    if (!rvk.verify(body, kAnchorRootCtx, anchor.root_signature)) return false;
    const auto slh = crypto::RecoveryVerificationKey::import_raw(anchor.recovery_verify_key);
    return slh.verify(body, kAnchorRecCtx, anchor.recovery_signature);
  } catch (const std::exception&) {
    return false;
  }
}

Bytes encode_recovery_anchor_wire(const RecoveryAnchor& anchor) {
  need(anchor.recovery_signature.size() == crypto::kSlhDsa192sSignatureBytes,
       "invalid recovery signature length");
  Bytes out = anchor_body(anchor);
  out.insert(out.end(), anchor.root_signature.begin(), anchor.root_signature.end());
  out.insert(out.end(), anchor.recovery_signature.begin(), anchor.recovery_signature.end());
  return out;
}

RecoveryAnchor decode_recovery_anchor_wire(View wire) {
  constexpr std::size_t kExact =
      5 + 32 + 8 + kMlDsaVkLen + crypto::kSlhDsa192sPublicBytes + kMlDsaSigLen +
      crypto::kSlhDsa192sSignatureBytes;
  need(wire.size() == kExact, "SLRA1 exact length mismatch");
  need(std::memcmp(wire.data(), kAnchorMagic, sizeof(kAnchorMagic)) == 0, "invalid SLRA1 magic");
  std::size_t off = 5;
  RecoveryAnchor a;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), 32, a.account_id.begin());
  off += 32;
  a.created_at = codec::read_u64(wire, off);
  a.root_verify_key.assign(wire.begin() + static_cast<std::ptrdiff_t>(off),
                           wire.begin() + static_cast<std::ptrdiff_t>(off + kMlDsaVkLen));
  off += kMlDsaVkLen;
  a.recovery_verify_key.assign(
      wire.begin() + static_cast<std::ptrdiff_t>(off),
      wire.begin() + static_cast<std::ptrdiff_t>(off + crypto::kSlhDsa192sPublicBytes));
  off += crypto::kSlhDsa192sPublicBytes;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), kMlDsaSigLen,
              a.root_signature.begin());
  off += kMlDsaSigLen;
  a.recovery_signature.assign(
      wire.begin() + static_cast<std::ptrdiff_t>(off),
      wire.begin() + static_cast<std::ptrdiff_t>(off + crypto::kSlhDsa192sSignatureBytes));
  off += crypto::kSlhDsa192sSignatureBytes;
  need(off == wire.size(), "trailing SLRA1 bytes");
  return a;
}

RootRecoveryTransition create_root_recovery(const AccountId& account_id,
                                            std::uint64_t recovery_epoch,
                                            View prev_root_verify_key,
                                            const crypto::SigningKey& new_root_key,
                                            const crypto::RecoverySigningKey& recovery_key,
                                            std::uint64_t issued_at, std::uint64_t expires_at,
                                            std::string_view reason) {
  need(prev_root_verify_key.size() == kMlDsaVkLen, "invalid prev_root_verify_key length");
  RootRecoveryTransition tr;
  tr.account_id = account_id;
  tr.recovery_epoch = recovery_epoch;
  tr.issued_at = issued_at;
  tr.expires_at = expires_at;
  tr.prev_root_digest = crypto::sha256(prev_root_verify_key);
  tr.new_root_verify_key = new_root_key.export_public();
  need(!crypto::ct_equal(prev_root_verify_key, tr.new_root_verify_key),
       "new root key must differ from replaced root key");
  tr.reason.assign(reason);
  const Bytes body = recovery_body(tr);
  tr.recovery_signature = recovery_key.sign(body, kRecSlhCtx);
  tr.new_root_pop = new_root_key.sign(body, kRecPopCtx);
  return tr;
}

bool verify_root_recovery(const RootRecoveryTransition& tr, View pinned_recovery_vk,
                          View current_root_vk, std::uint64_t current_epoch, std::uint64_t now) {
  if (pinned_recovery_vk.size() != crypto::kSlhDsa192sPublicBytes ||
      current_root_vk.size() != kMlDsaVkLen ||
      tr.new_root_verify_key.size() != kMlDsaVkLen ||
      tr.recovery_signature.size() != crypto::kSlhDsa192sSignatureBytes) {
    return false;
  }
  if (tr.recovery_epoch <= current_epoch) return false;
  if (now < tr.issued_at || now > tr.expires_at) return false;
  if (crypto::ct_equal(current_root_vk, tr.new_root_verify_key)) return false;
  const Digest expected_prev = crypto::sha256(current_root_vk);
  if (!crypto::ct_equal(expected_prev, tr.prev_root_digest)) return false;
  try {
    const Bytes body = recovery_body(tr);
    const auto slh = crypto::RecoveryVerificationKey::import_raw(pinned_recovery_vk);
    if (!slh.verify(body, kRecSlhCtx, tr.recovery_signature)) return false;
    const auto new_vk = crypto::VerificationKey::import_raw(tr.new_root_verify_key);
    return new_vk.verify(body, kRecPopCtx, tr.new_root_pop);
  } catch (const std::exception&) {
    return false;
  }
}

Bytes encode_root_recovery_wire(const RootRecoveryTransition& tr) {
  need(tr.recovery_signature.size() == crypto::kSlhDsa192sSignatureBytes,
       "invalid SLRR1 recovery signature length");
  Bytes out = recovery_body(tr);
  out.insert(out.end(), tr.recovery_signature.begin(), tr.recovery_signature.end());
  out.insert(out.end(), tr.new_root_pop.begin(), tr.new_root_pop.end());
  return out;
}

RootRecoveryTransition decode_root_recovery_wire(View wire) {
  constexpr std::size_t kMinLen = 5 + 32 + 8 + 8 + 8 + 32 + kMlDsaVkLen + 4 +
                                  crypto::kSlhDsa192sSignatureBytes + kMlDsaSigLen;
  need(wire.size() >= kMinLen && wire.size() <= kMinLen + kMaxReasonLen,
       "SLRR1 length out of bounds");
  need(std::memcmp(wire.data(), kRecoveryMagic, sizeof(kRecoveryMagic)) == 0,
       "invalid SLRR1 magic");
  std::size_t off = 5;
  RootRecoveryTransition tr;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), 32, tr.account_id.begin());
  off += 32;
  tr.recovery_epoch = codec::read_u64(wire, off);
  tr.issued_at = codec::read_u64(wire, off);
  tr.expires_at = codec::read_u64(wire, off);
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), 32, tr.prev_root_digest.begin());
  off += 32;
  tr.new_root_verify_key.assign(wire.begin() + static_cast<std::ptrdiff_t>(off),
                                wire.begin() + static_cast<std::ptrdiff_t>(off + kMlDsaVkLen));
  off += kMlDsaVkLen;
  const std::uint32_t rlen = codec::read_u32(wire, off);
  need(rlen <= kMaxReasonLen && off + rlen + crypto::kSlhDsa192sSignatureBytes + kMlDsaSigLen == wire.size(),
       "SLRR1 reason/trailing length mismatch");
  tr.reason.assign(reinterpret_cast<const char*>(wire.data() + off), rlen);
  off += rlen;
  tr.recovery_signature.assign(
      wire.begin() + static_cast<std::ptrdiff_t>(off),
      wire.begin() + static_cast<std::ptrdiff_t>(off + crypto::kSlhDsa192sSignatureBytes));
  off += crypto::kSlhDsa192sSignatureBytes;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), kMlDsaSigLen,
              tr.new_root_pop.begin());
  off += kMlDsaSigLen;
  need(off == wire.size(), "trailing SLRR1 bytes");
  return tr;
}

PeerIdentityPin PeerIdentityPin::from_anchor(const RecoveryAnchor& anchor) {
  need(verify_recovery_anchor(anchor), "unverified recovery anchor refused");
  return PeerIdentityPin{anchor.account_id, anchor.root_verify_key, anchor.recovery_verify_key, 0};
}

void PeerIdentityPin::apply_recovery(const RootRecoveryTransition& tr, std::uint64_t now) {
  need(crypto::ct_equal(tr.account_id, account_id), "recovery account_id mismatch");
  need(verify_root_recovery(tr, recovery_verify_key, active_root_verify_key, recovery_epoch, now),
       "root recovery verification failed (blocking unauthorized root replacement)");
  active_root_verify_key = tr.new_root_verify_key;
  recovery_epoch = tr.recovery_epoch;
}

std::string normalize_handle(std::string_view raw) {
  if (!raw.empty() && raw.front() == '@') raw.remove_prefix(1);
  need(raw.size() >= 3 && raw.size() <= 32, "handle length must be 3..32 ASCII characters");
  std::string out;
  out.reserve(raw.size());
  char prev = '\0';
  for (unsigned char c : raw) {
    // Reject all non-ASCII, control, whitespace, bidi, combining, or homoglyph bytes.
    need(c < 0x80, "non-ASCII / potential confusable character rejected in handle");
    if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c - 'A' + 'a');
    const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
    need(ok, "disallowed character in handle");
    need(!(prev == '.' && c == '.'), "consecutive dots rejected in handle");
    out.push_back(static_cast<char>(c));
    prev = static_cast<char>(c);
  }
  need(out.front() != '.' && out.front() != '-' && out.back() != '.' && out.back() != '-',
       "leading or trailing punctuation rejected in handle");
  return out;
}

std::string compute_safety_number(const AccountId& id_a, View root_vk_a, const AccountId& id_b,
                                  View root_vk_b) {
  need(root_vk_a.size() == kMlDsaVkLen && root_vk_b.size() == kMlDsaVkLen,
       "invalid root verify key length for safety number");
  auto peer_commitment = [](const AccountId& id, View vk) {
    Bytes buf;
    static constexpr char kTag[] = "sealed.v2.safety.v1";
    append_bytes(buf, kTag, sizeof(kTag) - 1);
    buf.insert(buf.end(), id.begin(), id.end());
    buf.insert(buf.end(), vk.begin(), vk.end());
    return crypto::sha384(buf);
  };
  auto ca = peer_commitment(id_a, root_vk_a);
  auto cb = peer_commitment(id_b, root_vk_b);
  const bool a_first = std::lexicographical_compare(ca.begin(), ca.end(), cb.begin(), cb.end());
  Bytes combined;
  combined.reserve(96);
  const auto& first = a_first ? ca : cb;
  const auto& second = a_first ? cb : ca;
  combined.insert(combined.end(), first.begin(), first.end());
  combined.insert(combined.end(), second.begin(), second.end());

  // Derive 60 decimal digits (12 groups of 5 digits) deterministically via iterated SHA-384.
  auto h1 = crypto::sha384(combined);
  Bytes seed2(h1.begin(), h1.end());
  seed2.push_back(0x02);
  auto h2 = crypto::sha384(seed2);
  Bytes pool(h1.begin(), h1.end());
  pool.insert(pool.end(), h2.begin(), h2.end());  // 96 bytes -> 12 x 8-byte chunks

  std::string formatted;
  formatted.reserve(12 * 6);
  for (std::size_t g = 0; g < 12; ++g) {
    std::size_t off = g * 8;
    const std::uint64_t val = codec::read_u64(pool, off) % 100000ULL;
    char chunk[8];
    std::snprintf(chunk, sizeof(chunk), "%05llu", static_cast<unsigned long long>(val));
    if (g > 0) formatted.push_back(' ');
    formatted += chunk;
  }
  return formatted;
}

}  // namespace sealed::recovery
