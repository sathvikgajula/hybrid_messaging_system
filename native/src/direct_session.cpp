#include "sealed/direct_session.hpp"
#include "sealed/record_bounds.h"

#include <openssl/crypto.h>

#include <algorithm>
#include <cstring>

namespace sealed::direct {
namespace {

constexpr char kSlcr1Magic[5] = {'S', 'L', 'C', 'R', '1'};
constexpr char kSlrv1Magic[5] = {'S', 'L', 'R', 'V', '1'};
constexpr char kSlpk1Magic[5] = {'S', 'L', 'P', 'K', '1'};
constexpr char kSld2iMagic[5] = {'S', 'L', 'D', '2', 'I'};
constexpr char kSld2mMagic[5] = {'S', 'L', 'D', '2', 'M'};
constexpr char kSld2aMagic[5] = {'S', 'L', 'D', '2', 'A'};
constexpr char kSlks1Magic[5] = {'S', 'L', 'K', 'S', '1'};
constexpr char kSlds1Magic[5] = {'S', 'L', 'D', 'S', '1'};

constexpr std::int64_t kMaxCredentialTtlSec = 365LL * 86400LL;
constexpr std::size_t kMaxLocalKemHistory = 3;

View str_view(const char* s) noexcept {
  return {reinterpret_cast<const Byte*>(s), std::strlen(s)};
}

void put_u16(Bytes& out, std::uint16_t v) {
  out.push_back(static_cast<Byte>((v >> 8) & 0xffU));
  out.push_back(static_cast<Byte>(v & 0xffU));
}

void put_u32(Bytes& out, std::uint32_t v) {
  for (int i = 3; i >= 0; --i) {
    out.push_back(static_cast<Byte>((v >> (i * 8)) & 0xffU));
  }
}

void put_u64(Bytes& out, std::uint64_t v) {
  for (int i = 7; i >= 0; --i) {
    out.push_back(static_cast<Byte>((v >> (i * 8)) & 0xffU));
  }
}

void put_bytes(Bytes& out, View v) { out.insert(out.end(), v.begin(), v.end()); }

void put_str(Bytes& out, const char* s) { put_bytes(out, str_view(s)); }

std::uint16_t get_u16(View in, std::size_t& off) {
  if (!sealed_field_fits(in.size(), off, 2)) throw Error("truncated u16");
  const auto v = static_cast<std::uint16_t>((static_cast<std::uint16_t>(in[off]) << 8) |
                                            static_cast<std::uint16_t>(in[off + 1]));
  off += 2;
  return v;
}

std::uint32_t get_u32(View in, std::size_t& off) {
  if (!sealed_field_fits(in.size(), off, 4)) throw Error("truncated u32");
  std::uint32_t v = 0;
  for (int i = 0; i < 4; ++i) {
    v = (v << 8) | static_cast<std::uint32_t>(in[off + static_cast<std::size_t>(i)]);
  }
  off += 4;
  return v;
}

std::uint64_t get_u64(View in, std::size_t& off) {
  if (!sealed_field_fits(in.size(), off, 8)) throw Error("truncated u64");
  std::uint64_t v = 0;
  for (int i = 0; i < 8; ++i) {
    v = (v << 8) | static_cast<std::uint64_t>(in[off + static_cast<std::size_t>(i)]);
  }
  off += 8;
  return v;
}

template <std::size_t N>
std::array<Byte, N> get_fixed(View in, std::size_t& off) {
  if (!sealed_field_fits(in.size(), off, N)) throw Error("truncated fixed array");
  std::array<Byte, N> out{};
  std::copy_n(in.begin() + static_cast<std::ptrdiff_t>(off), N, out.begin());
  off += N;
  return out;
}

Bytes get_slice(View in, std::size_t& off, std::size_t len) {
  if (!sealed_field_fits(in.size(), off, len)) throw Error("truncated slice");
  Bytes out(in.begin() + static_cast<std::ptrdiff_t>(off),
            in.begin() + static_cast<std::ptrdiff_t>(off + len));
  off += len;
  return out;
}

std::array<Byte, 32> derive_tagged_sha256(const char* tag, View payload) {
  Bytes buf;
  buf.reserve(std::strlen(tag) + payload.size());
  put_str(buf, tag);
  put_bytes(buf, payload);
  return crypto::sha256(buf);
}

std::array<Byte, 48> hkdf_48(View ikm, View salt, View info) {
  auto sec = crypto::hkdf_sha384(ikm, salt, info, 48);
  std::array<Byte, 48> out{};
  std::copy_n(sec.view().begin(), 48, out.begin());
  return out;
}

std::array<Byte, 12> derive_dm_nonce(View mk, const SessionId& sid, std::uint64_t epoch,
                                     std::uint64_t msg_index, std::uint8_t dir) {
  Bytes info;
  put_str(info, "sealed.v3.d2b.nonce.v1");
  put_u64(info, epoch);
  put_u64(info, msg_index);
  info.push_back(dir);
  auto sec = crypto::hkdf_sha384(mk, sid, info, 12);
  std::array<Byte, 12> out{};
  std::copy_n(sec.view().begin(), 12, out.begin());
  return out;
}

void chain_step(const std::array<Byte, 48>& ck, std::uint64_t epoch, std::uint64_t msg_index,
                std::array<Byte, 32>& out_mk, std::array<Byte, 48>& out_next_ck) {
  Bytes mk_in;
  put_str(mk_in, "sealed.v3.d2b.mk.v1");
  put_u64(mk_in, epoch);
  put_u64(mk_in, msg_index);
  auto mk_full = crypto::hmac_sha384(ck, mk_in);
  std::copy_n(mk_full.begin(), 32, out_mk.begin());
  OPENSSL_cleanse(mk_full.data(), mk_full.size());

  Bytes ck_in;
  put_str(ck_in, "sealed.v3.d2b.ck.next.v1");
  put_u64(ck_in, epoch);
  put_u64(ck_in, msg_index);
  out_next_ck = crypto::hmac_sha384(ck, ck_in);
}

std::array<Byte, 48> ratchet_root_key(const std::array<Byte, 48>& rk_old, View ss_pcs,
                                      const SessionId& sid, std::uint64_t new_epoch,
                                      std::uint8_t sender_dir, View ct_pcs, View next_kem_pk) {
  Bytes ikm;
  ikm.reserve(48 + ss_pcs.size());
  put_bytes(ikm, rk_old);
  put_bytes(ikm, ss_pcs);

  Bytes kem_transcript;
  kem_transcript.reserve(ct_pcs.size() + next_kem_pk.size());
  put_bytes(kem_transcript, ct_pcs);
  put_bytes(kem_transcript, next_kem_pk);
  auto kem_hash = crypto::sha384(kem_transcript);

  Bytes info;
  put_str(info, "sealed.v3.d2b.rk.step.v1");
  put_u64(info, new_epoch);
  info.push_back(sender_dir);
  put_bytes(info, kem_hash);

  auto out = hkdf_48(ikm, sid, info);
  OPENSSL_cleanse(ikm.data(), ikm.size());
  return out;
}

std::array<Byte, 48> derive_epoch_chain_key(const std::array<Byte, 48>& rk_new,
                                            const SessionId& sid, std::uint64_t epoch,
                                            std::uint8_t sender_dir) {
  Bytes info;
  put_str(info, "sealed.v3.d2b.ck.step.v1");
  put_u64(info, epoch);
  info.push_back(sender_dir);
  return hkdf_48(rk_new, sid, info);
}

std::array<Byte, 48> compute_kc_mac(const std::array<Byte, 48>& kc_key,
                                    const Digest384& transcript_hash, View ct_pcs,
                                    View next_kem_pk) {
  Bytes msg;
  msg.reserve(transcript_hash.size() + ct_pcs.size() + next_kem_pk.size());
  put_bytes(msg, transcript_hash);
  put_bytes(msg, ct_pcs);
  put_bytes(msg, next_kem_pk);
  return crypto::hmac_sha384(kc_key, msg);
}

Bytes build_dm_aad(View header_bytes) {
  Bytes aad;
  aad.reserve(24 + header_bytes.size());
  put_str(aad, "sealed.v3.d2b.aad.dm.v1");
  put_bytes(aad, header_bytes);
  return aad;
}

Bytes build_init_aad(const SessionId& sid, const Digest384& transcript_hash) {
  Bytes aad;
  aad.reserve(26 + sid.size() + transcript_hash.size());
  put_str(aad, "sealed.v3.d2b.aad.init.v1");
  put_bytes(aad, sid);
  put_bytes(aad, transcript_hash);
  return aad;
}

}  // namespace

AccountId derive_account_id(View root_vk) {
  if (root_vk.size() != kMlDsaPkBytes) throw AuthError("invalid root_vk length");
  return derive_tagged_sha256("sealed.v2.account-root-id.v1:", root_vk);
}

DeviceId derive_device_id(View device_vk) {
  if (device_vk.size() != kMlDsaPkBytes) throw AuthError("invalid device_vk length");
  return derive_tagged_sha256("sealed.v2.device-id.v1:", device_vk);
}

Bytes issue_device_credential(const AccountId& account, const DeviceId& approver_device,
                              const std::array<Byte, 32>& request_id, const DeviceId& device,
                              std::uint8_t purpose, std::uint8_t role, std::int64_t issued_at_s,
                              std::int64_t expires_at_s, const DeviceId& prev_device, View root_vk,
                              View device_vk, crypto::SigningKey& root_sk) {
  if (root_vk.size() != kMlDsaPkBytes || device_vk.size() != kMlDsaPkBytes) {
    throw AuthError("invalid ML-DSA-65 public key length");
  }
  constexpr std::size_t kBodyLen =
      5 + 1 + 32 + 32 + 32 + 32 + 1 + 1 + 8 + 8 + 32 + kMlDsaPkBytes + kMlDsaPkBytes;
  Bytes wire;
  wire.reserve(kBodyLen + kMlDsaSigBytes);
  wire.insert(wire.end(), std::begin(kSlcr1Magic), std::end(kSlcr1Magic));
  wire.push_back(kWireVersion);
  put_bytes(wire, account);
  put_bytes(wire, approver_device);
  put_bytes(wire, request_id);
  put_bytes(wire, device);
  wire.push_back(purpose);
  wire.push_back(role);
  put_u64(wire, static_cast<std::uint64_t>(issued_at_s));
  put_u64(wire, static_cast<std::uint64_t>(expires_at_s));
  put_bytes(wire, prev_device);
  put_bytes(wire, root_vk);
  put_bytes(wire, device_vk);
  auto sig = root_sk.sign(wire, str_view("sealed.v2.client.device-credential.v1"));
  put_bytes(wire, sig);
  return wire;
}

Bytes issue_device_revocation(const AccountId& account, const DeviceId& revoked_device,
                              std::int64_t revoked_at_s, View root_vk,
                              crypto::SigningKey& root_sk) {
  if (root_vk.size() != kMlDsaPkBytes) throw AuthError("invalid root_vk length");
  Bytes wire;
  wire.reserve(5 + 1 + 32 + 32 + 8 + kMlDsaPkBytes + kMlDsaSigBytes);
  wire.insert(wire.end(), std::begin(kSlrv1Magic), std::end(kSlrv1Magic));
  wire.push_back(kWireVersion);
  put_bytes(wire, account);
  put_bytes(wire, revoked_device);
  put_u64(wire, static_cast<std::uint64_t>(revoked_at_s));
  put_bytes(wire, root_vk);
  auto sig = root_sk.sign(wire, str_view("sealed.v2.client.device-revocation.v1"));
  put_bytes(wire, sig);
  return wire;
}

VerifiedCredential verify_slcr1(View wire, View pinned_root_vk, std::int64_t now_s) {
  constexpr std::size_t kBodyLen =
      5 + 1 + 32 + 32 + 32 + 32 + 1 + 1 + 8 + 8 + 32 + kMlDsaPkBytes + kMlDsaPkBytes;
  constexpr std::size_t kTotalLen = kBodyLen + kMlDsaSigBytes;
  if (pinned_root_vk.size() != kMlDsaPkBytes) throw AuthError("invalid pinned root_vk");
  if (wire.size() != kTotalLen) throw AuthError("invalid SLCR1 length");
  if (std::memcmp(wire.data(), kSlcr1Magic, 5) != 0 || wire[5] != kWireVersion) {
    throw AuthError("invalid SLCR1 magic or version");
  }

  std::size_t off = 6;
  VerifiedCredential out{};
  out.account = get_fixed<32>(wire, off);
  const auto approver_dev = get_fixed<32>(wire, off);
  (void)approver_dev;
  const auto req_id = get_fixed<32>(wire, off);
  (void)req_id;
  out.device = get_fixed<32>(wire, off);
  const std::uint8_t purpose = wire[off++];
  const std::uint8_t role = wire[off++];
  if (purpose > 2 || role > 1) throw AuthError("invalid SLCR1 purpose or role");
  out.issued_at_s = static_cast<std::int64_t>(get_u64(wire, off));
  out.expires_at_s = static_cast<std::int64_t>(get_u64(wire, off));
  const auto prev_dev = get_fixed<32>(wire, off);
  (void)prev_dev;
  out.root_vk = get_slice(wire, off, kMlDsaPkBytes);
  out.device_vk = get_slice(wire, off, kMlDsaPkBytes);
  if (off != kBodyLen) throw AuthError("SLCR1 parse mismatch");

  if (!crypto::ct_equal(out.root_vk, pinned_root_vk)) {
    throw AuthError("SLCR1 root_vk does not match pinned peer identity");
  }
  const auto expected_acct = derive_account_id(out.root_vk);
  if (!crypto::ct_equal(out.account, expected_acct)) {
    throw AuthError("SLCR1 account_id binding mismatch");
  }
  const auto expected_dev = derive_device_id(out.device_vk);
  if (!crypto::ct_equal(out.device, expected_dev)) {
    throw AuthError("SLCR1 device_id binding mismatch");
  }
  if (out.issued_at_s <= 0 || out.expires_at_s <= out.issued_at_s ||
      (out.expires_at_s - out.issued_at_s) > kMaxCredentialTtlSec) {
    throw AuthError("SLCR1 validity window invalid");
  }
  if (now_s < out.issued_at_s || now_s > out.expires_at_s) {
    throw AuthError("SLCR1 credential expired or not yet valid");
  }

  auto root_vk_obj = crypto::VerificationKey::import_raw(out.root_vk);
  View body{wire.data(), kBodyLen};
  View sig{wire.data() + kBodyLen, kMlDsaSigBytes};
  if (!root_vk_obj.verify(body, str_view("sealed.v2.client.device-credential.v1"), sig)) {
    throw AuthError("SLCR1 ML-DSA-65 root signature verification failed");
  }
  return out;
}

VerifiedRevocation verify_slrv1(View wire, View pinned_root_vk) {
  constexpr std::size_t kBodyLen = 5 + 1 + 32 + 32 + 8 + kMlDsaPkBytes;
  constexpr std::size_t kTotalLen = kBodyLen + kMlDsaSigBytes;
  if (pinned_root_vk.size() != kMlDsaPkBytes) throw AuthError("invalid pinned root_vk");
  if (wire.size() != kTotalLen) throw AuthError("invalid SLRV1 length");
  if (std::memcmp(wire.data(), kSlrv1Magic, 5) != 0 || wire[5] != kWireVersion) {
    throw AuthError("invalid SLRV1 magic or version");
  }
  std::size_t off = 6;
  VerifiedRevocation out{};
  out.account = get_fixed<32>(wire, off);
  out.revoked_device = get_fixed<32>(wire, off);
  out.revoked_at_s = static_cast<std::int64_t>(get_u64(wire, off));
  out.root_vk = get_slice(wire, off, kMlDsaPkBytes);
  if (!crypto::ct_equal(out.root_vk, pinned_root_vk)) {
    throw AuthError("SLRV1 root_vk does not match pinned peer identity");
  }
  const auto expected_acct = derive_account_id(out.root_vk);
  if (!crypto::ct_equal(out.account, expected_acct)) {
    throw AuthError("SLRV1 account_id mismatch");
  }
  auto root_vk_obj = crypto::VerificationKey::import_raw(out.root_vk);
  if (!root_vk_obj.verify(View{wire.data(), kBodyLen},
                          str_view("sealed.v2.client.device-revocation.v1"),
                          View{wire.data() + kBodyLen, kMlDsaSigBytes})) {
    throw AuthError("SLRV1 ML-DSA-65 signature failed");
  }
  return out;
}

void RevocationList::add_verified_revocation(View slrv1_wire, View pinned_root_vk) {
  auto rev = verify_slrv1(slrv1_wire, pinned_root_vk);
  revoked_.insert(rev.revoked_device);
}

bool RevocationList::is_revoked(const DeviceId& device_id) const noexcept {
  return revoked_.find(device_id) != revoked_.end();
}

Bytes create_prekey_bundle(const DeviceId& device_id, View slcr1_wire,
                           const crypto::SigningKey& device_sk, std::uint64_t spk_id, View spk_pk,
                           std::uint64_t opk_id, View opk_pk, std::uint64_t not_before_s,
                           std::uint64_t not_after_s) {
  if (slcr1_wire.empty() || slcr1_wire.size() > kMaxSlcr1Bytes) {
    throw Error("SLPK1 slcr1_wire bounds error");
  }
  if (spk_id == 0) throw Error("SLPK1 spk_id must be nonzero");
  if (opk_id == 0) throw OpkExhaustedError("SLPK1 requires nonzero opk_id (no OPK-less fallback)");
  if (spk_pk.size() != kMlKemPkBytes || opk_pk.size() != kMlKemPkBytes) {
    throw Error("SLPK1 invalid ML-KEM-768 public key length");
  }
  if (not_before_s == 0 || not_after_s <= not_before_s) {
    throw Error("SLPK1 invalid validity window");
  }
  Bytes wire;
  wire.reserve(5 + 1 + 2 + 32 + 2 + slcr1_wire.size() + 8 + kMlKemPkBytes + 8 + kMlKemPkBytes +
               16 + kMlDsaSigBytes);
  wire.insert(wire.end(), std::begin(kSlpk1Magic), std::end(kSlpk1Magic));
  wire.push_back(kWireVersion);
  put_u16(wire, kSuiteIdD2b);
  put_bytes(wire, device_id);
  put_u16(wire, static_cast<std::uint16_t>(slcr1_wire.size()));
  put_bytes(wire, slcr1_wire);
  put_u64(wire, spk_id);
  put_bytes(wire, spk_pk);
  put_u64(wire, opk_id);
  put_bytes(wire, opk_pk);
  put_u64(wire, not_before_s);
  put_u64(wire, not_after_s);

  auto sig = device_sk.sign(wire, str_view("sealed.v3.d2b.prekey.v1"));
  put_bytes(wire, sig);
  return wire;
}

PrekeyBundle verify_prekey_bundle(View wire, View pinned_peer_root_vk,
                                  const RevocationList& revocations, std::int64_t now_s) {
  constexpr std::size_t kMinLen = 5 + 1 + 2 + 32 + 2 + 8 + kMlKemPkBytes + 8 + kMlKemPkBytes + 16 +
                                  kMlDsaSigBytes;
  if (wire.size() < kMinLen) throw Error("SLPK1 truncated");
  if (std::memcmp(wire.data(), kSlpk1Magic, 5) != 0) throw Error("SLPK1 bad magic");
  if (wire[5] != kWireVersion) throw DowngradeError("SLPK1 unsupported version");

  std::size_t off = 6;
  const std::uint16_t suite = get_u16(wire, off);
  if (suite != kSuiteIdD2b) throw DowngradeError("SLPK1 unsupported or downgraded suite_id");

  PrekeyBundle out{};
  out.device_id = get_fixed<32>(wire, off);
  const std::uint16_t slcr1_len = get_u16(wire, off);
  if (slcr1_len == 0 || slcr1_len > kMaxSlcr1Bytes) throw Error("SLPK1 slcr1_len out of bounds");

  const std::size_t expected_body =
      off + slcr1_len + 8 + kMlKemPkBytes + 8 + kMlKemPkBytes + 8 + 8;
  if (wire.size() != expected_body + kMlDsaSigBytes) {
    throw Error("SLPK1 trailing or truncated bytes");
  }
  out.slcr1_wire = get_slice(wire, off, slcr1_len);
  out.spk_id = get_u64(wire, off);
  out.spk_pk = get_slice(wire, off, kMlKemPkBytes);
  out.opk_id = get_u64(wire, off);
  out.opk_pk = get_slice(wire, off, kMlKemPkBytes);
  out.not_before_s = get_u64(wire, off);
  out.not_after_s = get_u64(wire, off);

  if (out.spk_id == 0) throw Error("SLPK1 zero spk_id");
  if (out.opk_id == 0) throw OpkExhaustedError("SLPK1 missing OPK (fail closed)");
  if (out.not_before_s == 0 || out.not_after_s <= out.not_before_s) {
    throw Error("SLPK1 invalid time window");
  }
  if (now_s < static_cast<std::int64_t>(out.not_before_s) ||
      now_s >= static_cast<std::int64_t>(out.not_after_s)) {
    throw AuthError("SLPK1 prekey bundle expired or not yet valid");
  }

  out.credential = verify_slcr1(out.slcr1_wire, pinned_peer_root_vk, now_s);
  if (!crypto::ct_equal(out.device_id, out.credential.device)) {
    throw AuthError("SLPK1 device_id does not match SLCR1 credential");
  }
  if (revocations.is_revoked(out.device_id)) {
    throw AuthError("SLPK1 device is revoked");
  }

  // Validate ML-KEM-768 public keys before signature check or encapsulation.
  (void)crypto::KemPublic::import_raw(out.spk_pk);
  (void)crypto::KemPublic::import_raw(out.opk_pk);

  auto dev_vk = crypto::VerificationKey::import_raw(out.credential.device_vk);
  if (!dev_vk.verify(View{wire.data(), expected_body}, str_view("sealed.v3.d2b.prekey.v1"),
                     View{wire.data() + expected_body, kMlDsaSigBytes})) {
    throw AuthError("SLPK1 ML-DSA-65 signature verification failed");
  }
  return out;
}

PrekeyStore::~PrekeyStore() { cleanse_all(); }

void PrekeyStore::cleanse_all() noexcept {
  for (auto& [id, seed] : spk_seeds_) {
    OPENSSL_cleanse(seed.data(), seed.size());
  }
  for (auto& [id, seed] : opk_seeds_) {
    OPENSSL_cleanse(seed.data(), seed.size());
  }
  spk_seeds_.clear();
  opk_seeds_.clear();
  consumed_opks_.clear();
}

Bytes PrekeyStore::generate_spk(std::uint64_t spk_id) {
  if (spk_id == 0) throw Error("spk_id must be nonzero");
  auto kem = crypto::KemPrivate::generate();
  auto seed = kem.export_seed();
  std::array<Byte, kMlKemSeedBytes> raw{};
  std::copy_n(seed.view().begin(), kMlKemSeedBytes, raw.begin());
  spk_seeds_[spk_id] = raw;
  OPENSSL_cleanse(raw.data(), raw.size());
  active_spk_id_ = spk_id;
  return kem.export_public();
}

std::vector<std::pair<std::uint64_t, Bytes>> PrekeyStore::generate_opks(std::uint64_t start_opk_id,
                                                                        std::size_t count) {
  if (start_opk_id == 0) throw Error("start_opk_id must be nonzero");
  if (count == 0 || count > 256) throw Error("OPK batch count must be 1..256");
  std::vector<std::pair<std::uint64_t, Bytes>> pubkeys;
  pubkeys.reserve(count);
  for (std::size_t i = 0; i < count; ++i) {
    const std::uint64_t id = start_opk_id + i;
    if (consumed_opks_.contains(id) || opk_seeds_.contains(id)) {
      throw Error("OPK identifier reuse refused");
    }
    auto kem = crypto::KemPrivate::generate();
    auto seed = kem.export_seed();
    std::array<Byte, kMlKemSeedBytes> raw{};
    std::copy_n(seed.view().begin(), kMlKemSeedBytes, raw.begin());
    opk_seeds_[id] = raw;
    OPENSSL_cleanse(raw.data(), raw.size());
    pubkeys.emplace_back(id, kem.export_public());
  }
  return pubkeys;
}

std::optional<std::uint64_t> PrekeyStore::active_spk_id() const noexcept {
  if (active_spk_id_ == 0 || !spk_seeds_.contains(active_spk_id_)) return std::nullopt;
  return active_spk_id_;
}

std::optional<std::uint64_t> PrekeyStore::next_available_opk_id() const noexcept {
  if (opk_seeds_.empty()) return std::nullopt;
  return opk_seeds_.begin()->first;
}

Bytes PrekeyStore::export_bundle(const DeviceId& device_id, View slcr1_wire,
                                 const crypto::SigningKey& device_sk, std::uint64_t opk_id,
                                 std::uint64_t not_before_s, std::uint64_t not_after_s) const {
  if (active_spk_id_ == 0 || !spk_seeds_.contains(active_spk_id_)) {
    throw Error("no active SPK available");
  }
  auto opk_it = opk_seeds_.find(opk_id);
  if (opk_it == opk_seeds_.end()) {
    throw OpkExhaustedError("requested OPK is unavailable or exhausted");
  }
  auto spk = crypto::KemPrivate::import_seed(spk_seeds_.at(active_spk_id_));
  auto opk = crypto::KemPrivate::import_seed(opk_it->second);
  return create_prekey_bundle(device_id, slcr1_wire, device_sk, active_spk_id_,
                              spk.export_public(), opk_id, opk.export_public(), not_before_s,
                              not_after_s);
}

crypto::KemPrivate PrekeyStore::load_spk(std::uint64_t spk_id) const {
  auto it = spk_seeds_.find(spk_id);
  if (it == spk_seeds_.end()) throw AuthError("unknown spk_id");
  return crypto::KemPrivate::import_seed(it->second);
}

OpkConsumeResult PrekeyStore::consume_opk(std::uint64_t opk_id, const SessionId& session_id) {
  auto consumed_it = consumed_opks_.find(opk_id);
  if (consumed_it != consumed_opks_.end()) {
    if (crypto::ct_equal(consumed_it->second, session_id)) {
      return {OpkConsumeStatus::idempotent_retry, std::nullopt};
    }
    return {OpkConsumeStatus::already_consumed_by_other, std::nullopt};
  }
  auto it = opk_seeds_.find(opk_id);
  if (it == opk_seeds_.end()) {
    return {OpkConsumeStatus::not_found, std::nullopt};
  }
  crypto::Secret seed(kMlKemSeedBytes);
  std::copy_n(it->second.begin(), kMlKemSeedBytes, seed.writable().begin());
  OPENSSL_cleanse(it->second.data(), it->second.size());
  opk_seeds_.erase(it);
  consumed_opks_[opk_id] = session_id;
  return {OpkConsumeStatus::consumed, std::move(seed)};
}

crypto::Secret PrekeyStore::serialize() const {
  Bytes buf;
  buf.insert(buf.end(), std::begin(kSlks1Magic), std::end(kSlks1Magic));
  buf.push_back(kWireVersion);
  put_u64(buf, active_spk_id_);
  put_u32(buf, static_cast<std::uint32_t>(spk_seeds_.size()));
  for (const auto& [id, seed] : spk_seeds_) {
    put_u64(buf, id);
    put_bytes(buf, seed);
  }
  put_u32(buf, static_cast<std::uint32_t>(opk_seeds_.size()));
  for (const auto& [id, seed] : opk_seeds_) {
    put_u64(buf, id);
    put_bytes(buf, seed);
  }
  put_u32(buf, static_cast<std::uint32_t>(consumed_opks_.size()));
  for (const auto& [id, sid] : consumed_opks_) {
    put_u64(buf, id);
    put_bytes(buf, sid);
  }
  crypto::Secret out(buf.size());
  std::copy(buf.begin(), buf.end(), out.writable().begin());
  OPENSSL_cleanse(buf.data(), buf.size());
  return out;
}

PrekeyStore PrekeyStore::deserialize(View blob) {
  if (blob.size() < 5 + 1 + 8 + 12) throw Error("SLKS1 truncated");
  if (std::memcmp(blob.data(), kSlks1Magic, 5) != 0 || blob[5] != kWireVersion) {
    throw Error("SLKS1 invalid magic or version");
  }
  std::size_t off = 6;
  PrekeyStore store;
  store.active_spk_id_ = get_u64(blob, off);
  const std::uint32_t spk_n = get_u32(blob, off);
  if (spk_n > 64) throw Error("SLKS1 spk count exceeds bound");
  if (!sealed_rows_fit(blob.size(), off, spk_n, 8 + kMlKemSeedBytes))
    throw Error("SLKS1 signed keys truncated");
  for (std::uint32_t i = 0; i < spk_n; ++i) {
    const std::uint64_t id = get_u64(blob, off);
    if (!store.spk_seeds_.empty() && id <= store.spk_seeds_.rbegin()->first)
      throw Error("SLKS1 noncanonical key order");
    store.spk_seeds_[id] = get_fixed<kMlKemSeedBytes>(blob, off);
  }
  const std::uint32_t opk_n = get_u32(blob, off);
  if (opk_n > 1024) throw Error("SLKS1 opk count exceeds bound");
  if (!sealed_rows_fit(blob.size(), off, opk_n, 8 + kMlKemSeedBytes))
    throw Error("SLKS1 one-time keys truncated");
  for (std::uint32_t i = 0; i < opk_n; ++i) {
    const std::uint64_t id = get_u64(blob, off);
    if (!store.opk_seeds_.empty() && id <= store.opk_seeds_.rbegin()->first)
      throw Error("SLKS1 noncanonical key order");
    store.opk_seeds_[id] = get_fixed<kMlKemSeedBytes>(blob, off);
  }
  const std::uint32_t cons_n = get_u32(blob, off);
  if (cons_n > 65536) throw Error("SLKS1 consumed count exceeds bound");
  if (!sealed_rows_fit(blob.size(), off, cons_n, 8 + 32))
    throw Error("SLKS1 consumed IDs truncated");
  for (std::uint32_t i = 0; i < cons_n; ++i) {
    const std::uint64_t id = get_u64(blob, off);
    if (!store.consumed_opks_.empty() && id <= store.consumed_opks_.rbegin()->first)
      throw Error("SLKS1 noncanonical key order");
    store.consumed_opks_[id] = get_fixed<32>(blob, off);
  }
  if (off != blob.size()) throw Error("SLKS1 trailing bytes");
  return store;
}

WireKind inspect_wire_kind(View wire) noexcept {
  if (wire.size() < 5) return WireKind::unknown;
  if (std::memcmp(wire.data(), kSlpk1Magic, 5) == 0) return WireKind::prekey_bundle;
  if (std::memcmp(wire.data(), kSld2iMagic, 5) == 0) return WireKind::session_init;
  if (std::memcmp(wire.data(), kSld2mMagic, 5) == 0) return WireKind::direct_msg;
  if (std::memcmp(wire.data(), kSld2aMagic, 5) == 0) return WireKind::delivery_ack;
  return WireKind::unknown;
}

bool verify_sld2m_has_no_public_signature(View wire) noexcept {
  if (wire.size() < 5 + 1 + 2 + 1 + 32 + 1 + 8 + 8 + 8 + 4 + 16) return false;
  if (std::memcmp(wire.data(), kSld2mMagic, 5) != 0) return false;
  if (wire[5] != kWireVersion) return false;
  const std::uint16_t suite =
      static_cast<std::uint16_t>((static_cast<std::uint16_t>(wire[6]) << 8) | wire[7]);
  if (suite != kSuiteIdD2b) return false;
  const std::uint8_t flags = wire[8];
  if ((flags & ~(kFlagKemRatchet | kFlagKeyConfirm)) != 0) return false;
  if ((flags & kFlagKeyConfirm) != 0 && (flags & kFlagKemRatchet) == 0) return false;

  std::size_t off = 5 + 1 + 2 + 1 + 32 + 1 + 8 + 8 + 8;
  if ((flags & kFlagKemRatchet) != 0) off += kMlKemCtBytes + kMlKemPkBytes;
  if ((flags & kFlagKeyConfirm) != 0) off += 48;
  if (off + 4 > wire.size()) return false;
  const std::uint32_t ct_len = (static_cast<std::uint32_t>(wire[off]) << 24) |
                               (static_cast<std::uint32_t>(wire[off + 1]) << 16) |
                               (static_cast<std::uint32_t>(wire[off + 2]) << 8) |
                               static_cast<std::uint32_t>(wire[off + 3]);
  off += 4;
  if (ct_len < 16 || ct_len > kMaxPlaintextBytes + 16) return false;
  // Exact structural match proves zero space for any 3309-byte ML-DSA-65 signature exists.
  return off + ct_len == wire.size();
}

DirectSession::~DirectSession() { cleanse_all(); }

DirectSession::DirectSession(const DirectSession& other) = default;
DirectSession& DirectSession::operator=(const DirectSession& other) = default;

void DirectSession::cleanse_all() noexcept {
  OPENSSL_cleanse(rk_.data(), rk_.size());
  OPENSSL_cleanse(send_ck_.data(), send_ck_.size());
  OPENSSL_cleanse(recv_ck_.data(), recv_ck_.size());
  OPENSSL_cleanse(kc_key_.data(), kc_key_.size());
  OPENSSL_cleanse(ack_key_.data(), ack_key_.size());
  for (auto& k : my_kem_keys_) {
    OPENSSL_cleanse(k.seed.data(), k.seed.size());
  }
  my_kem_keys_.clear();
  for (auto& [id, mk] : skipped_keys_) {
    OPENSSL_cleanse(mk.data(), mk.size());
  }
  skipped_keys_.clear();
  skipped_order_.clear();
}

void DirectSession::terminate() noexcept {
  terminated_ = true;
  cleanse_all();
}

void DirectSession::store_skipped_key(const SkippedKeyId& id, const std::array<Byte, 32>& mk) {
  if (skipped_keys_.contains(id)) return;
  while (skipped_keys_.size() >= kMaxSkippedKeysPerSession && !skipped_order_.empty()) {
    const auto oldest = skipped_order_.front();
    skipped_order_.pop_front();
    auto it = skipped_keys_.find(oldest);
    if (it != skipped_keys_.end()) {
      OPENSSL_cleanse(it->second.data(), it->second.size());
      skipped_keys_.erase(it);
    }
  }
  skipped_keys_[id] = mk;
  skipped_order_.push_back(id);
}

Bytes DirectSession::make_ack(std::uint8_t acked_dir, std::uint64_t acked_epoch,
                              std::uint64_t acked_index) const {
  Bytes mac_in;
  put_str(mac_in, "sealed.v3.d2b.ack.mac.v1");
  put_bytes(mac_in, session_id_);
  mac_in.push_back(acked_dir);
  put_u64(mac_in, acked_epoch);
  put_u64(mac_in, acked_index);
  const auto mac = crypto::hmac_sha384(ack_key_, mac_in);

  Bytes wire;
  wire.reserve(5 + 1 + 32 + 1 + 8 + 8 + 48);
  wire.insert(wire.end(), std::begin(kSld2aMagic), std::end(kSld2aMagic));
  wire.push_back(kWireVersion);
  put_bytes(wire, session_id_);
  wire.push_back(acked_dir);
  put_u64(wire, acked_epoch);
  put_u64(wire, acked_index);
  put_bytes(wire, mac);
  return wire;
}

DirectSession::InitResult DirectSession::initiate(
    const DeviceId& local_device_id, View local_slcr1_wire,
    const crypto::SigningKey& local_device_sk, View peer_bundle_wire, View pinned_peer_root_vk,
    const RevocationList& peer_revocations, View dm0_plaintext, std::int64_t now_s) {
  if (local_slcr1_wire.empty() || local_slcr1_wire.size() > kMaxSlcr1Bytes) {
    throw Error("invalid local SLCR1 size");
  }
  if (dm0_plaintext.size() > kMaxPlaintextBytes) {
    throw Error("DM0 plaintext exceeds 1 MiB bound");
  }

  const auto bundle = verify_prekey_bundle(peer_bundle_wire, pinned_peer_root_vk, peer_revocations,
                                           now_s);
  auto spk_pub = crypto::KemPublic::import_raw(bundle.spk_pk);
  auto opk_pub = crypto::KemPublic::import_raw(bundle.opk_pk);

  auto enc_spk = spk_pub.encapsulate();
  auto enc_opk = opk_pub.encapsulate();

  auto ek_init = crypto::KemPrivate::generate();
  auto ek_init_seed = ek_init.export_seed();
  auto ek_init_pk = ek_init.export_public();
  const auto resp_slcr1_sha = crypto::sha384(bundle.slcr1_wire);

  Bytes init_wire;
  init_wire.reserve(5 + 1 + 2 + 32 + 32 + 2 + local_slcr1_wire.size() + 48 + 8 + 8 +
                    kMlKemCtBytes * 2 + kMlKemPkBytes + 8 + kMlDsaSigBytes + 4 +
                    dm0_plaintext.size() + 16);
  init_wire.insert(init_wire.end(), std::begin(kSld2iMagic), std::end(kSld2iMagic));
  init_wire.push_back(kWireVersion);
  put_u16(init_wire, kSuiteIdD2b);
  put_bytes(init_wire, local_device_id);
  put_bytes(init_wire, bundle.device_id);
  put_u16(init_wire, static_cast<std::uint16_t>(local_slcr1_wire.size()));
  put_bytes(init_wire, local_slcr1_wire);
  put_bytes(init_wire, resp_slcr1_sha);
  put_u64(init_wire, bundle.spk_id);
  put_u64(init_wire, bundle.opk_id);
  put_bytes(init_wire, enc_spk.ciphertext);
  put_bytes(init_wire, enc_opk.ciphertext);
  put_bytes(init_wire, ek_init_pk);
  put_u64(init_wire, static_cast<std::uint64_t>(now_s));

  const auto transcript_hash = crypto::sha384(init_wire);
  const auto sig_init = local_device_sk.sign(init_wire, str_view("sealed.v3.d2b.init.v1"));
  put_bytes(init_wire, sig_init);

  Bytes sid_in;
  put_str(sid_in, "sealed.v3.d2b.sid.v1");
  put_bytes(sid_in, transcript_hash);
  const SessionId sid = crypto::sha256(sid_in);

  Bytes ikm;
  ikm.reserve(64);
  put_bytes(ikm, enc_spk.shared.view());
  put_bytes(ikm, enc_opk.shared.view());
  const std::array<Byte, 48> zero_salt{};
  Bytes rk0_info;
  put_str(rk0_info, "sealed.v3.d2b.rk0.v1");
  put_bytes(rk0_info, transcript_hash);
  const auto rk0 = hkdf_48(ikm, zero_salt, rk0_info);
  OPENSSL_cleanse(ikm.data(), ikm.size());

  auto derive_sub = [&](const char* label) {
    Bytes info;
    put_str(info, label);
    put_bytes(info, sid);
    return hkdf_48(rk0, zero_salt, info);
  };

  DirectSession sess;
  sess.session_id_ = sid;
  sess.transcript_hash_ = transcript_hash;
  sess.local_device_id_ = local_device_id;
  sess.peer_device_id_ = bundle.device_id;
  sess.is_initiator_ = true;
  sess.key_confirmed_ = false;
  sess.kc_pending_send_ = false;
  sess.needs_kem_ratchet_ = false;
  sess.rk_ = rk0;
  sess.kc_key_ = derive_sub("sealed.v3.d2b.kc.v1");
  sess.ack_key_ = derive_sub("sealed.v3.d2b.ack.key.v1");
  auto ck_a0 = derive_sub("sealed.v3.d2b.ck0.a2b.v1");
  sess.recv_ck_ = derive_sub("sealed.v3.d2b.ck0.b2a.v1");

  std::array<Byte, 32> mk0{};
  chain_step(ck_a0, 0, 0, mk0, sess.send_ck_);
  OPENSSL_cleanse(ck_a0.data(), ck_a0.size());
  const auto nonce0 = derive_dm_nonce(mk0, sid, 0, 0, 0x00);
  const auto aad0 = build_init_aad(sid, transcript_hash);
  auto sealed = crypto::seal(mk0, nonce0, aad0, dm0_plaintext);
  OPENSSL_cleanse(mk0.data(), mk0.size());

  put_u32(init_wire, static_cast<std::uint32_t>(sealed.ciphertext.size() + 16));
  put_bytes(init_wire, sealed.ciphertext);
  put_bytes(init_wire, sealed.tag);

  sess.send_epoch_ = 0;
  sess.recv_epoch_ = 0;
  sess.send_msg_index_ = 1;  // DM0 was (epoch=0, msg_index=0)
  sess.recv_msg_index_ = 0;

  StoredKem ek_store{};
  std::copy_n(ek_init_seed.view().begin(), kMlKemSeedBytes, ek_store.seed.begin());
  ek_store.pk = std::move(ek_init_pk);
  sess.my_kem_keys_.push_back(std::move(ek_store));
  sess.peer_kem_pk_ = bundle.spk_pk;

  return {std::move(sess), std::move(init_wire)};
}

DirectSession::AcceptResult DirectSession::accept(const DeviceId& local_device_id,
                                                  View local_slcr1_wire, PrekeyStore& prekey_store,
                                                  View init_wire, View pinned_peer_root_vk,
                                                  const RevocationList& peer_revocations,
                                                  std::int64_t now_s) {
  constexpr std::size_t kMinHeader =
      5 + 1 + 2 + 32 + 32 + 2 + 48 + 8 + 8 + kMlKemCtBytes * 2 + kMlKemPkBytes + 8;
  if (init_wire.size() < kMinHeader + kMlDsaSigBytes + 4 + 16) {
    throw Error("SLD2I truncated");
  }
  if (std::memcmp(init_wire.data(), kSld2iMagic, 5) != 0) throw Error("SLD2I bad magic");
  if (init_wire[5] != kWireVersion) throw DowngradeError("SLD2I unsupported version");

  std::size_t off = 6;
  const std::uint16_t suite = get_u16(init_wire, off);
  if (suite != kSuiteIdD2b) throw DowngradeError("SLD2I unsupported or downgraded suite_id");

  const auto init_dev = get_fixed<32>(init_wire, off);
  const auto resp_dev = get_fixed<32>(init_wire, off);
  if (!crypto::ct_equal(resp_dev, local_device_id)) {
    throw AuthError("SLD2I addressed to different responder device");
  }
  const std::uint16_t init_slcr1_len = get_u16(init_wire, off);
  if (init_slcr1_len == 0 || init_slcr1_len > kMaxSlcr1Bytes) {
    throw Error("SLD2I init slcr1_len out of bounds");
  }
  const std::size_t header_end =
      off + init_slcr1_len + 48 + 8 + 8 + kMlKemCtBytes * 2 + kMlKemPkBytes + 8;
  if (header_end + kMlDsaSigBytes + 4 + 16 > init_wire.size()) {
    throw Error("SLD2I truncated header or payload");
  }

  const auto init_slcr1_wire = get_slice(init_wire, off, init_slcr1_len);
  const auto resp_slcr1_sha = get_fixed<48>(init_wire, off);
  const std::uint64_t spk_id = get_u64(init_wire, off);
  const std::uint64_t opk_id = get_u64(init_wire, off);
  const auto ct_spk = get_slice(init_wire, off, kMlKemCtBytes);
  const auto ct_opk = get_slice(init_wire, off, kMlKemCtBytes);
  const auto ek_init_pk = get_slice(init_wire, off, kMlKemPkBytes);
  const std::uint64_t init_time = get_u64(init_wire, off);
  (void)init_time;
  if (off != header_end) throw Error("SLD2I header offset mismatch");

  View sig_init{init_wire.data() + off, kMlDsaSigBytes};
  off += kMlDsaSigBytes;
  const std::uint32_t dm0_ct_len = get_u32(init_wire, off);
  if (dm0_ct_len < 16 || dm0_ct_len > kMaxPlaintextBytes + 16) {
    throw Error("SLD2I dm0_ct_len out of bounds");
  }
  if (off + dm0_ct_len != init_wire.size()) {
    throw Error("SLD2I trailing or truncated payload bytes");
  }
  View dm0_ct{init_wire.data() + off, dm0_ct_len - 16};
  View dm0_tag{init_wire.data() + off + (dm0_ct_len - 16), 16};

  // Verify responder credential digest binding.
  const auto local_slcr1_sha = crypto::sha384(local_slcr1_wire);
  if (!crypto::ct_equal(resp_slcr1_sha, local_slcr1_sha)) {
    throw AuthError("SLD2I responder SLCR1 digest mismatch");
  }
  if (spk_id == 0 || opk_id == 0) {
    throw OpkExhaustedError("SLD2I missing spk_id or opk_id");
  }

  // Verify initiator SLCR1 credential against pinned root_vk and revocation list.
  const auto init_cred = verify_slcr1(init_slcr1_wire, pinned_peer_root_vk, now_s);
  if (!crypto::ct_equal(init_dev, init_cred.device)) {
    throw AuthError("SLD2I initiator device_id mismatch");
  }
  if (peer_revocations.is_revoked(init_dev)) {
    throw AuthError("SLD2I initiator device is revoked");
  }

  // Verify ephemeral KEM public key validity.
  (void)crypto::KemPublic::import_raw(ek_init_pk);

  // Verify ML-DSA-65 session establishment signature BEFORE touching prekey store!
  auto init_vk = crypto::VerificationKey::import_raw(init_cred.device_vk);
  View header_view{init_wire.data(), header_end};
  if (!init_vk.verify(header_view, str_view("sealed.v3.d2b.init.v1"), sig_init)) {
    throw AuthError("SLD2I ML-DSA-65 initiator signature failed");
  }

  const auto transcript_hash = crypto::sha384(header_view);
  Bytes sid_in;
  put_str(sid_in, "sealed.v3.d2b.sid.v1");
  put_bytes(sid_in, transcript_hash);
  const SessionId sid = crypto::sha256(sid_in);

  // Load SPK and check OPK before consuming: copy/stage store consumption only if AEAD passes?
  // Wait: signature is verified! Even better, stage OPK consumption: check status first, decapsulate
  // and verify DM0 AEAD tag, and ONLY THEN commit OPK consumption if still unconsumed!
  // Wait — consume_opk must reject replay even if someone replays a valid SLD2I!
  // Let's verify DM0 with SPK+OPK first, and consume OPK atomically right upon AEAD verification
  // so tampered DM0 cannot burn Bob's OPK!
  auto spk = prekey_store.load_spk(spk_id);
  // Save a snapshot of prekey_store to guarantee strong exception safety if DM0 AEAD fails!
  auto store_backup = prekey_store.serialize();
  auto consume = prekey_store.consume_opk(opk_id, sid);
  if (consume.status == OpkConsumeStatus::already_consumed_by_other) {
    throw ReplayError("SLD2I OPK already consumed by competing session");
  }
  if (consume.status == OpkConsumeStatus::idempotent_retry) {
    throw ReplayError("SLD2I duplicate session init already processed");
  }
  if (consume.status != OpkConsumeStatus::consumed || !consume.opk_seed.has_value()) {
    throw OpkExhaustedError("SLD2I unknown or unavailable OPK");
  }

  auto restore_store_on_error = [&]() { prekey_store = PrekeyStore::deserialize(store_backup.view()); };
  try {
    auto opk = crypto::KemPrivate::import_seed(consume.opk_seed->view());
    auto ss_spk = spk.decapsulate(ct_spk);
    auto ss_opk = opk.decapsulate(ct_opk);

    Bytes ikm;
    ikm.reserve(64);
    put_bytes(ikm, ss_spk.view());
    put_bytes(ikm, ss_opk.view());
    const std::array<Byte, 48> zero_salt{};
    Bytes rk0_info;
    put_str(rk0_info, "sealed.v3.d2b.rk0.v1");
    put_bytes(rk0_info, transcript_hash);
    const auto rk0 = hkdf_48(ikm, zero_salt, rk0_info);
    OPENSSL_cleanse(ikm.data(), ikm.size());

    auto derive_sub = [&](const char* label) {
      Bytes info;
      put_str(info, label);
      put_bytes(info, sid);
      return hkdf_48(rk0, zero_salt, info);
    };

    DirectSession sess;
    sess.session_id_ = sid;
    sess.transcript_hash_ = transcript_hash;
    sess.local_device_id_ = local_device_id;
    sess.peer_device_id_ = init_dev;
    sess.is_initiator_ = false;
    sess.key_confirmed_ = true;  // Responder verified Alice's ML-DSA-65 sig_init
    sess.kc_pending_send_ = true;
    sess.needs_kem_ratchet_ = true;  // Responder's first reply advances to PCS Epoch 1
    sess.rk_ = rk0;
    sess.kc_key_ = derive_sub("sealed.v3.d2b.kc.v1");
    sess.ack_key_ = derive_sub("sealed.v3.d2b.ack.key.v1");
    auto ck_a0 = derive_sub("sealed.v3.d2b.ck0.a2b.v1");
    sess.send_ck_ = derive_sub("sealed.v3.d2b.ck0.b2a.v1");

    std::array<Byte, 32> mk0{};
    chain_step(ck_a0, 0, 0, mk0, sess.recv_ck_);
    OPENSSL_cleanse(ck_a0.data(), ck_a0.size());

    const auto nonce0 = derive_dm_nonce(mk0, sid, 0, 0, 0x00);
    const auto aad0 = build_init_aad(sid, transcript_hash);
    auto dm0_pt = crypto::open(mk0, nonce0, aad0, dm0_ct, dm0_tag);
    OPENSSL_cleanse(mk0.data(), mk0.size());

    sess.send_epoch_ = 0;
    sess.recv_epoch_ = 0;
    sess.send_msg_index_ = 0;
    sess.recv_msg_index_ = 1;  // DM0 consumed
    sess.peer_kem_pk_ = ek_init_pk;

    auto ack = sess.make_ack(0x00, 0, 0);
    return {std::move(sess), std::move(dm0_pt), std::move(ack)};
  } catch (...) {
    restore_store_on_error();
    throw;
  }
}

std::size_t DirectSession::encrypted_message_size(std::size_t plaintext_size) const {
  if (superseded_) throw Error("superseded session is receive-only");
  if (terminated_) throw Error("session is terminated");
  if (plaintext_size > kMaxPlaintextBytes) {
    throw Error("plaintext exceeds 1 MiB DM bound");
  }
  const auto ratchet_bytes = needs_kem_ratchet_
      ? kMlKemCtBytes + kMlKemPkBytes + (kc_pending_send_ ? 48 : 0) : 0;
  return 5 + 1 + 2 + 1 + 32 + 1 + 24 + ratchet_bytes + 4 + plaintext_size + 16;
}

Bytes DirectSession::encrypt_message(View plaintext) {
  const auto wire_size = encrypted_message_size(plaintext.size());

  // Operate on a staged copy for strong exception safety.
  DirectSession next = *this;
  const std::uint8_t my_dir = next.is_initiator_ ? 0x00 : 0x01;

  std::uint8_t flags = 0;
  Bytes ct_pcs;
  Bytes next_kem_pk;
  std::array<Byte, 48> kc_mac{};

  if (next.needs_kem_ratchet_) {
    flags |= kFlagKemRatchet;
    auto peer_pub = crypto::KemPublic::import_raw(next.peer_kem_pk_);
    auto enc = peer_pub.encapsulate();
    ct_pcs.assign(enc.ciphertext.begin(), enc.ciphertext.end());

    auto my_next_kem = crypto::KemPrivate::generate();
    auto my_next_seed = my_next_kem.export_seed();
    next_kem_pk = my_next_kem.export_public();

    const std::uint64_t new_epoch = std::max(next.send_epoch_, next.recv_epoch_) + 1;
    next.prev_send_chain_len_ = next.send_msg_index_;
    next.send_epoch_ = new_epoch;
    next.send_msg_index_ = 0;

    if (next.kc_pending_send_) {
      flags |= kFlagKeyConfirm;
      kc_mac = compute_kc_mac(next.kc_key_, next.transcript_hash_, ct_pcs, next_kem_pk);
      next.kc_pending_send_ = false;
      OPENSSL_cleanse(next.kc_key_.data(), next.kc_key_.size());
    }

    next.rk_ = ratchet_root_key(next.rk_, enc.shared.view(), next.session_id_, new_epoch, my_dir,
                                ct_pcs, next_kem_pk);
    next.send_ck_ = derive_epoch_chain_key(next.rk_, next.session_id_, new_epoch, my_dir);

    StoredKem stored{};
    std::copy_n(my_next_seed.view().begin(), kMlKemSeedBytes, stored.seed.begin());
    stored.pk = next_kem_pk;
    next.my_kem_keys_.push_back(std::move(stored));
    while (next.my_kem_keys_.size() > kMaxLocalKemHistory) {
      OPENSSL_cleanse(next.my_kem_keys_.front().seed.data(), next.my_kem_keys_.front().seed.size());
      next.my_kem_keys_.pop_front();
    }
    next.needs_kem_ratchet_ = false;
  }

  const std::uint64_t msg_idx = next.send_msg_index_;
  std::array<Byte, 32> mk{};
  std::array<Byte, 48> next_send_ck{};
  chain_step(next.send_ck_, next.send_epoch_, msg_idx, mk, next_send_ck);
  next.send_ck_ = next_send_ck;
  OPENSSL_cleanse(next_send_ck.data(), next_send_ck.size());
  next.send_msg_index_ = msg_idx + 1;

  Bytes wire;
  wire.reserve(wire_size);
  wire.insert(wire.end(), std::begin(kSld2mMagic), std::end(kSld2mMagic));
  wire.push_back(kWireVersion);
  put_u16(wire, kSuiteIdD2b);
  wire.push_back(flags);
  put_bytes(wire, next.session_id_);
  wire.push_back(my_dir);
  put_u64(wire, next.send_epoch_);
  put_u64(wire, next.prev_send_chain_len_);
  put_u64(wire, msg_idx);
  if ((flags & kFlagKemRatchet) != 0) {
    put_bytes(wire, ct_pcs);
    put_bytes(wire, next_kem_pk);
  }
  if ((flags & kFlagKeyConfirm) != 0) {
    put_bytes(wire, kc_mac);
  }

  const auto aad = build_dm_aad(wire);
  const auto nonce = derive_dm_nonce(mk, next.session_id_, next.send_epoch_, msg_idx, my_dir);
  auto sealed = crypto::seal(mk, nonce, aad, plaintext);
  OPENSSL_cleanse(mk.data(), mk.size());

  put_u32(wire, static_cast<std::uint32_t>(sealed.ciphertext.size() + 16));
  put_bytes(wire, sealed.ciphertext);
  put_bytes(wire, sealed.tag);

  *this = std::move(next);
  return wire;
}

DecryptOutput DirectSession::decrypt_message(View wire) {
  if (terminated_) throw Error("session is terminated");
  constexpr std::size_t kMinHeader = 5 + 1 + 2 + 1 + 32 + 1 + 8 + 8 + 8;
  if (wire.size() < kMinHeader + 4 + 16) throw Error("SLD2M truncated");
  if (std::memcmp(wire.data(), kSld2mMagic, 5) != 0) throw Error("SLD2M bad magic");
  if (wire[5] != kWireVersion) throw DowngradeError("SLD2M unsupported version");

  std::size_t off = 6;
  const std::uint16_t suite = get_u16(wire, off);
  if (suite != kSuiteIdD2b) throw DowngradeError("SLD2M unsupported or downgraded suite_id");

  const std::uint8_t flags = wire[off++];
  if ((flags & ~(kFlagKemRatchet | kFlagKeyConfirm)) != 0) {
    throw Error("SLD2M reserved flag bits set");
  }
  if ((flags & kFlagKeyConfirm) != 0 && (flags & kFlagKemRatchet) == 0) {
    throw Error("SLD2M key-confirm flag requires KEM ratchet flag");
  }

  const auto sid = get_fixed<32>(wire, off);
  if (!crypto::ct_equal(sid, session_id_)) throw AuthError("SLD2M session_id mismatch");

  const std::uint8_t sender_dir = wire[off++];
  const std::uint8_t expected_peer_dir = is_initiator_ ? 0x01 : 0x00;
  if (sender_dir != expected_peer_dir) throw AuthError("SLD2M invalid sender direction");

  const std::uint64_t epoch = get_u64(wire, off);
  const std::uint64_t prev_chain_len = get_u64(wire, off);
  const std::uint64_t msg_idx = get_u64(wire, off);

  Bytes ct_pcs;
  Bytes next_kem_pk;
  std::array<Byte, 48> kc_mac{};
  if ((flags & kFlagKemRatchet) != 0) {
    ct_pcs = get_slice(wire, off, kMlKemCtBytes);
    next_kem_pk = get_slice(wire, off, kMlKemPkBytes);
  }
  if ((flags & kFlagKeyConfirm) != 0) {
    kc_mac = get_fixed<48>(wire, off);
  }
  const std::size_t header_end = off;
  const std::uint32_t ct_len = get_u32(wire, off);
  if (ct_len < 16 || ct_len > kMaxPlaintextBytes + 16) {
    throw Error("SLD2M ciphertext length out of bounds");
  }
  if (off + ct_len != wire.size()) throw Error("SLD2M trailing or truncated bytes");

  View ct{wire.data() + off, ct_len - 16};
  View tag{wire.data() + off + (ct_len - 16), 16};
  const auto aad = build_dm_aad(View{wire.data(), header_end});

  // Strong exception guarantee: stage all state updates on a copy; commit ONLY if AEAD succeeds!
  DirectSession next = *this;

  // 1. Check skipped-key cache first (out-of-order delivery).
  const SkippedKeyId skid{epoch, sender_dir, msg_idx};
  auto skipped_it = next.skipped_keys_.find(skid);
  if (skipped_it != next.skipped_keys_.end()) {
    if (next.superseded_ && flags != 0) throw Error("retired ratchet cannot advance");
    const auto nonce = derive_dm_nonce(skipped_it->second, next.session_id_, epoch, msg_idx,
                                       sender_dir);
    auto pt = crypto::open(skipped_it->second, nonce, aad, ct, tag);
    OPENSSL_cleanse(skipped_it->second.data(), skipped_it->second.size());
    next.skipped_keys_.erase(skipped_it);
    auto ack = next.make_ack(sender_dir, epoch, msg_idx);
    cleanse_all();
    *this = std::move(next);
    return {std::move(pt), std::move(ack), epoch, msg_idx, false, false};
  }

  // 2. Reject replays / already-passed epochs or indices.
  if (next.superseded_) throw ReplayError("outside frozen receive window");
  if (epoch < next.recv_epoch_) {
    throw ReplayError("SLD2M replay or evicted old epoch");
  }
  if (epoch == next.recv_epoch_ && msg_idx < next.recv_msg_index_) {
    throw ReplayError("SLD2M replay or evicted message index");
  }

  bool key_confirmed_now = false;
  bool kem_ratcheted_now = false;

  // 3. Handle PCS ML-KEM-768 ratchet transition on newer epoch.
  if (epoch > next.recv_epoch_) {
    if ((flags & kFlagKemRatchet) == 0) {
      throw Error("SLD2M epoch advance without KEM ratchet header");
    }
    const std::uint64_t max_known_epoch = std::max(next.send_epoch_, next.recv_epoch_);
    if (epoch > max_known_epoch + kMaxEpochJump) {
      throw Error("SLD2M epoch jump exceeds bound");
    }
    // Validate peer's advertised next KEM public key before touching state.
    (void)crypto::KemPublic::import_raw(next_kem_pk);

    // Save skipped keys from the closing previous receive epoch (strictly bounded).
    if (prev_chain_len < next.recv_msg_index_) {
      throw Error("SLD2M prev_chain_len regression");
    }
    if (prev_chain_len - next.recv_msg_index_ > kMaxSkipPerChain) {
      throw Error("SLD2M prev_chain_len skip exceeds kMaxSkipPerChain DoS bound");
    }
    for (std::uint64_t i = next.recv_msg_index_; i < prev_chain_len; ++i) {
      std::array<Byte, 32> sk_mk{};
      std::array<Byte, 48> ck_tmp{};
      chain_step(next.recv_ck_, next.recv_epoch_, i, sk_mk, ck_tmp);
      next.recv_ck_ = ck_tmp;
      OPENSSL_cleanse(ck_tmp.data(), ck_tmp.size());
      next.store_skipped_key({next.recv_epoch_, sender_dir, i}, sk_mk);
      OPENSSL_cleanse(sk_mk.data(), sk_mk.size());
    }

    // Verify responder key confirmation MAC on Initiator's first reply.
    if ((flags & kFlagKeyConfirm) != 0) {
      if (!next.is_initiator_ || next.key_confirmed_) {
        throw AuthError("SLD2M unexpected key confirmation flag");
      }
      const auto expected_kc =
          compute_kc_mac(next.kc_key_, next.transcript_hash_, ct_pcs, next_kem_pk);
      if (!crypto::ct_equal(kc_mac, expected_kc)) {
        throw AuthError("SLD2M responder key confirmation MAC failed");
      }
      next.key_confirmed_ = true;
      key_confirmed_now = true;
      OPENSSL_cleanse(next.kc_key_.data(), next.kc_key_.size());
    } else if (next.is_initiator_ && !next.key_confirmed_) {
      throw AuthError("SLD2M responder first reply missing mandatory key confirmation MAC");
    }

    // Decapsulate ct_pcs against our current (or bounded previous) local KEM key, authenticating
    // via AEAD so implicit rejection never acts as a plaintext oracle.
    if (next.my_kem_keys_.empty()) {
      throw AuthError("no local ratchet KEM key available");
    }
    if (msg_idx > kMaxSkipPerChain) {
      throw Error("SLD2M msg_index exceeds kMaxSkipPerChain DoS bound");
    }

    bool decrypted = false;
    crypto::Secret pt{0};
    DirectSession winning = next;

    // Try newest local KEM key first (normal path), then bounded prior KEM keys (simultaneous turn).
    for (auto it = next.my_kem_keys_.rbegin(); it != next.my_kem_keys_.rend(); ++it) {
      DirectSession trial = next;
      auto local_kem = crypto::KemPrivate::import_seed(it->seed);
      auto ss_pcs = local_kem.decapsulate(ct_pcs);
      trial.rk_ = ratchet_root_key(trial.rk_, ss_pcs.view(), trial.session_id_, epoch, sender_dir,
                                   ct_pcs, next_kem_pk);
      trial.recv_ck_ = derive_epoch_chain_key(trial.rk_, trial.session_id_, epoch, sender_dir);
      trial.recv_epoch_ = epoch;
      trial.recv_msg_index_ = 0;

      for (std::uint64_t i = 0; i < msg_idx; ++i) {
        std::array<Byte, 32> sk_mk{};
        std::array<Byte, 48> ck_tmp{};
        chain_step(trial.recv_ck_, epoch, i, sk_mk, ck_tmp);
        trial.recv_ck_ = ck_tmp;
        OPENSSL_cleanse(ck_tmp.data(), ck_tmp.size());
        trial.store_skipped_key({epoch, sender_dir, i}, sk_mk);
        OPENSSL_cleanse(sk_mk.data(), sk_mk.size());
      }
      std::array<Byte, 32> mk{};
      std::array<Byte, 48> ck_after{};
      chain_step(trial.recv_ck_, epoch, msg_idx, mk, ck_after);
      const auto nonce = derive_dm_nonce(mk, trial.session_id_, epoch, msg_idx, sender_dir);
      try {
        pt = crypto::open(mk, nonce, aad, ct, tag);
        OPENSSL_cleanse(mk.data(), mk.size());
        trial.recv_ck_ = ck_after;
        OPENSSL_cleanse(ck_after.data(), ck_after.size());
        trial.recv_msg_index_ = msg_idx + 1;
        trial.peer_kem_pk_ = next_kem_pk;
        trial.needs_kem_ratchet_ = true;
        winning = std::move(trial);
        decrypted = true;
        kem_ratcheted_now = true;
        break;
      } catch (const std::exception&) {
        OPENSSL_cleanse(mk.data(), mk.size());
        OPENSSL_cleanse(ck_after.data(), ck_after.size());
      }
    }

    if (!decrypted) {
      throw AuthError("SLD2M AEAD authentication failed on KEM ratchet epoch");
    }
    auto ack = winning.make_ack(sender_dir, epoch, msg_idx);
    *this = std::move(winning);
    return {std::move(pt), std::move(ack), epoch, msg_idx, key_confirmed_now, kem_ratcheted_now};
  }

  // 4. Same-epoch symmetric chain message (zero KEM cost, zero public signatures).
  if ((flags & kFlagKemRatchet) != 0) {
    throw Error("SLD2M unexpected KEM ratchet flag on same epoch");
  }
  if (msg_idx - next.recv_msg_index_ > kMaxSkipPerChain) {
    throw Error("SLD2M msg_index skip exceeds kMaxSkipPerChain DoS bound");
  }

  for (std::uint64_t i = next.recv_msg_index_; i < msg_idx; ++i) {
    std::array<Byte, 32> sk_mk{};
    std::array<Byte, 48> ck_tmp{};
    chain_step(next.recv_ck_, epoch, i, sk_mk, ck_tmp);
    next.recv_ck_ = ck_tmp;
    OPENSSL_cleanse(ck_tmp.data(), ck_tmp.size());
    next.store_skipped_key({epoch, sender_dir, i}, sk_mk);
    OPENSSL_cleanse(sk_mk.data(), sk_mk.size());
  }

  std::array<Byte, 32> mk{};
  std::array<Byte, 48> ck_after{};
  chain_step(next.recv_ck_, epoch, msg_idx, mk, ck_after);
  const auto nonce = derive_dm_nonce(mk, next.session_id_, epoch, msg_idx, sender_dir);
  auto pt = crypto::open(mk, nonce, aad, ct, tag);
  OPENSSL_cleanse(mk.data(), mk.size());

  next.recv_ck_ = ck_after;
  OPENSSL_cleanse(ck_after.data(), ck_after.size());
  next.recv_msg_index_ = msg_idx + 1;

  auto ack = next.make_ack(sender_dir, epoch, msg_idx);
  *this = std::move(next);
  return {std::move(pt), std::move(ack), epoch, msg_idx, false, false};
}

DeliveryAck DirectSession::verify_ack(View ack_wire) const {
  if (terminated_) throw Error("session is terminated");
  constexpr std::size_t kAckLen = 5 + 1 + 32 + 1 + 8 + 8 + 48;
  if (ack_wire.size() != kAckLen) throw Error("SLD2A invalid length");
  if (std::memcmp(ack_wire.data(), kSld2aMagic, 5) != 0 || ack_wire[5] != kWireVersion) {
    throw Error("SLD2A invalid magic or version");
  }
  std::size_t off = 6;
  DeliveryAck out{};
  out.session_id = get_fixed<32>(ack_wire, off);
  if (!crypto::ct_equal(out.session_id, session_id_)) {
    throw AuthError("SLD2A session_id mismatch");
  }
  out.acked_dir = ack_wire[off++];
  out.acked_epoch = get_u64(ack_wire, off);
  out.acked_index = get_u64(ack_wire, off);
  const auto tag = get_fixed<48>(ack_wire, off);

  Bytes mac_in;
  put_str(mac_in, "sealed.v3.d2b.ack.mac.v1");
  put_bytes(mac_in, out.session_id);
  mac_in.push_back(out.acked_dir);
  put_u64(mac_in, out.acked_epoch);
  put_u64(mac_in, out.acked_index);
  const auto expected = crypto::hmac_sha384(ack_key_, mac_in);
  if (!crypto::ct_equal(tag, expected)) {
    throw AuthError("SLD2A HMAC-SHA-384 verification failed");
  }
  return out;
}

// Freeze a finite set of one-use receive keys. Never persist a root, chain,
// KEM private key or confirmation key for a retired session. An unconfirmed
// initiator can still verify receipts, but cannot process a new KEM turn.
void DirectSession::freeze_receive_window() {
  if (terminated_ || superseded_) throw Error("cannot freeze an inactive session");
  superseded_ = true;
  while (skipped_keys_.size() > kSupersededWindow) {
    auto it = skipped_keys_.find(skipped_order_.front());
    skipped_order_.pop_front();
    if (it != skipped_keys_.end()) {
      OPENSSL_cleanse(it->second.data(), it->second.size());
      skipped_keys_.erase(it);
    }
  }
  const auto dir = static_cast<Byte>(is_initiator_ ? 1 : 0);
  if (!is_initiator_ || key_confirmed_) {
    while (skipped_keys_.size() < kSupersededWindow && recv_msg_index_ < UINT64_MAX) {
      std::array<Byte, 32> mk{};
      std::array<Byte, 48> next{};
      chain_step(recv_ck_, recv_epoch_, recv_msg_index_, mk, next);
      recv_ck_ = next;
      OPENSSL_cleanse(next.data(), next.size());
      store_skipped_key({recv_epoch_, dir, recv_msg_index_++}, mk);
      OPENSSL_cleanse(mk.data(), mk.size());
    }
  }
  OPENSSL_cleanse(rk_.data(), rk_.size());
  OPENSSL_cleanse(send_ck_.data(), send_ck_.size());
  OPENSSL_cleanse(recv_ck_.data(), recv_ck_.size());
  OPENSSL_cleanse(kc_key_.data(), kc_key_.size());
  for (auto& k : my_kem_keys_) OPENSSL_cleanse(k.seed.data(), k.seed.size());
  my_kem_keys_.clear();
  peer_kem_pk_.clear();
  kc_pending_send_ = needs_kem_ratchet_ = false;
}

bool DirectSession::resolve_simultaneous_initiation(DirectSession& initiated,
                                                    DirectSession& accepted) {
  if (!initiated.is_initiator_ || accepted.is_initiator_) {
    throw Error("resolve_simultaneous_initiation requires one initiated and one accepted session");
  }
  if (!crypto::ct_equal(initiated.local_device_id_, accepted.local_device_id_) ||
      !crypto::ct_equal(initiated.peer_device_id_, accepted.peer_device_id_)) {
    throw Error("resolve_simultaneous_initiation peer mismatch");
  }
  const int cmp = std::memcmp(initiated.local_device_id_.data(), initiated.peer_device_id_.data(), 32);
  if (cmp == 0) {
    throw Error("cannot resolve simultaneous initiation with identical device_id");
  }
  const bool initiated_is_canonical = (cmp < 0);
  if (initiated.superseded_ || accepted.superseded_ || initiated.terminated_ || accepted.terminated_)
    throw Error("cannot resolve inactive sessions");
  (initiated_is_canonical ? accepted : initiated).freeze_receive_window();
  return initiated_is_canonical;
}

crypto::Secret DirectSession::serialize() const {
  std::vector<std::pair<SkippedKeyId, std::array<Byte, 32>>> active_skips;
  active_skips.reserve(skipped_keys_.size());
  for (const auto& id : skipped_order_) {
    auto it = skipped_keys_.find(id);
    if (it != skipped_keys_.end()) active_skips.emplace_back(id, it->second);
  }

  Bytes buf;
  buf.insert(buf.end(), std::begin(kSlds1Magic), std::end(kSlds1Magic));
  buf.push_back(kWireVersion);
  put_bytes(buf, session_id_);
  put_bytes(buf, transcript_hash_);
  put_bytes(buf, local_device_id_);
  put_bytes(buf, peer_device_id_);
  const std::uint8_t state_bits =
      (is_initiator_ ? 0x01U : 0U) | (key_confirmed_ ? 0x02U : 0U) |
      (kc_pending_send_ ? 0x04U : 0U) | (needs_kem_ratchet_ ? 0x08U : 0U) |
      (terminated_ ? 0x10U : 0U) | (superseded_ ? 0x20U : 0U);
  buf.push_back(state_bits);
  put_bytes(buf, rk_);
  put_bytes(buf, send_ck_);
  put_bytes(buf, recv_ck_);
  put_bytes(buf, kc_key_);
  put_bytes(buf, ack_key_);
  put_u64(buf, send_epoch_);
  put_u64(buf, recv_epoch_);
  put_u64(buf, send_msg_index_);
  put_u64(buf, recv_msg_index_);
  put_u64(buf, prev_send_chain_len_);

  put_u32(buf, static_cast<std::uint32_t>(my_kem_keys_.size()));
  for (const auto& k : my_kem_keys_) {
    put_bytes(buf, k.seed);
    put_bytes(buf, k.pk);
  }
  put_u32(buf, static_cast<std::uint32_t>(peer_kem_pk_.size()));
  put_bytes(buf, peer_kem_pk_);

  put_u32(buf, static_cast<std::uint32_t>(active_skips.size()));
  for (const auto& [id, mk] : active_skips) {
    put_u64(buf, id.epoch);
    buf.push_back(id.dir);
    put_u64(buf, id.index);
    put_bytes(buf, mk);
  }
  for (auto& [id, mk] : active_skips) OPENSSL_cleanse(mk.data(), mk.size());

  crypto::Secret out(buf.size());
  std::copy(buf.begin(), buf.end(), out.writable().begin());
  OPENSSL_cleanse(buf.data(), buf.size());
  return out;
}

DirectSession DirectSession::deserialize(View blob) {
  if (blob.size() < 5 + 1 + 32 + 48 + 32 + 32 + 1 + 48 * 5 + 8 * 5 + 12) {
    throw Error("SLDS1 truncated");
  }
  if (std::memcmp(blob.data(), kSlds1Magic, 5) != 0 || blob[5] != kWireVersion) {
    throw Error("SLDS1 invalid magic or version");
  }
  std::size_t off = 6;
  DirectSession s;
  s.session_id_ = get_fixed<32>(blob, off);
  s.transcript_hash_ = get_fixed<48>(blob, off);
  s.local_device_id_ = get_fixed<32>(blob, off);
  s.peer_device_id_ = get_fixed<32>(blob, off);
  const std::uint8_t bits = blob[off++];
  if ((bits & 0xc0U) != 0) throw Error("SLDS1 reserved state flag");
  s.is_initiator_ = (bits & 0x01U) != 0;
  s.key_confirmed_ = (bits & 0x02U) != 0;
  s.kc_pending_send_ = (bits & 0x04U) != 0;
  s.needs_kem_ratchet_ = (bits & 0x08U) != 0;
  s.terminated_ = (bits & 0x10U) != 0;
  s.superseded_ = (bits & 0x20U) != 0;

  s.rk_ = get_fixed<48>(blob, off);
  s.send_ck_ = get_fixed<48>(blob, off);
  s.recv_ck_ = get_fixed<48>(blob, off);
  s.kc_key_ = get_fixed<48>(blob, off);
  s.ack_key_ = get_fixed<48>(blob, off);
  s.send_epoch_ = get_u64(blob, off);
  s.recv_epoch_ = get_u64(blob, off);
  s.send_msg_index_ = get_u64(blob, off);
  s.recv_msg_index_ = get_u64(blob, off);
  s.prev_send_chain_len_ = get_u64(blob, off);

  const std::uint32_t kem_n = get_u32(blob, off);
  if (kem_n > kMaxLocalKemHistory) throw Error("SLDS1 kem history exceeds bound");
  if (!sealed_rows_fit(blob.size(), off, kem_n, kMlKemSeedBytes + kMlKemPkBytes))
    throw Error("SLDS1 KEM history truncated");
  for (std::uint32_t i = 0; i < kem_n; ++i) {
    StoredKem k{};
    k.seed = get_fixed<kMlKemSeedBytes>(blob, off);
    k.pk = get_slice(blob, off, kMlKemPkBytes);
    s.my_kem_keys_.push_back(std::move(k));
  }
  const std::uint32_t peer_pk_len = get_u32(blob, off);
  if (peer_pk_len != 0 && peer_pk_len != kMlKemPkBytes) {
    throw Error("SLDS1 invalid peer_kem_pk length");
  }
  s.peer_kem_pk_ = get_slice(blob, off, peer_pk_len);

  const std::uint32_t skip_n = get_u32(blob, off);
  if (skip_n > kMaxSkippedKeysPerSession) throw Error("SLDS1 skipped key count exceeds bound");
  if (!sealed_rows_fit(blob.size(), off, skip_n, 8 + 1 + 8 + 32))
    throw Error("SLDS1 skipped keys truncated");
  for (std::uint32_t i = 0; i < skip_n; ++i) {
    SkippedKeyId id{};
    id.epoch = get_u64(blob, off);
    if (off >= blob.size()) throw Error("SLDS1 truncated skipped dir");
    id.dir = blob[off++];
    id.index = get_u64(blob, off);
    if (id.dir > 1 || s.skipped_keys_.contains(id)) throw Error("SLDS1 invalid skipped key ID");
    auto mk = get_fixed<32>(blob, off);
    s.store_skipped_key(id, mk);
    OPENSSL_cleanse(mk.data(), mk.size());
  }
  if (off != blob.size()) throw Error("SLDS1 trailing bytes");
  if (s.superseded_) {
    constexpr std::array<Byte, 48> zero{};
    if (skip_n > kSupersededWindow || kem_n || peer_pk_len || s.needs_kem_ratchet_ ||
        s.kc_pending_send_ || s.rk_ != zero || s.send_ck_ != zero || s.recv_ck_ != zero ||
        s.kc_key_ != zero) throw Error("invalid frozen receive window");
  }
  return s;
}

std::array<Byte, 48> DirectSession::debug_export_root_key_for_compromise_test() const {
  return rk_;
}

Bytes DirectSession::forge_incoming_dm_for_deniability_test(View forged_plaintext) const {
  if (terminated_) throw Error("session is terminated");
  const std::uint8_t peer_dir = is_initiator_ ? 0x01 : 0x00;
  std::array<Byte, 32> mk{};
  std::array<Byte, 48> unused_ck{};
  chain_step(recv_ck_, recv_epoch_, recv_msg_index_, mk, unused_ck);
  OPENSSL_cleanse(unused_ck.data(), unused_ck.size());

  Bytes wire;
  wire.insert(wire.end(), std::begin(kSld2mMagic), std::end(kSld2mMagic));
  wire.push_back(kWireVersion);
  put_u16(wire, kSuiteIdD2b);
  wire.push_back(0x00);  // Ordinary symmetric DM — ZERO public signatures!
  put_bytes(wire, session_id_);
  wire.push_back(peer_dir);
  put_u64(wire, recv_epoch_);
  put_u64(wire, 0);
  put_u64(wire, recv_msg_index_);

  const auto aad = build_dm_aad(wire);
  const auto nonce = derive_dm_nonce(mk, session_id_, recv_epoch_, recv_msg_index_, peer_dir);
  auto sealed = crypto::seal(mk, nonce, aad, forged_plaintext);
  OPENSSL_cleanse(mk.data(), mk.size());
  put_u32(wire, static_cast<std::uint32_t>(sealed.ciphertext.size() + 16));
  put_bytes(wire, sealed.ciphertext);
  put_bytes(wire, sealed.tag);
  return wire;
}

}  // namespace sealed::direct
