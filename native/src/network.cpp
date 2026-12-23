#include "sealed/network.hpp"
#include "sealed/codec.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <unordered_map>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace sealed::network {
namespace {

[[noreturn]] void fail(const char* why) { throw std::runtime_error(why); }
void need(bool ok, const char* why) {
  if (!ok) {
    fail(why);
  }
}

constexpr std::size_t kVerifyKeyLen = 1952;
constexpr std::size_t kSigLen = 3309;
constexpr std::size_t kCheckpointBodyLen = 8 + 8 + 8 + 8 + 32 + 32 + 32 + 32 + 32;  // 192
constexpr std::size_t kCheckpointWireLen = 5 + kCheckpointBodyLen + kSigLen;        // 3506
constexpr std::size_t kEndorsementWireLen = 5 + 32 + kSigLen;                       // 3346
constexpr std::size_t kTransitionBodyLen =
    8 + 8 + 8 + 32 + 8 + 8 + 32 + 4 + kVerifyKeyLen + 32;  // 2092
constexpr std::size_t kEquivocationWireLen = 5 + kCheckpointWireLen * 2;            // 7017
constexpr std::size_t kMaxPersistedHistory = 1024;
constexpr std::size_t kMaxStateFileBytes = 8 * 1024 * 1024;

const View kNodePopContext{reinterpret_cast<const Byte*>("sealed.v2.network.node-pop.v2"), 29};
const View kAuthorityContext{reinterpret_cast<const Byte*>("sealed.v2.network.auth-issue.v2"), 31};
const View kCheckpointContext{reinterpret_cast<const Byte*>("sealed.v2.network.checkpoint.v3"), 31};
const View kWitnessContext{reinterpret_cast<const Byte*>("sealed.v2.network.witness.v3"), 28};
const View kTransitionPrevAuthContext{
    reinterpret_cast<const Byte*>("sealed.v2.network.transition.prev.v1"), 36};
const View kTransitionNewPopContext{
    reinterpret_cast<const Byte*>("sealed.v2.network.transition.pop.v1"), 35};
const View kTransitionWitnessContext{
    reinterpret_cast<const Byte*>("sealed.v2.network.transition.witness.v1"), 39};

void append_u64(Bytes& out, std::uint64_t v) { codec::append_u64(out, v); }
void append_u32(Bytes& out, std::uint32_t v) { codec::append_u32(out, v); }

void append_bytes(Bytes& out, const char* s, std::size_t n) {
  out.insert(out.end(), reinterpret_cast<const Byte*>(s), reinterpret_cast<const Byte*>(s) + n);
}

std::uint64_t read_u64(View in, std::size_t& off) {
  need(off + 8 <= in.size(), "u64 bounds");
  return codec::read_u64(in, off);
}

std::uint32_t read_u32(View in, std::size_t& off) {
  need(off + 4 <= in.size(), "u32 bounds");
  return codec::read_u32(in, off);
}

Byte read_u8(View in, std::size_t& off) {
  need(off + 1 <= in.size(), "u8 bounds");
  return in[off++];
}

template <std::size_t N>
void read_array(View in, std::size_t& off, std::array<Byte, N>& out) {
  need(off + N <= in.size(), "array bounds");
  std::copy_n(in.begin() + static_cast<std::ptrdiff_t>(off), N, out.begin());
  off += N;
}

void expect_magic(View in, std::size_t& off, const char* magic, std::size_t len) {
  need(off + len <= in.size(), "magic bounds");
  need(std::memcmp(in.data() + off, magic, len) == 0, "invalid magic");
  off += len;
}

bool eq32(const Digest& a, const Digest& b) {
  return CRYPTO_memcmp(a.data(), b.data(), 32) == 0;
}

bool is_zero32(const Digest& d) {
  const Digest z{};
  return eq32(d, z);
}

std::string hex(View bytes) {
  static constexpr char alphabet[] = "0123456789abcdef";
  std::string out(bytes.size() * 2, '\0');
  for (std::size_t i = 0; i < bytes.size(); ++i) {
    out[2 * i] = alphabet[bytes[i] >> 4];
    out[2 * i + 1] = alphabet[bytes[i] & 15];
  }
  return out;
}

void write_atomic(const std::filesystem::path& path, View bytes, bool secret_mode = false) {
  auto parent = path.parent_path();
  if (!parent.empty()) {
    std::filesystem::create_directories(parent);
  }
  auto tmp = path;
  tmp += ".tmp";

#if defined(_WIN32)
  (void)secret_mode;
  HANDLE h = ::CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
  need(h != INVALID_HANDLE_VALUE, "win32 CreateFileW tmp failed");
  std::size_t written_total = 0;
  while (written_total < bytes.size()) {
    DWORD chunk = static_cast<DWORD>(
        std::min<std::size_t>(bytes.size() - written_total, 16 * 1024 * 1024));
    DWORD wrote = 0;
    if (!::WriteFile(h, bytes.data() + written_total, chunk, &wrote, nullptr)) {
      ::CloseHandle(h);
      fail("win32 WriteFile failed");
    }
    written_total += wrote;
  }
  if (!::FlushFileBuffers(h)) {
    ::CloseHandle(h);
    fail("win32 FlushFileBuffers failed");
  }
  ::CloseHandle(h);
  if (!::MoveFileExW(tmp.c_str(), path.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
    fail("win32 MoveFileExW failed");
  }
#else
  const mode_t mode = secret_mode ? 0600 : 0644;
  int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, mode);
  need(fd >= 0, "open tmp failed");
  std::size_t written_total = 0;
  while (written_total < bytes.size()) {
    const ssize_t n = ::write(fd, bytes.data() + written_total, bytes.size() - written_total);
    if (n < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      fail("write tmp failed");
    }
    written_total += static_cast<std::size_t>(n);
  }
  if (secret_mode) {
    ::fchmod(fd, 0600);
  }
  if (::fsync(fd) != 0) {
    ::close(fd);
    fail("fsync tmp failed");
  }
  if (::close(fd) != 0) {
    fail("close tmp failed");
  }
  std::filesystem::rename(tmp, path);
  if (!parent.empty()) {
    int dir_fd = ::open(parent.c_str(), O_RDONLY);
    if (dir_fd >= 0) {
      (void)::fsync(dir_fd);
      ::close(dir_fd);
    }
  }
#endif
}

Bytes read_bounded(const std::filesystem::path& path, std::size_t max_bytes) {
  std::error_code ec;
  const auto st = std::filesystem::symlink_status(path, ec);
  need(!ec && !std::filesystem::is_symlink(st) && std::filesystem::is_regular_file(st),
       "regular non-symlink file required");
  std::ifstream in(path, std::ios::binary);
  need(static_cast<bool>(in), "open");
  in.seekg(0, std::ios::end);
  const auto n = in.tellg();
  need(n >= 0 && static_cast<std::uint64_t>(n) <= max_bytes, "file size bound");
  in.seekg(0, std::ios::beg);
  Bytes out(static_cast<std::size_t>(n));
  if (!out.empty()) {
    in.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size()));
    need(static_cast<bool>(in), "read");
  }
  return out;
}

Bytes authority_signing_input(const NodeDescriptor& desc) {
  Bytes msg = encode_descriptor_body(desc);
  msg.insert(msg.end(), desc.node_signature.begin(), desc.node_signature.end());
  return msg;
}

Bytes witness_checkpoint_signing_input(const DirectoryCheckpoint& cp) {
  Bytes msg = encode_checkpoint_body(cp);
  msg.insert(msg.end(), cp.authority_signature.begin(), cp.authority_signature.end());
  return msg;
}

Bytes witness_transition_signing_input(const TrustTransition& tr) {
  Bytes msg = encode_trust_transition_body(tr);
  msg.insert(msg.end(), tr.prev_authority_signature.begin(), tr.prev_authority_signature.end());
  msg.insert(msg.end(), tr.new_authority_pop_signature.begin(),
             tr.new_authority_pop_signature.end());
  return msg;
}

Digest transition_digest(const TrustTransition& tr) {
  Bytes buf;
  const char tag[] = "sealed.v2.network.transition-digest.v1";
  append_bytes(buf, tag, sizeof(tag) - 1);
  auto msg = witness_transition_signing_input(tr);
  buf.insert(buf.end(), msg.begin(), msg.end());
  return crypto::sha256(buf);
}

bool current_checkpoint(const DirectoryCheckpoint& cp, std::uint64_t now) {
  return cp.issued_at <= now && now < cp.expires_at &&
         cp.expires_at - cp.issued_at <= kMaxCheckpointLifetimeSeconds;
}

bool verify_checkpoint_authority(const DirectoryCheckpoint& cp, View authority_verify_key) {
  try {
    if (cp.sequence == 0 || cp.epoch == 0 || cp.expires_at <= cp.issued_at) {
      return false;
    }
    if (cp.sequence == 1 && !is_zero32(cp.prev_checkpoint_digest)) {
      return false;
    }
    if (cp.sequence > 1 && is_zero32(cp.prev_checkpoint_digest)) {
      return false;
    }
    if (authority_verify_key.size() != kVerifyKeyLen) {
      return false;
    }
    const auto expected_key_id = crypto::sha256(authority_verify_key);
    if (!eq32(cp.authority_key_id, expected_key_id)) {
      return false;
    }
    auto apk = crypto::VerificationKey::import_raw(authority_verify_key);
    auto body = encode_checkpoint_body(cp);
    return apk.verify(body, kCheckpointContext, cp.authority_signature);
  } catch (...) {
    return false;
  }
}

bool verify_transition_authorities(const TrustTransition& tr, View current_authority_verify_key,
                                   const NodeId& expected_operator,
                                   std::uint64_t expected_from_epoch,
                                   std::uint64_t expected_at_sequence,
                                   const Digest& expected_anchor_digest, std::uint64_t now) {
  try {
    if (tr.from_epoch == 0 || tr.from_epoch != expected_from_epoch ||
        tr.to_epoch != tr.from_epoch + 1) {
      return false;
    }
    if (tr.at_sequence != expected_at_sequence ||
        !eq32(tr.anchor_checkpoint_digest, expected_anchor_digest)) {
      return false;
    }
    if (tr.at_sequence == 0 && !is_zero32(tr.anchor_checkpoint_digest)) {
      return false;
    }
    if (tr.at_sequence > 0 && is_zero32(tr.anchor_checkpoint_digest)) {
      return false;
    }
    if (tr.expires_at <= tr.issued_at || now < tr.issued_at || now >= tr.expires_at) {
      return false;
    }
    if (!eq32(tr.operator_id, expected_operator)) {
      return false;
    }
    if (current_authority_verify_key.size() != kVerifyKeyLen ||
        tr.new_authority_verify_key.size() != kVerifyKeyLen) {
      return false;
    }
    if (is_zero32(tr.new_witness_set_digest)) {
      return false;
    }
    const auto body = encode_trust_transition_body(tr);
    auto prev_pk = crypto::VerificationKey::import_raw(current_authority_verify_key);
    if (!prev_pk.verify(body, kTransitionPrevAuthContext, tr.prev_authority_signature)) {
      return false;
    }
    auto new_pk = crypto::VerificationKey::import_raw(tr.new_authority_verify_key);
    return new_pk.verify(body, kTransitionNewPopContext, tr.new_authority_pop_signature);
  } catch (...) {
    return false;
  }
}

Digest compute_quorum_digest(const std::vector<WitnessKey>& sorted_witnesses,
                             std::size_t threshold) {
  Bytes buf;
  const char tag[] = "sealed.v2.network.witness-set.v1";
  append_bytes(buf, tag, sizeof(tag) - 1);
  append_u32(buf, static_cast<std::uint32_t>(threshold));
  append_u32(buf, static_cast<std::uint32_t>(sorted_witnesses.size()));
  for (const auto& w : sorted_witnesses) {
    buf.insert(buf.end(), w.id.begin(), w.id.end());
    buf.insert(buf.end(), w.verify_key.begin(), w.verify_key.end());
  }
  return crypto::sha256(buf);
}

void trim_history(std::map<std::uint64_t, DirectoryCheckpoint>& hist) {
  while (hist.size() > kMaxPersistedHistory) {
    hist.erase(hist.begin());
  }
}

}  // namespace

bool has_role(std::uint8_t roles, Role role) noexcept {
  return (roles & static_cast<std::uint8_t>(role)) != 0;
}

Bytes encode_descriptor_body(const NodeDescriptor& desc) {
  Bytes out;
  out.reserve(32 + 32 + 4 + 8 + 1 + 8 + 8 + 8 + 4 + 4 + 4 + desc.verify_key.size());
  out.insert(out.end(), desc.id.begin(), desc.id.end());
  out.insert(out.end(), desc.operator_id.begin(), desc.operator_id.end());
  append_u32(out, desc.network_profile);
  append_u64(out, desc.revision);
  out.push_back(desc.roles);
  append_u64(out, desc.not_before);
  append_u64(out, desc.not_after);
  append_u64(out, desc.limits.max_bytes_per_day);
  append_u32(out, desc.limits.max_objects_per_day);
  append_u32(out, desc.limits.max_connections);
  append_u32(out, static_cast<std::uint32_t>(desc.verify_key.size()));
  out.insert(out.end(), desc.verify_key.begin(), desc.verify_key.end());
  return out;
}

Bytes encode_descriptor_wire(const NodeDescriptor& desc) {
  Bytes out = encode_descriptor_body(desc);
  out.insert(out.end(), desc.node_signature.begin(), desc.node_signature.end());
  out.insert(out.end(), desc.authority_signature.begin(), desc.authority_signature.end());
  return out;
}

NodeDescriptor decode_descriptor_wire(View wire) {
  need(wire.size() <= kMaxDescriptorFileBytes, "descriptor exceeds max size");
  constexpr std::size_t kFixedHeader = 32 + 32 + 4 + 8 + 1 + 8 + 8 + 8 + 4 + 4 + 4;
  constexpr std::size_t kExactWireLen = kFixedHeader + kVerifyKeyLen + kSigLen + kSigLen;
  need(wire.size() == kExactWireLen, "descriptor wire length invalid or trailing bytes");

  NodeDescriptor desc{};
  std::size_t off = 0;
  read_array(wire, off, desc.id);
  read_array(wire, off, desc.operator_id);
  desc.network_profile = read_u32(wire, off);
  desc.revision = read_u64(wire, off);
  desc.roles = read_u8(wire, off);
  desc.not_before = read_u64(wire, off);
  desc.not_after = read_u64(wire, off);
  desc.limits.max_bytes_per_day = read_u64(wire, off);
  desc.limits.max_objects_per_day = read_u32(wire, off);
  desc.limits.max_connections = read_u32(wire, off);
  const auto key_len = read_u32(wire, off);
  need(key_len == kVerifyKeyLen, "ML-DSA-65 verify key length");
  desc.verify_key.assign(wire.begin() + static_cast<std::ptrdiff_t>(off),
                         wire.begin() + static_cast<std::ptrdiff_t>(off + key_len));
  off += key_len;
  read_array(wire, off, desc.node_signature);
  read_array(wire, off, desc.authority_signature);
  need(off == wire.size(), "trailing descriptor bytes");
  return desc;
}

Digest descriptor_digest(const NodeDescriptor& desc) {
  return crypto::sha256(encode_descriptor_wire(desc));
}

Bytes encode_checkpoint_body(const DirectoryCheckpoint& cp) {
  Bytes out;
  out.reserve(kCheckpointBodyLen);
  append_u64(out, cp.sequence);
  append_u64(out, cp.epoch);
  append_u64(out, cp.issued_at);
  append_u64(out, cp.expires_at);
  out.insert(out.end(), cp.operator_id.begin(), cp.operator_id.end());
  out.insert(out.end(), cp.authority_key_id.begin(), cp.authority_key_id.end());
  out.insert(out.end(), cp.witness_set_digest.begin(), cp.witness_set_digest.end());
  out.insert(out.end(), cp.prev_checkpoint_digest.begin(), cp.prev_checkpoint_digest.end());
  out.insert(out.end(), cp.state_digest.begin(), cp.state_digest.end());
  return out;
}

Bytes encode_checkpoint_wire(const DirectoryCheckpoint& cp) {
  Bytes out;
  out.reserve(kCheckpointWireLen);
  append_bytes(out, "SLCP3", 5);
  auto body = encode_checkpoint_body(cp);
  out.insert(out.end(), body.begin(), body.end());
  out.insert(out.end(), cp.authority_signature.begin(), cp.authority_signature.end());
  return out;
}

DirectoryCheckpoint decode_checkpoint_wire(View wire) {
  need(wire.size() == kCheckpointWireLen, "checkpoint wire length invalid");
  std::size_t off = 0;
  expect_magic(wire, off, "SLCP3", 5);
  DirectoryCheckpoint cp{};
  cp.sequence = read_u64(wire, off);
  cp.epoch = read_u64(wire, off);
  cp.issued_at = read_u64(wire, off);
  cp.expires_at = read_u64(wire, off);
  read_array(wire, off, cp.operator_id);
  read_array(wire, off, cp.authority_key_id);
  read_array(wire, off, cp.witness_set_digest);
  read_array(wire, off, cp.prev_checkpoint_digest);
  read_array(wire, off, cp.state_digest);
  read_array(wire, off, cp.authority_signature);
  need(off == wire.size(), "trailing checkpoint bytes");
  return cp;
}

Digest checkpoint_digest(const DirectoryCheckpoint& cp) {
  Bytes buf;
  const char tag[] = "sealed.v2.network.checkpoint-digest.v1";
  buf.reserve((sizeof(tag) - 1) + kCheckpointBodyLen);
  append_bytes(buf, tag, sizeof(tag) - 1);
  auto body = encode_checkpoint_body(cp);
  buf.insert(buf.end(), body.begin(), body.end());
  return crypto::sha256(buf);
}

Bytes encode_endorsement_wire(const WitnessEndorsement& end) {
  Bytes out;
  out.reserve(kEndorsementWireLen);
  append_bytes(out, "SLWE1", 5);
  out.insert(out.end(), end.witness_id.begin(), end.witness_id.end());
  out.insert(out.end(), end.signature.begin(), end.signature.end());
  return out;
}

WitnessEndorsement decode_endorsement_wire(View wire) {
  need(wire.size() == kEndorsementWireLen, "endorsement wire length invalid");
  std::size_t off = 0;
  expect_magic(wire, off, "SLWE1", 5);
  WitnessEndorsement end{};
  read_array(wire, off, end.witness_id);
  read_array(wire, off, end.signature);
  need(off == wire.size(), "trailing endorsement bytes");
  return end;
}

Bytes encode_trust_transition_body(const TrustTransition& tr) {
  need(tr.new_authority_verify_key.size() == kVerifyKeyLen,
       "transition new_authority_verify_key length");
  Bytes out;
  out.reserve(kTransitionBodyLen);
  append_u64(out, tr.from_epoch);
  append_u64(out, tr.to_epoch);
  append_u64(out, tr.at_sequence);
  out.insert(out.end(), tr.anchor_checkpoint_digest.begin(), tr.anchor_checkpoint_digest.end());
  append_u64(out, tr.issued_at);
  append_u64(out, tr.expires_at);
  out.insert(out.end(), tr.operator_id.begin(), tr.operator_id.end());
  append_u32(out, static_cast<std::uint32_t>(tr.new_authority_verify_key.size()));
  out.insert(out.end(), tr.new_authority_verify_key.begin(), tr.new_authority_verify_key.end());
  out.insert(out.end(), tr.new_witness_set_digest.begin(), tr.new_witness_set_digest.end());
  return out;
}

Bytes encode_trust_transition_wire(const TrustTransition& tr) {
  need(tr.old_quorum_endorsements.size() <= kMaxWitnessCount, "too many transition endorsements");
  Bytes out;
  out.reserve(5 + kTransitionBodyLen + kSigLen * 2 + 4 +
              tr.old_quorum_endorsements.size() * kEndorsementWireLen);
  append_bytes(out, "SLTT1", 5);
  auto body = encode_trust_transition_body(tr);
  out.insert(out.end(), body.begin(), body.end());
  out.insert(out.end(), tr.prev_authority_signature.begin(), tr.prev_authority_signature.end());
  out.insert(out.end(), tr.new_authority_pop_signature.begin(),
             tr.new_authority_pop_signature.end());
  append_u32(out, static_cast<std::uint32_t>(tr.old_quorum_endorsements.size()));
  for (const auto& e : tr.old_quorum_endorsements) {
    auto ew = encode_endorsement_wire(e);
    out.insert(out.end(), ew.begin(), ew.end());
  }
  return out;
}

TrustTransition decode_trust_transition_wire(View wire) {
  need(wire.size() <= kMaxNetworkWireBytes, "transition wire exceeds bound");
  constexpr std::size_t kMinLen = 5 + kTransitionBodyLen + kSigLen * 2 + 4;
  need(wire.size() >= kMinLen, "transition wire too short");
  std::size_t off = 0;
  expect_magic(wire, off, "SLTT1", 5);
  TrustTransition tr{};
  tr.from_epoch = read_u64(wire, off);
  tr.to_epoch = read_u64(wire, off);
  tr.at_sequence = read_u64(wire, off);
  read_array(wire, off, tr.anchor_checkpoint_digest);
  tr.issued_at = read_u64(wire, off);
  tr.expires_at = read_u64(wire, off);
  read_array(wire, off, tr.operator_id);
  const auto vk_len = read_u32(wire, off);
  need(vk_len == kVerifyKeyLen, "transition vk length");
  need(off + vk_len <= wire.size(), "transition vk bounds");
  tr.new_authority_verify_key.assign(wire.begin() + static_cast<std::ptrdiff_t>(off),
                                     wire.begin() + static_cast<std::ptrdiff_t>(off + vk_len));
  off += vk_len;
  read_array(wire, off, tr.new_witness_set_digest);
  read_array(wire, off, tr.prev_authority_signature);
  read_array(wire, off, tr.new_authority_pop_signature);
  const auto n_end = read_u32(wire, off);
  need(n_end <= kMaxWitnessCount, "transition endorsement count bound");
  need(wire.size() == off + static_cast<std::size_t>(n_end) * kEndorsementWireLen,
       "transition wire length invalid or trailing bytes");
  tr.old_quorum_endorsements.reserve(n_end);
  for (std::uint32_t i = 0; i < n_end; ++i) {
    tr.old_quorum_endorsements.push_back(
        decode_endorsement_wire(wire.subspan(off, kEndorsementWireLen)));
    off += kEndorsementWireLen;
  }
  need(off == wire.size(), "trailing transition bytes");
  return tr;
}

Bytes encode_equivocation_wire(const EquivocationEvidence& ev) {
  Bytes out;
  out.reserve(kEquivocationWireLen);
  append_bytes(out, "SLEQ1", 5);
  auto a = encode_checkpoint_wire(ev.first);
  auto b = encode_checkpoint_wire(ev.second);
  out.insert(out.end(), a.begin(), a.end());
  out.insert(out.end(), b.begin(), b.end());
  return out;
}

EquivocationEvidence decode_equivocation_wire(View wire) {
  need(wire.size() == kEquivocationWireLen, "equivocation wire length invalid");
  std::size_t off = 0;
  expect_magic(wire, off, "SLEQ1", 5);
  EquivocationEvidence ev{};
  ev.first = decode_checkpoint_wire(wire.subspan(off, kCheckpointWireLen));
  off += kCheckpointWireLen;
  ev.second = decode_checkpoint_wire(wire.subspan(off, kCheckpointWireLen));
  off += kCheckpointWireLen;
  need(off == wire.size(), "trailing equivocation bytes");
  return ev;
}

bool verify_equivocation_evidence(const EquivocationEvidence& ev, View authority_verify_key) {
  return WitnessQuorum::detect_equivocation(ev.first, ev.second, authority_verify_key);
}

bool verify_descriptor_offline(const NodeDescriptor& desc, View authority_verify_key,
                               const NodeId& expected_operator) {
  if (desc.network_profile != kControlledDevProfile || desc.revision == 0 || desc.roles == 0 ||
      (desc.roles & ~kValidRolesMask) != 0 || desc.not_after <= desc.not_before) {
    return false;
  }
  if (!eq32(desc.operator_id, expected_operator)) {
    return false;
  }
  if (desc.verify_key.size() != kVerifyKeyLen || authority_verify_key.size() != kVerifyKeyLen) {
    return false;
  }
  // Reject self-certification: authority key must be distinct from the node's own key.
  if (CRYPTO_memcmp(desc.verify_key.data(), authority_verify_key.data(), kVerifyKeyLen) == 0) {
    return false;
  }
  try {
    const auto expected_id = crypto::sha256(desc.verify_key);
    if (!eq32(expected_id, desc.id)) {
      return false;
    }
    auto node_pk = crypto::VerificationKey::import_raw(desc.verify_key);
    const auto body = encode_descriptor_body(desc);
    if (!node_pk.verify(body, kNodePopContext, desc.node_signature)) {
      return false;
    }
    auto auth_pk = crypto::VerificationKey::import_raw(authority_verify_key);
    const auto auth_msg = authority_signing_input(desc);
    return auth_pk.verify(auth_msg, kAuthorityContext, desc.authority_signature);
  } catch (...) {
    return false;
  }
}

WitnessQuorum::WitnessQuorum(std::vector<WitnessKey> witnesses, std::size_t threshold)
    : witnesses_(std::move(witnesses)), threshold_(threshold) {
  need(!witnesses_.empty() && witnesses_.size() <= kMaxWitnessCount, "witness count bounds");
  need(threshold_ > 0 && threshold_ <= witnesses_.size(), "invalid witness quorum threshold");
  std::set<std::string> seen;
  for (const auto& w : witnesses_) {
    need(w.verify_key.size() == kVerifyKeyLen, "witness verify key size");
    const auto expected = crypto::sha256(w.verify_key);
    need(eq32(expected, w.id), "witness id mismatch");
    need(seen.insert(hex(w.id)).second, "duplicate witness key");
  }
  std::sort(witnesses_.begin(), witnesses_.end(),
            [](const WitnessKey& a, const WitnessKey& b) { return a.id < b.id; });
  digest_ = compute_quorum_digest(witnesses_, threshold_);
}

WitnessQuorum WitnessQuorum::for_byzantine_tolerance(std::vector<WitnessKey> witnesses,
                                                     std::size_t max_byzantine_faults) {
  const std::size_t n = witnesses.size();
  need(n >= 3 * max_byzantine_faults + 1,
       "Byzantine fault tolerance requires at least 3f + 1 witnesses");
  // k = floor((n + f) / 2) + 1 guarantees both:
  //   safety:   2k - n >= f + 1 > f (every pair of quorums intersects in >= 1 honest witness)
  //   liveness: n - k >= f (system still advances if f witnesses are offline)
  const std::size_t k = (n + max_byzantine_faults) / 2 + 1;
  return WitnessQuorum(std::move(witnesses), k);
}

std::size_t WitnessQuorum::min_quorum_intersection() const noexcept {
  const std::size_t n = witnesses_.size();
  return (2 * threshold_ > n) ? (2 * threshold_ - n) : 0;
}

std::size_t WitnessQuorum::tolerated_byzantine_faults() const noexcept {
  const std::size_t inter = min_quorum_intersection();
  const std::size_t safety_f = (inter > 0) ? (inter - 1) : 0;
  const std::size_t liveness_f = witnesses_.size() - threshold_;
  return std::min(safety_f, liveness_f);
}

Digest WitnessQuorum::digest() const { return digest_; }

WitnessEndorsement WitnessQuorum::endorse(const DirectoryCheckpoint& cp,
                                          crypto::SigningKey& witness_key) {
  auto pub = witness_key.export_public();
  WitnessEndorsement out{};
  out.witness_id = crypto::sha256(pub);
  const auto msg = witness_checkpoint_signing_input(cp);
  out.signature = witness_key.sign(msg, kWitnessContext);
  return out;
}

WitnessEndorsement WitnessQuorum::endorse_transition(const TrustTransition& tr,
                                                     crypto::SigningKey& witness_key) {
  auto pub = witness_key.export_public();
  WitnessEndorsement out{};
  out.witness_id = crypto::sha256(pub);
  const auto msg = witness_transition_signing_input(tr);
  out.signature = witness_key.sign(msg, kTransitionWitnessContext);
  return out;
}

bool WitnessQuorum::verify_checkpoint(const DirectoryCheckpoint& cp,
                                      const std::vector<WitnessEndorsement>& endorsements,
                                      View authority_verify_key, std::uint64_t now) const {
  if (!verify_checkpoint_authority(cp, authority_verify_key)) {
    return false;
  }
  if (!eq32(cp.witness_set_digest, digest_)) {
    return false;
  }
  if (!current_checkpoint(cp, now)) {
    return false;
  }
  const auto msg = witness_checkpoint_signing_input(cp);

  std::set<std::string> valid_witnesses;
  for (const auto& end : endorsements) {
    const auto key_hex = hex(end.witness_id);
    if (valid_witnesses.contains(key_hex)) {
      continue;  // duplicate witness endorsement never counts twice toward quorum
    }
    const WitnessKey* matched = nullptr;
    for (const auto& w : witnesses_) {
      if (eq32(w.id, end.witness_id)) {
        matched = &w;
        break;
      }
    }
    if (!matched) {
      continue;
    }
    try {
      auto wpk = crypto::VerificationKey::import_raw(matched->verify_key);
      if (wpk.verify(msg, kWitnessContext, end.signature)) {
        valid_witnesses.insert(key_hex);
      }
    } catch (...) {
    }
  }
  return valid_witnesses.size() >= threshold_;
}

bool WitnessQuorum::verify_trust_transition(const TrustTransition& tr,
                                            View current_authority_verify_key,
                                            const NodeId& expected_operator,
                                            std::uint64_t expected_from_epoch,
                                            std::uint64_t expected_at_sequence,
                                            const Digest& expected_anchor_digest,
                                            std::uint64_t now) const {
  if (!verify_transition_authorities(tr, current_authority_verify_key, expected_operator,
                                     expected_from_epoch, expected_at_sequence,
                                     expected_anchor_digest, now)) {
    return false;
  }
  const auto msg = witness_transition_signing_input(tr);
  std::set<std::string> valid_witnesses;
  for (const auto& end : tr.old_quorum_endorsements) {
    const auto key_hex = hex(end.witness_id);
    if (valid_witnesses.contains(key_hex)) {
      continue;
    }
    const WitnessKey* matched = nullptr;
    for (const auto& w : witnesses_) {
      if (eq32(w.id, end.witness_id)) {
        matched = &w;
        break;
      }
    }
    if (!matched) {
      continue;
    }
    try {
      auto wpk = crypto::VerificationKey::import_raw(matched->verify_key);
      if (wpk.verify(msg, kTransitionWitnessContext, end.signature)) {
        valid_witnesses.insert(key_hex);
      }
    } catch (...) {
    }
  }
  return valid_witnesses.size() >= threshold_;
}

bool WitnessQuorum::detect_equivocation(const DirectoryCheckpoint& a, const DirectoryCheckpoint& b,
                                        View authority_verify_key) {
  // Reject compatible pairs before doing public-key work on a history scan.
  // This predicate never grants trust. Admission verifies the checkpoint separately.
  if (!eq32(a.operator_id, b.operator_id)) {
    return false;
  }
  if (a.sequence == b.sequence) {
    if (eq32(checkpoint_digest(a), checkpoint_digest(b))) return false;
  } else {
    const auto& earlier = a.sequence < b.sequence ? a : b;
    const auto& later = a.sequence < b.sequence ? b : a;
    if (later.issued_at >= earlier.issued_at && later.epoch >= earlier.epoch) {
      if (later.sequence - earlier.sequence != 1 ||
          eq32(later.prev_checkpoint_digest, checkpoint_digest(earlier))) {
        return false;
      }
    }
  }
  // A mismatch alone must never establish equivocation or halt a participant.
  return verify_checkpoint_authority(a, authority_verify_key) &&
         verify_checkpoint_authority(b, authority_verify_key);
}

bool WitnessQuorum::verify_operator_diversity(
    const std::vector<std::pair<NodeDescriptor, Bytes>>& witness_descriptors_with_auth_vk,
    std::uint64_t now) const {
  if (witnesses_.empty()) return false;
  std::set<NodeId> matched_witnesses;
  std::set<NodeId> distinct_operators;
  for (const auto& [desc, auth_vk] : witness_descriptors_with_auth_vk) {
    if (!has_role(desc.roles, Role::witness)) continue;
    if (now < desc.not_before || now >= desc.not_after) continue;
    if (!verify_descriptor_offline(desc, auth_vk, desc.operator_id)) continue;
    const auto it = std::find_if(witnesses_.begin(), witnesses_.end(), [&](const WitnessKey& wk) {
      return wk.id == desc.id && wk.verify_key == desc.verify_key;
    });
    if (it == witnesses_.end()) continue;
    if (!matched_witnesses.insert(desc.id).second) continue;
    // Every witness in the quorum must belong to a distinct operator.
    if (!distinct_operators.insert(desc.operator_id).second) return false;
  }
  return matched_witnesses.size() == witnesses_.size() &&
         distinct_operators.size() == witnesses_.size();
}

// ---------------------------------------------------------------------------
// Durable WitnessNode
// ---------------------------------------------------------------------------

struct WitnessNode::Impl {
  std::filesystem::path root;
  crypto::SigningKey witness_key;
  Bytes witness_vk;
  NodeId witness_id{};
  NodeId operator_id{};
  std::uint64_t epoch = 1;
  Bytes authority_vk;
  Digest witness_set_digest{};
  std::uint64_t anchor_sequence = 0;
  Digest anchor_digest{};
  std::optional<DirectoryCheckpoint> latest_cp;
  std::optional<WitnessEndorsement> latest_endorsement;
  std::map<std::uint64_t, DirectoryCheckpoint> history;
  std::map<std::uint64_t, std::pair<Digest, WitnessEndorsement>> endorsed_transitions;
  std::optional<EquivocationEvidence> equivocation;

  explicit Impl(crypto::SigningKey wk) : witness_key(std::move(wk)) {}

  std::filesystem::path state_path() const { return root / "witness.state"; }

  void persist() const {
    Bytes out;
    append_bytes(out, "SLWN1", 5);
    out.insert(out.end(), operator_id.begin(), operator_id.end());
    append_u64(out, epoch);
    append_u32(out, static_cast<std::uint32_t>(authority_vk.size()));
    out.insert(out.end(), authority_vk.begin(), authority_vk.end());
    out.insert(out.end(), witness_set_digest.begin(), witness_set_digest.end());
    append_u64(out, anchor_sequence);
    out.insert(out.end(), anchor_digest.begin(), anchor_digest.end());

    out.push_back(latest_cp.has_value() ? 1 : 0);
    if (latest_cp.has_value()) {
      need(latest_endorsement.has_value(), "missing latest endorsement");
      auto cpw = encode_checkpoint_wire(*latest_cp);
      auto ew = encode_endorsement_wire(*latest_endorsement);
      out.insert(out.end(), cpw.begin(), cpw.end());
      out.insert(out.end(), ew.begin(), ew.end());
    }

    append_u32(out, static_cast<std::uint32_t>(history.size()));
    for (const auto& [seq, cp] : history) {
      (void)seq;
      auto cpw = encode_checkpoint_wire(cp);
      out.insert(out.end(), cpw.begin(), cpw.end());
    }

    append_u32(out, static_cast<std::uint32_t>(endorsed_transitions.size()));
    for (const auto& [from_ep, entry] : endorsed_transitions) {
      append_u64(out, from_ep);
      out.insert(out.end(), entry.first.begin(), entry.first.end());
      auto ew = encode_endorsement_wire(entry.second);
      out.insert(out.end(), ew.begin(), ew.end());
    }

    out.push_back(equivocation.has_value() ? 1 : 0);
    if (equivocation.has_value()) {
      auto eqw = encode_equivocation_wire(*equivocation);
      out.insert(out.end(), eqw.begin(), eqw.end());
    }

    write_atomic(state_path(), out);
  }
};

WitnessNode::WitnessNode(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
WitnessNode::~WitnessNode() = default;
WitnessNode::WitnessNode(WitnessNode&&) noexcept = default;
WitnessNode& WitnessNode::operator=(WitnessNode&&) noexcept = default;

WitnessNode WitnessNode::create(const std::filesystem::path& root, NodeId operator_id,
                                Bytes authority_verify_key, Digest witness_set_digest,
                                std::uint64_t initial_epoch) {
  return create_with_key(root, crypto::SigningKey::generate(), operator_id,
                         std::move(authority_verify_key), witness_set_digest, initial_epoch);
}

WitnessNode WitnessNode::create_with_key(const std::filesystem::path& root,
                                         crypto::SigningKey witness_key, NodeId operator_id,
                                         Bytes authority_verify_key, Digest witness_set_digest,
                                         std::uint64_t initial_epoch) {
  need(!std::filesystem::exists(root), "witness root exists");
  need(authority_verify_key.size() == kVerifyKeyLen, "authority verify key length");
  need(initial_epoch > 0, "initial epoch must be >= 1");
  need(!is_zero32(witness_set_digest), "witness_set_digest must be non-zero");

  std::filesystem::create_directories(root);
  auto seed = witness_key.export_seed();
  auto vk = witness_key.export_public();
  write_atomic(root / "witness.key", seed.view(), /*secret_mode=*/true);
  write_atomic(root / "witness.pub", vk);

  auto impl = std::make_unique<Impl>(std::move(witness_key));
  impl->root = root;
  impl->witness_id = crypto::sha256(vk);
  impl->witness_vk = std::move(vk);
  impl->operator_id = operator_id;
  impl->epoch = initial_epoch;
  impl->authority_vk = std::move(authority_verify_key);
  impl->witness_set_digest = witness_set_digest;
  impl->persist();
  return WitnessNode{std::move(impl)};
}

WitnessNode WitnessNode::create_from_transition(const std::filesystem::path& root,
                                                crypto::SigningKey witness_key,
                                                const TrustTransition& tr,
                                                View old_authority_verify_key,
                                                const WitnessQuorum& old_quorum,
                                                const WitnessQuorum& new_quorum,
                                                std::uint64_t now) {
  need(!std::filesystem::exists(root), "witness root exists");
  if (!eq32(new_quorum.digest(), tr.new_witness_set_digest)) {
    throw Denied("new_quorum does not match transition new_witness_set_digest");
  }
  if (!old_quorum.verify_trust_transition(tr, old_authority_verify_key, tr.operator_id,
                                          tr.from_epoch, tr.at_sequence,
                                          tr.anchor_checkpoint_digest, now)) {
    throw Denied("trust transition failed outgoing quorum verification");
  }
  std::filesystem::create_directories(root);
  auto seed = witness_key.export_seed();
  auto vk = witness_key.export_public();
  write_atomic(root / "witness.key", seed.view(), /*secret_mode=*/true);
  write_atomic(root / "witness.pub", vk);

  auto impl = std::make_unique<Impl>(std::move(witness_key));
  impl->root = root;
  impl->witness_id = crypto::sha256(vk);
  impl->witness_vk = std::move(vk);
  impl->operator_id = tr.operator_id;
  impl->epoch = tr.to_epoch;
  impl->authority_vk = tr.new_authority_verify_key;
  impl->witness_set_digest = tr.new_witness_set_digest;
  impl->anchor_sequence = tr.at_sequence;
  impl->anchor_digest = tr.anchor_checkpoint_digest;
  impl->persist();
  return WitnessNode{std::move(impl)};
}

WitnessNode WitnessNode::open(const std::filesystem::path& root) {
  auto seed = read_bounded(root / "witness.key", 64);
  auto wk = crypto::SigningKey::import_seed(seed);
  OPENSSL_cleanse(seed.data(), seed.size());
  auto vk = wk.export_public();
  auto stored_vk = read_bounded(root / "witness.pub", 4096);
  need(stored_vk.size() == vk.size() &&
           CRYPTO_memcmp(stored_vk.data(), vk.data(), vk.size()) == 0,
       "witness public key mismatch");

  auto impl = std::make_unique<Impl>(std::move(wk));
  impl->root = root;
  impl->witness_id = crypto::sha256(vk);
  impl->witness_vk = std::move(vk);

  auto raw = read_bounded(impl->state_path(), kMaxStateFileBytes);
  View in = raw;
  std::size_t off = 0;
  expect_magic(in, off, "SLWN1", 5);
  read_array(in, off, impl->operator_id);
  impl->epoch = read_u64(in, off);
  need(impl->epoch > 0, "corrupt witness epoch");
  const auto avk_len = read_u32(in, off);
  need(avk_len == kVerifyKeyLen && off + avk_len <= in.size(), "corrupt witness authority key");
  impl->authority_vk.assign(in.begin() + static_cast<std::ptrdiff_t>(off),
                            in.begin() + static_cast<std::ptrdiff_t>(off + avk_len));
  off += avk_len;
  read_array(in, off, impl->witness_set_digest);
  impl->anchor_sequence = read_u64(in, off);
  read_array(in, off, impl->anchor_digest);

  const Byte has_latest = read_u8(in, off);
  need(has_latest == 0 || has_latest == 1, "corrupt witness has_latest flag");
  if (has_latest == 1) {
    need(off + kCheckpointWireLen + kEndorsementWireLen <= in.size(), "corrupt witness latest");
    impl->latest_cp = decode_checkpoint_wire(in.subspan(off, kCheckpointWireLen));
    off += kCheckpointWireLen;
    impl->latest_endorsement = decode_endorsement_wire(in.subspan(off, kEndorsementWireLen));
    off += kEndorsementWireLen;
  }

  const auto hist_n = read_u32(in, off);
  need(hist_n <= kMaxPersistedHistory, "corrupt witness history count");
  for (std::uint32_t i = 0; i < hist_n; ++i) {
    need(off + kCheckpointWireLen <= in.size(), "corrupt witness history");
    auto cp = decode_checkpoint_wire(in.subspan(off, kCheckpointWireLen));
    off += kCheckpointWireLen;
    impl->history[cp.sequence] = std::move(cp);
  }

  const auto tr_n = read_u32(in, off);
  need(tr_n <= kMaxPersistedHistory, "corrupt witness transition count");
  for (std::uint32_t i = 0; i < tr_n; ++i) {
    const auto from_ep = read_u64(in, off);
    Digest dig{};
    read_array(in, off, dig);
    need(off + kEndorsementWireLen <= in.size(), "corrupt witness transition endorsement");
    auto ew = decode_endorsement_wire(in.subspan(off, kEndorsementWireLen));
    off += kEndorsementWireLen;
    impl->endorsed_transitions[from_ep] = {dig, std::move(ew)};
  }

  const Byte has_eq = read_u8(in, off);
  need(has_eq == 0 || has_eq == 1, "corrupt witness equivocation flag");
  if (has_eq == 1) {
    need(off + kEquivocationWireLen <= in.size(), "corrupt witness equivocation");
    impl->equivocation = decode_equivocation_wire(in.subspan(off, kEquivocationWireLen));
    off += kEquivocationWireLen;
  }
  need(off == in.size(), "trailing witness state bytes");
  return WitnessNode{std::move(impl)};
}

const NodeId& WitnessNode::id() const noexcept { return impl_->witness_id; }
WitnessKey WitnessNode::witness_key() const {
  return WitnessKey{impl_->witness_id, impl_->witness_vk};
}
std::uint64_t WitnessNode::epoch() const noexcept { return impl_->epoch; }
Bytes WitnessNode::authority_verify_key() const { return impl_->authority_vk; }
const Digest& WitnessNode::witness_set_digest() const noexcept { return impl_->witness_set_digest; }
std::optional<DirectoryCheckpoint> WitnessNode::latest_checkpoint() const {
  return impl_->latest_cp;
}
bool WitnessNode::equivocation_detected() const noexcept {
  return impl_->equivocation.has_value();
}
std::optional<EquivocationEvidence> WitnessNode::equivocation() const {
  return impl_->equivocation;
}

WitnessEndorsement WitnessNode::endorse_checkpoint(const DirectoryCheckpoint& cp,
                                                   std::uint64_t now) {
  if (impl_->equivocation.has_value()) {
    throw Denied("witness halted: equivocation previously detected");
  }
  if (!verify_checkpoint_authority(cp, impl_->authority_vk)) {
    throw Denied("checkpoint failed authority signature or structural check");
  }
  if (!eq32(cp.operator_id, impl_->operator_id)) {
    throw Denied("checkpoint operator_id mismatch");
  }
  if (cp.epoch != impl_->epoch) {
    throw Denied("checkpoint epoch mismatch");
  }
  if (!eq32(cp.witness_set_digest, impl_->witness_set_digest)) {
    throw Denied("checkpoint witness_set_digest mismatch");
  }
  if (!current_checkpoint(cp, now)) {
    throw Denied("checkpoint outside freshness window");
  }

  // Check against full persisted history for any authority equivocation.
  for (const auto& [seq, prev] : impl_->history) {
    (void)seq;
    if (eq32(prev.authority_key_id, cp.authority_key_id) &&
        WitnessQuorum::detect_equivocation(prev, cp, impl_->authority_vk)) {
      impl_->equivocation = EquivocationEvidence{prev, cp};
      impl_->persist();
      throw Denied("authority equivocation detected by witness");
    }
  }

  if (impl_->latest_cp.has_value()) {
    const auto& latest = *impl_->latest_cp;
    if (cp.sequence == latest.sequence) {
      // Idempotent exact retry: identical body digest and signature returns persisted endorsement.
      if (eq32(checkpoint_digest(cp), checkpoint_digest(latest)) &&
          CRYPTO_memcmp(cp.authority_signature.data(), latest.authority_signature.data(),
                        kSigLen) == 0) {
        return *impl_->latest_endorsement;
      }
      impl_->equivocation = EquivocationEvidence{latest, cp};
      impl_->persist();
      throw Denied("equivocation detected at current sequence");
    }
    if (cp.sequence < latest.sequence) {
      throw Denied("rollback checkpoint sequence refused by witness");
    }
    if (cp.sequence != latest.sequence + 1) {
      throw Denied("unverified checkpoint sequence gap refused by witness");
    }
    if (!eq32(cp.prev_checkpoint_digest, checkpoint_digest(latest)) ||
        cp.issued_at < latest.issued_at) {
      if (eq32(latest.authority_key_id, cp.authority_key_id)) {
        impl_->equivocation = EquivocationEvidence{latest, cp};
        impl_->persist();
      }
      throw Denied("broken hash chain or timestamp regression refused by witness");
    }
  } else {
    if (cp.sequence != impl_->anchor_sequence + 1 ||
        !eq32(cp.prev_checkpoint_digest, impl_->anchor_digest)) {
      throw Denied("first checkpoint does not chain onto witness anchor");
    }
  }

  // Sign endorsement and persist durably BEFORE returning it!
  auto endorsement = WitnessQuorum::endorse(cp, impl_->witness_key);
  impl_->latest_cp = cp;
  impl_->latest_endorsement = endorsement;
  impl_->history[cp.sequence] = cp;
  trim_history(impl_->history);
  impl_->persist();
  return endorsement;
}

WitnessEndorsement WitnessNode::endorse_trust_transition(const TrustTransition& tr,
                                                         const WitnessQuorum& new_quorum,
                                                         std::uint64_t now) {
  if (impl_->equivocation.has_value()) {
    throw Denied("witness halted: equivocation previously detected");
  }
  const std::uint64_t expected_seq = impl_->latest_cp ? impl_->latest_cp->sequence : 0;
  const Digest expected_anchor =
      impl_->latest_cp ? checkpoint_digest(*impl_->latest_cp) : Digest{};
  if (!verify_transition_authorities(tr, impl_->authority_vk, impl_->operator_id, impl_->epoch,
                                     expected_seq, expected_anchor, now)) {
    throw Denied("trust transition failed authority verification");
  }
  if (!eq32(tr.new_witness_set_digest, new_quorum.digest())) {
    throw Denied("trust transition new_witness_set_digest mismatch");
  }

  const auto td = transition_digest(tr);
  if (auto it = impl_->endorsed_transitions.find(tr.from_epoch);
      it != impl_->endorsed_transitions.end()) {
    if (eq32(it->second.first, td)) {
      return it->second.second;  // idempotent exact retry
    }
    throw Denied("conflicting trust transition for same from_epoch refused");
  }

  auto endorsement = WitnessQuorum::endorse_transition(tr, impl_->witness_key);
  impl_->endorsed_transitions[tr.from_epoch] = {td, endorsement};
  impl_->persist();
  return endorsement;
}

void WitnessNode::apply_trust_transition(const TrustTransition& tr, const WitnessQuorum& old_quorum,
                                         const WitnessQuorum& new_quorum, std::uint64_t now) {
  if (impl_->equivocation.has_value()) {
    throw Denied("witness halted: equivocation previously detected");
  }
  if (!eq32(old_quorum.digest(), impl_->witness_set_digest)) {
    throw Denied("old_quorum does not match pinned witness_set_digest");
  }
  if (!eq32(new_quorum.digest(), tr.new_witness_set_digest)) {
    throw Denied("new_quorum does not match transition new_witness_set_digest");
  }
  const std::uint64_t expected_seq = impl_->latest_cp ? impl_->latest_cp->sequence : 0;
  const Digest expected_anchor =
      impl_->latest_cp ? checkpoint_digest(*impl_->latest_cp) : Digest{};
  if (!old_quorum.verify_trust_transition(tr, impl_->authority_vk, impl_->operator_id, impl_->epoch,
                                          expected_seq, expected_anchor, now)) {
    throw Denied("trust transition failed outgoing quorum verification");
  }
  impl_->epoch = tr.to_epoch;
  impl_->authority_vk = tr.new_authority_verify_key;
  impl_->witness_set_digest = tr.new_witness_set_digest;
  impl_->persist();
}

// ---------------------------------------------------------------------------
// Durable / In-memory CheckpointTracker
// ---------------------------------------------------------------------------

struct CheckpointTracker::Impl {
  std::optional<std::filesystem::path> state_path;
  bool pinned = false;
  NodeId operator_id{};
  std::uint64_t epoch = 1;
  Bytes authority_vk;
  std::optional<WitnessQuorum> quorum;
  std::optional<DirectoryCheckpoint> latest;
  std::map<std::uint64_t, DirectoryCheckpoint> history;
  std::optional<EquivocationEvidence> equivocation;

  void persist() const {
    if (!state_path.has_value()) return;
    need(pinned && quorum.has_value() && authority_vk.size() == kVerifyKeyLen,
         "cannot persist unpinned tracker");
    Bytes out;
    append_bytes(out, "SLCT1", 5);
    out.insert(out.end(), operator_id.begin(), operator_id.end());
    append_u64(out, epoch);
    append_u32(out, static_cast<std::uint32_t>(authority_vk.size()));
    out.insert(out.end(), authority_vk.begin(), authority_vk.end());
    append_u32(out, static_cast<std::uint32_t>(quorum->threshold()));
    append_u32(out, static_cast<std::uint32_t>(quorum->size()));
    for (const auto& w : quorum->witnesses()) {
      out.insert(out.end(), w.id.begin(), w.id.end());
      out.insert(out.end(), w.verify_key.begin(), w.verify_key.end());
    }
    out.push_back(latest.has_value() ? 1 : 0);
    if (latest.has_value()) {
      auto cpw = encode_checkpoint_wire(*latest);
      out.insert(out.end(), cpw.begin(), cpw.end());
    }
    append_u32(out, static_cast<std::uint32_t>(history.size()));
    for (const auto& [seq, cp] : history) {
      (void)seq;
      auto cpw = encode_checkpoint_wire(cp);
      out.insert(out.end(), cpw.begin(), cpw.end());
    }
    out.push_back(equivocation.has_value() ? 1 : 0);
    if (equivocation.has_value()) {
      auto eqw = encode_equivocation_wire(*equivocation);
      out.insert(out.end(), eqw.begin(), eqw.end());
    }
    write_atomic(*state_path, out);
  }
};

CheckpointTracker::CheckpointTracker() : impl_(std::make_unique<Impl>()) {}
CheckpointTracker::CheckpointTracker(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
CheckpointTracker::~CheckpointTracker() = default;
CheckpointTracker::CheckpointTracker(CheckpointTracker&&) noexcept = default;
CheckpointTracker& CheckpointTracker::operator=(CheckpointTracker&&) noexcept = default;

CheckpointTracker CheckpointTracker::open_or_create(const std::filesystem::path& state_path,
                                                    NodeId operator_id, Bytes authority_verify_key,
                                                    WitnessQuorum quorum,
                                                    std::uint64_t initial_epoch) {
  need(authority_verify_key.size() == kVerifyKeyLen, "tracker authority key length");
  need(initial_epoch > 0, "tracker initial epoch must be >= 1");

  auto impl = std::make_unique<Impl>();
  impl->state_path = state_path;
  impl->pinned = true;

  if (std::filesystem::exists(state_path)) {
    auto raw = read_bounded(state_path, kMaxStateFileBytes);
    View in = raw;
    std::size_t off = 0;
    expect_magic(in, off, "SLCT1", 5);
    read_array(in, off, impl->operator_id);
    need(eq32(impl->operator_id, operator_id), "tracker operator_id mismatch");
    impl->epoch = read_u64(in, off);
    need(impl->epoch > 0, "corrupt tracker epoch");
    const auto avk_len = read_u32(in, off);
    need(avk_len == kVerifyKeyLen && off + avk_len <= in.size(), "corrupt tracker authority key");
    impl->authority_vk.assign(in.begin() + static_cast<std::ptrdiff_t>(off),
                              in.begin() + static_cast<std::ptrdiff_t>(off + avk_len));
    off += avk_len;
    const auto thresh = read_u32(in, off);
    const auto wcount = read_u32(in, off);
    need(wcount > 0 && wcount <= kMaxWitnessCount, "corrupt tracker witness count");
    std::vector<WitnessKey> wks;
    wks.reserve(wcount);
    for (std::uint32_t i = 0; i < wcount; ++i) {
      WitnessKey wk{};
      read_array(in, off, wk.id);
      need(off + kVerifyKeyLen <= in.size(), "corrupt tracker witness vk");
      wk.verify_key.assign(in.begin() + static_cast<std::ptrdiff_t>(off),
                           in.begin() + static_cast<std::ptrdiff_t>(off + kVerifyKeyLen));
      off += kVerifyKeyLen;
      wks.push_back(std::move(wk));
    }
    impl->quorum = WitnessQuorum(std::move(wks), thresh);

    const Byte has_latest = read_u8(in, off);
    need(has_latest == 0 || has_latest == 1, "corrupt tracker latest flag");
    if (has_latest == 1) {
      need(off + kCheckpointWireLen <= in.size(), "corrupt tracker latest");
      impl->latest = decode_checkpoint_wire(in.subspan(off, kCheckpointWireLen));
      off += kCheckpointWireLen;
    }

    const auto hist_n = read_u32(in, off);
    need(hist_n <= kMaxPersistedHistory, "corrupt tracker history count");
    for (std::uint32_t i = 0; i < hist_n; ++i) {
      need(off + kCheckpointWireLen <= in.size(), "corrupt tracker history");
      auto cp = decode_checkpoint_wire(in.subspan(off, kCheckpointWireLen));
      off += kCheckpointWireLen;
      impl->history[cp.sequence] = std::move(cp);
    }

    const Byte has_eq = read_u8(in, off);
    need(has_eq == 0 || has_eq == 1, "corrupt tracker equivocation flag");
    if (has_eq == 1) {
      need(off + kEquivocationWireLen <= in.size(), "corrupt tracker equivocation");
      impl->equivocation = decode_equivocation_wire(in.subspan(off, kEquivocationWireLen));
      off += kEquivocationWireLen;
    }
    need(off == in.size(), "trailing tracker state bytes");
    return CheckpointTracker{std::move(impl)};
  }

  impl->operator_id = operator_id;
  impl->epoch = initial_epoch;
  impl->authority_vk = std::move(authority_verify_key);
  impl->quorum = std::move(quorum);
  impl->persist();
  return CheckpointTracker{std::move(impl)};
}

bool CheckpointTracker::accept(const DirectoryCheckpoint& cp,
                               const std::vector<WitnessEndorsement>& endorsements,
                               const WitnessQuorum& quorum, View authority_verify_key,
                               std::uint64_t now) {
  if (impl_->equivocation.has_value()) {
    return false;
  }
  if (impl_->pinned) {
    if (!eq32(cp.operator_id, impl_->operator_id) || cp.epoch != impl_->epoch) {
      return false;
    }
    if (authority_verify_key.size() != impl_->authority_vk.size() ||
        CRYPTO_memcmp(authority_verify_key.data(), impl_->authority_vk.data(), kVerifyKeyLen) !=
            0) {
      return false;
    }
    if (!impl_->quorum.has_value() || !eq32(quorum.digest(), impl_->quorum->digest())) {
      return false;
    }
  }

  // First check whether `cp` itself proves authority equivocation against our stored checkpoints
  // (even if witness quorum failed, an authority-signed conflicting checkpoint is proof!).
  for (const auto& [seq, prev] : impl_->history) {
    (void)seq;
    if (eq32(prev.authority_key_id, cp.authority_key_id) &&
        WitnessQuorum::detect_equivocation(prev, cp, authority_verify_key)) {
      impl_->equivocation = EquivocationEvidence{prev, cp};
      impl_->persist();
      return false;
    }
  }

  if (!quorum.verify_checkpoint(cp, endorsements, authority_verify_key, now)) {
    return false;
  }

  if (impl_->latest.has_value()) {
    const auto& latest = *impl_->latest;
    if (!eq32(cp.operator_id, latest.operator_id)) {
      return false;
    }
    if (cp.sequence < latest.sequence) {
      return false;  // stale/replayed checkpoint refused
    }
    if (cp.sequence == latest.sequence) {
      if (eq32(checkpoint_digest(cp), checkpoint_digest(latest))) {
        return true;  // idempotent identical checkpoint
      }
      if (eq32(latest.authority_key_id, cp.authority_key_id)) {
        impl_->equivocation = EquivocationEvidence{latest, cp};
        impl_->persist();
      }
      return false;
    }
    if (cp.sequence != latest.sequence + 1) {
      return false;  // unverified sequence gap; use accept_chain for multi-step catch-up
    }
    if (!eq32(cp.prev_checkpoint_digest, checkpoint_digest(latest)) ||
        cp.issued_at < latest.issued_at) {
      if (eq32(latest.authority_key_id, cp.authority_key_id)) {
        impl_->equivocation = EquivocationEvidence{latest, cp};
        impl_->persist();
      }
      return false;
    }
  } else {
    if (cp.sequence == 1 && !is_zero32(cp.prev_checkpoint_digest)) {
      return false;
    }
  }

  impl_->latest = cp;
  impl_->history[cp.sequence] = cp;
  trim_history(impl_->history);
  impl_->persist();
  return true;
}

bool CheckpointTracker::accept(const DirectoryCheckpoint& cp,
                               const std::vector<WitnessEndorsement>& endorsements,
                               std::uint64_t now) {
  if (!impl_->pinned || !impl_->quorum.has_value()) {
    return false;
  }
  return accept(cp, endorsements, *impl_->quorum, impl_->authority_vk, now);
}

bool CheckpointTracker::accept_chain(const std::vector<SignedCheckpoint>& chain,
                                     const WitnessQuorum& quorum, View authority_verify_key,
                                     std::uint64_t now) {
  if (chain.empty() || impl_->equivocation.has_value()) {
    return false;
  }
  // Snapshot state so partial invalid chains never leave half-applied state (except equivocation).
  const auto saved_latest = impl_->latest;
  const auto saved_history = impl_->history;
  const auto saved_path = impl_->state_path;
  impl_->state_path.reset();  // defer fsync until entire chain succeeds (or equivocation fires)

  bool ok = true;
  for (const auto& item : chain) {
    if (!accept(item.checkpoint, item.endorsements, quorum, authority_verify_key, now)) {
      ok = false;
      break;
    }
  }
  impl_->state_path = saved_path;
  if (!ok) {
    if (impl_->equivocation.has_value()) {
      impl_->latest = saved_latest;
      impl_->history = saved_history;
      impl_->persist();  // persist equivocation proof!
    } else {
      impl_->latest = saved_latest;
      impl_->history = saved_history;
    }
    return false;
  }
  impl_->persist();
  return true;
}

bool CheckpointTracker::accept_chain(const std::vector<SignedCheckpoint>& chain, std::uint64_t now) {
  if (!impl_->pinned || !impl_->quorum.has_value()) {
    return false;
  }
  return accept_chain(chain, *impl_->quorum, impl_->authority_vk, now);
}

std::optional<EquivocationEvidence> CheckpointTracker::compare_checkpoint(
    const DirectoryCheckpoint& other, View authority_verify_key) {
  if (impl_->equivocation.has_value()) {
    return impl_->equivocation;
  }
  for (const auto& [seq, local] : impl_->history) {
    (void)seq;
    if (eq32(local.authority_key_id, other.authority_key_id) &&
        WitnessQuorum::detect_equivocation(local, other, authority_verify_key)) {
      impl_->equivocation = EquivocationEvidence{local, other};
      impl_->persist();
      return impl_->equivocation;
    }
  }
  return std::nullopt;
}

std::optional<EquivocationEvidence> CheckpointTracker::compare_checkpoint(
    const DirectoryCheckpoint& other) {
  if (!impl_->pinned) {
    return std::nullopt;
  }
  return compare_checkpoint(other, impl_->authority_vk);
}

bool CheckpointTracker::apply_trust_transition(const TrustTransition& tr,
                                               const WitnessQuorum& new_quorum,
                                               std::uint64_t now) {
  if (!impl_->pinned || !impl_->quorum.has_value() || impl_->equivocation.has_value()) {
    return false;
  }
  if (!eq32(new_quorum.digest(), tr.new_witness_set_digest)) {
    return false;
  }
  const std::uint64_t expected_seq = impl_->latest ? impl_->latest->sequence : 0;
  const Digest expected_anchor = impl_->latest ? checkpoint_digest(*impl_->latest) : Digest{};
  if (!impl_->quorum->verify_trust_transition(tr, impl_->authority_vk, impl_->operator_id,
                                              impl_->epoch, expected_seq, expected_anchor, now)) {
    return false;
  }
  impl_->epoch = tr.to_epoch;
  impl_->authority_vk = tr.new_authority_verify_key;
  impl_->quorum = new_quorum;
  impl_->persist();
  return true;
}

std::optional<DirectoryCheckpoint> CheckpointTracker::latest() const { return impl_->latest; }
std::uint64_t CheckpointTracker::epoch() const noexcept { return impl_->epoch; }
std::optional<Bytes> CheckpointTracker::pinned_authority_verify_key() const {
  if (!impl_->pinned) return std::nullopt;
  return impl_->authority_vk;
}
std::optional<WitnessQuorum> CheckpointTracker::pinned_quorum() const { return impl_->quorum; }
bool CheckpointTracker::equivocation_detected() const noexcept {
  return impl_->equivocation.has_value();
}
std::optional<EquivocationEvidence> CheckpointTracker::equivocation() const {
  return impl_->equivocation;
}

// ---------------------------------------------------------------------------
// Atomic Durable Directory
// ---------------------------------------------------------------------------

namespace {
struct DirectoryState {
  NodeId operator_id{};
  Bytes authority_vk;
  std::uint64_t epoch = 1;
  std::uint64_t checkpoint_seq = 0;
  std::uint64_t last_checkpoint_issued_at = 0;
  Digest last_checkpoint_digest{};
  Digest witness_set_digest{};
  std::optional<DirectoryCheckpoint> latest_cp;
  std::map<std::string, NodeDescriptor> nodes;
  std::set<std::string> revoked;

  Digest compute_state_digest() const {
    std::vector<std::pair<std::string, Digest>> active;
    for (const auto& [k, d] : nodes) {
      if (!revoked.contains(k)) {
        active.emplace_back(k, descriptor_digest(d));
      }
    }
    // std::map is already canonically sorted by hex(id).
    Bytes buf;
    const char tag[] = "sealed.v2.network.state.v2";
    append_bytes(buf, tag, sizeof(tag) - 1);
    append_u64(buf, epoch);
    append_u32(buf, static_cast<std::uint32_t>(active.size()));
    for (const auto& [k, dig] : active) {
      buf.insert(buf.end(), k.begin(), k.end());
      buf.insert(buf.end(), dig.begin(), dig.end());
    }
    append_u32(buf, static_cast<std::uint32_t>(revoked.size()));
    for (const auto& k : revoked) {
      buf.insert(buf.end(), k.begin(), k.end());
    }
    return crypto::sha256(buf);
  }

  Bytes encode_state() const {
    Bytes out;
    append_bytes(out, "SLDR2", 5);
    out.insert(out.end(), operator_id.begin(), operator_id.end());
    append_u64(out, epoch);
    append_u64(out, checkpoint_seq);
    append_u64(out, last_checkpoint_issued_at);
    out.insert(out.end(), last_checkpoint_digest.begin(), last_checkpoint_digest.end());
    out.insert(out.end(), witness_set_digest.begin(), witness_set_digest.end());

    out.push_back(latest_cp.has_value() ? 1 : 0);
    if (latest_cp.has_value()) {
      auto cpw = encode_checkpoint_wire(*latest_cp);
      out.insert(out.end(), cpw.begin(), cpw.end());
    }

    append_u32(out, static_cast<std::uint32_t>(nodes.size()));
    for (const auto& [k, desc] : nodes) {
      (void)k;
      auto dw = encode_descriptor_wire(desc);
      append_u32(out, static_cast<std::uint32_t>(dw.size()));
      out.insert(out.end(), dw.begin(), dw.end());
    }

    append_u32(out, static_cast<std::uint32_t>(revoked.size()));
    for (const auto& k : revoked) {
      need(k.size() == 64, "revoked hex id size");
      append_bytes(out, k.data(), 64);
    }

    return out;
  }
};

void load_state(DirectoryState& state, const std::filesystem::path& root) {
  const auto raw = read_bounded(root / "directory.state", kMaxStateFileBytes);
  View in = raw;
  std::size_t off = 0;
  expect_magic(in, off, "SLDR2", 5);
  NodeId state_op{};
  read_array(in, off, state_op);
  need(eq32(state_op, state.operator_id), "directory state operator mismatch");
  state.epoch = read_u64(in, off);
  need(state.epoch > 0, "corrupt directory epoch");
  state.checkpoint_seq = read_u64(in, off);
  state.last_checkpoint_issued_at = read_u64(in, off);
  read_array(in, off, state.last_checkpoint_digest);
  read_array(in, off, state.witness_set_digest);

  const Byte has_latest = read_u8(in, off);
  need(has_latest == 0 || has_latest == 1, "corrupt directory latest flag");
  if (has_latest == 1) {
    need(off + kCheckpointWireLen <= in.size(), "corrupt directory latest checkpoint");
    auto cp = decode_checkpoint_wire(in.subspan(off, kCheckpointWireLen));
    off += kCheckpointWireLen;
    need(cp.sequence == state.checkpoint_seq &&
             eq32(checkpoint_digest(cp), state.last_checkpoint_digest),
         "corrupt directory checkpoint digest mismatch");
    state.latest_cp = std::move(cp);
  }

  const auto node_count = read_u32(in, off);
  for (std::uint32_t i = 0; i < node_count; ++i) {
    const auto dlen = read_u32(in, off);
    need(dlen <= kMaxDescriptorFileBytes && off + dlen <= in.size(),
         "corrupt directory descriptor bounds");
    auto desc = decode_descriptor_wire(in.subspan(off, dlen));
    off += dlen;
    need(verify_descriptor_offline(desc, state.authority_vk, state.operator_id),
         "unauthenticated or tampered stored descriptor");
    auto id = hex(desc.id);
    need(state.nodes.empty() || state.nodes.rbegin()->first < id,
         "noncanonical directory node order");
    state.nodes.emplace(std::move(id), std::move(desc));
  }

  const auto rev_count = read_u32(in, off);
  for (std::uint32_t i = 0; i < rev_count; ++i) {
    need(off + 64 <= in.size(), "corrupt directory revoked entry");
    std::string k(reinterpret_cast<const char*>(in.data() + off), 64);
    off += 64;
    need(k.find_first_not_of("0123456789abcdef") == std::string::npos &&
             (state.revoked.empty() || *state.revoked.rbegin() < k) && !state.nodes.contains(k),
         "noncanonical directory revocation");
    state.revoked.insert(std::move(k));
  }
  need(off == in.size(), "trailing directory state bytes");
}

Digest authenticated_anchor(const DirectoryState& state) {
  need(state.latest_cp.has_value(), "unsigned directory");
  const auto& cp = *state.latest_cp;
  const auto digest = checkpoint_digest(cp);
  need(eq32(state.last_checkpoint_digest, digest) && eq32(cp.operator_id, state.operator_id) &&
           cp.epoch == state.epoch && cp.sequence == state.checkpoint_seq &&
           cp.issued_at == state.last_checkpoint_issued_at &&
           !is_zero32(cp.witness_set_digest) && eq32(cp.witness_set_digest, state.witness_set_digest) &&
           verify_checkpoint_authority(cp, state.authority_vk),
       "unauthenticated directory checkpoint");
  return digest;
}

void check_snapshot(const DirectoryState& state, const Digest& pin, std::uint64_t now) {
  need(eq32(pin, authenticated_anchor(state)) && current_checkpoint(*state.latest_cp, now) &&
           eq32(state.latest_cp->state_digest, state.compute_state_digest()),
       "unverified or stale directory snapshot");
}
}  // namespace

DirectorySnapshot DirectorySnapshot::open(const std::filesystem::path& root,
                                          const NodeId& expected_operator,
                                          const Digest& expected_checkpoint, std::uint64_t now) {
  need(std::filesystem::is_directory(std::filesystem::symlink_status(root)),
       "expected a public snapshot directory");
  for (const auto& entry : std::filesystem::directory_iterator(root)) {
    const auto name = entry.path().filename();
    need(name == "authority.pub" || name == "directory.state", "unexpected snapshot file");
  }
  DirectoryState state;
  state.operator_id = expected_operator;
  state.authority_vk = read_bounded(root / "authority.pub", kVerifyKeyLen);
  need(state.authority_vk.size() == kVerifyKeyLen, "invalid verification key length");
  load_state(state, root);
  check_snapshot(state, expected_checkpoint, now);
  DirectorySnapshot result;
  result.checkpoint_ = *state.latest_cp;
  result.authority_vk_ = std::move(state.authority_vk);
  result.descriptors_.reserve(state.nodes.size());
  for (auto& [id, desc] : state.nodes) result.descriptors_.push_back(std::move(desc));
  return result;
}

bool DirectorySnapshot::current(std::uint64_t now) const noexcept {
  return authority_vk_.size() == kVerifyKeyLen && current_checkpoint(checkpoint_, now);
}

struct Directory::Impl : DirectoryState {
  std::filesystem::path root;
  crypto::SigningKey authority_key;
  std::uint64_t now = 0;
  AdmissionPolicy policy{};

  explicit Impl(crypto::SigningKey ak) : authority_key(std::move(ak)) {}

  std::filesystem::path pending_key_path() const { return root / "authority.pending.key"; }
  void persist_state() const { write_atomic(root / "directory.state", encode_state()); }
};

Digest Directory::authenticated_predecessor() const { return authenticated_anchor(*impl_); }

Digest Directory::export_snapshot(const std::filesystem::path& destination) const {
  check_snapshot(*impl_, impl_->last_checkpoint_digest, impl_->now);
  auto bytes = impl_->encode_state();
  need(bytes.size() <= kMaxStateFileBytes, "directory snapshot exceeds limit");
  need(std::filesystem::create_directory(destination), "snapshot destination exists");
  write_atomic(destination / "authority.pub", impl_->authority_vk);
  write_atomic(destination / "directory.state", bytes);
  return impl_->last_checkpoint_digest;
}

Directory::Directory(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Directory::~Directory() = default;
Directory::Directory(Directory&&) noexcept = default;
Directory& Directory::operator=(Directory&&) noexcept = default;

Directory Directory::create(const std::filesystem::path& root, NodeId operator_id,
                            Digest witness_set_digest) {
  need(std::filesystem::create_directories(root), "directory exists");
  write_atomic(root / "operator.id", View{operator_id.data(), operator_id.size()});

  auto auth_key = crypto::SigningKey::generate();
  auto seed = auth_key.export_seed();
  write_atomic(root / "authority.key", seed.view(), /*secret_mode=*/true);
  auto vk = auth_key.export_public();
  write_atomic(root / "authority.pub", vk);

  auto impl = std::make_unique<Impl>(std::move(auth_key));
  impl->root = root;
  impl->operator_id = operator_id;
  impl->authority_vk = std::move(vk);
  impl->witness_set_digest = witness_set_digest;
  impl->persist_state();
  return Directory{std::move(impl)};
}

Directory Directory::open(const std::filesystem::path& root, NodeId operator_id) {
  need(std::filesystem::exists(root / "operator.id"), "directory missing");
  auto stored = read_bounded(root / "operator.id", 64);
  need(stored.size() == 32 && CRYPTO_memcmp(stored.data(), operator_id.data(), 32) == 0,
       "operator mismatch");
  auto seed = read_bounded(root / "authority.key", 64);
  auto auth_key = crypto::SigningKey::import_seed(seed);
  OPENSSL_cleanse(seed.data(), seed.size());
  auto vk = auth_key.export_public();
  auto stored_vk = read_bounded(root / "authority.pub", 4096);
  need(stored_vk.size() == vk.size() && CRYPTO_memcmp(stored_vk.data(), vk.data(), vk.size()) == 0,
       "authority verify key mismatch");

  auto impl = std::make_unique<Impl>(std::move(auth_key));
  impl->root = root;
  impl->operator_id = operator_id;
  impl->authority_vk = std::move(vk);

  load_state(*impl, root);
  return Directory{std::move(impl)};
}

const NodeId& Directory::operator_id() const noexcept { return impl_->operator_id; }
Bytes Directory::authority_verify_key() const { return impl_->authority_vk; }
Digest Directory::authority_key_id() const { return crypto::sha256(impl_->authority_vk); }
std::uint64_t Directory::epoch() const noexcept { return impl_->epoch; }
const Digest& Directory::witness_set_digest() const noexcept { return impl_->witness_set_digest; }
void Directory::set_witness_set_digest(const Digest& digest) {
  need(impl_->checkpoint_seq == 0,
       "cannot mutate witness_set_digest directly after checkpoints exist; use trust transition");
  need(!is_zero32(digest), "witness_set_digest must be non-zero");
  impl_->witness_set_digest = digest;
  impl_->persist_state();
}
void Directory::set_clock(std::uint64_t now) noexcept { impl_->now = now; }
const AdmissionPolicy& Directory::admission() const noexcept { return impl_->policy; }

NodeDescriptor Directory::provision(crypto::SigningKey& node_key, std::uint8_t roles,
                                    std::uint64_t ttl, Limits limits) {
  need(roles != 0 && (roles & ~kValidRolesMask) == 0 && ttl > 0, "provision params");
  need(!impl_->policy.permissionless && !impl_->policy.allow_anonymous, "admission policy");
  NodeDescriptor desc{};
  desc.verify_key = node_key.export_public();
  need(desc.verify_key.size() == kVerifyKeyLen &&
           CRYPTO_memcmp(desc.verify_key.data(), impl_->authority_vk.data(), kVerifyKeyLen) != 0,
       "node key must be distinct from authority key");
  desc.id = crypto::sha256(desc.verify_key);
  desc.operator_id = impl_->operator_id;
  desc.network_profile = kControlledDevProfile;
  const auto key_hex = hex(desc.id);
  auto it = impl_->nodes.find(key_hex);
  desc.revision = (it != impl_->nodes.end()) ? (it->second.revision + 1) : 1;
  desc.roles = roles;
  desc.not_before = impl_->now;
  need(impl_->now <= UINT64_MAX - ttl, "ttl");
  desc.not_after = impl_->now + ttl;
  desc.limits = limits;

  const auto body = encode_descriptor_body(desc);
  desc.node_signature = node_key.sign(body, kNodePopContext);
  const auto auth_msg = authority_signing_input(desc);
  desc.authority_signature = impl_->authority_key.sign(auth_msg, kAuthorityContext);

  impl_->nodes[key_hex] = desc;
  impl_->revoked.erase(key_hex);
  impl_->persist_state();
  return desc;
}

void Directory::publish_authorized(const NodeDescriptor& desc) {
  if (!verify_descriptor_offline(desc, impl_->authority_vk, impl_->operator_id)) {
    throw Denied("descriptor failed independent authority verification");
  }
  const auto key_hex = hex(desc.id);
  if (impl_->revoked.contains(key_hex)) {
    throw Denied("node is revoked");
  }
  auto it = impl_->nodes.find(key_hex);
  if (it != impl_->nodes.end() && desc.revision <= it->second.revision) {
    throw Denied("stale descriptor revision");
  }
  impl_->nodes[key_hex] = desc;
  impl_->persist_state();
}

std::optional<NodeDescriptor> Directory::lookup(const NodeId& id) const {
  const auto k = hex(id);
  if (impl_->revoked.contains(k)) {
    return std::nullopt;
  }
  auto it = impl_->nodes.find(k);
  if (it == impl_->nodes.end()) {
    return std::nullopt;
  }
  return it->second;
}

void Directory::revoke(const NodeId& id) {
  const auto key = hex(id);
  impl_->revoked.insert(key);
  impl_->nodes.erase(key);
  impl_->persist_state();
}

bool Directory::authorized(const NodeId& id, Role role) const {
  auto desc = lookup(id);
  if (!desc) {
    return false;
  }
  if (impl_->now < desc->not_before || impl_->now >= desc->not_after) {
    return false;
  }
  if (!verify_published(*desc)) {
    return false;
  }
  return has_role(desc->roles, role);
}

std::vector<NodeDescriptor> Directory::list() const {
  std::vector<NodeDescriptor> out;
  for (const auto& [k, desc] : impl_->nodes) {
    if (!impl_->revoked.contains(k)) {
      out.push_back(desc);
    }
  }
  return out;
}

DirectoryCheckpoint Directory::sign_checkpoint(std::uint64_t ttl) {
  need(impl_->checkpoint_seq != UINT64_MAX, "checkpoint sequence exhausted");
  need(ttl > 0 && ttl <= kMaxCheckpointLifetimeSeconds && impl_->now <= UINT64_MAX - ttl,
       "checkpoint ttl");
  need(!is_zero32(impl_->witness_set_digest),
       "witness_set_digest must be pinned before signing checkpoints");
  need(impl_->now >= impl_->last_checkpoint_issued_at,
       "directory clock regression would violate checkpoint monotonicity");

  DirectoryCheckpoint cp{};
  cp.sequence = impl_->checkpoint_seq + 1;
  cp.epoch = impl_->epoch;
  cp.issued_at = impl_->now;
  cp.expires_at = impl_->now + ttl;
  cp.operator_id = impl_->operator_id;
  cp.authority_key_id = crypto::sha256(impl_->authority_vk);
  cp.witness_set_digest = impl_->witness_set_digest;
  cp.prev_checkpoint_digest = (impl_->checkpoint_seq == 0) ? Digest{} : impl_->last_checkpoint_digest;
  cp.state_digest = impl_->compute_state_digest();
  cp.authority_signature = impl_->authority_key.sign(encode_checkpoint_body(cp), kCheckpointContext);

  impl_->checkpoint_seq = cp.sequence;
  impl_->last_checkpoint_issued_at = cp.issued_at;
  impl_->last_checkpoint_digest = checkpoint_digest(cp);
  impl_->latest_cp = cp;
  impl_->persist_state();
  return cp;
}

std::optional<DirectoryCheckpoint> Directory::latest_checkpoint() const { return impl_->latest_cp; }

TrustTransition Directory::prepare_trust_transition(const WitnessQuorum& new_quorum,
                                                    std::uint64_t ttl) {
  need(ttl > 0 && impl_->now <= UINT64_MAX - ttl, "transition ttl");
  auto next_key = crypto::SigningKey::generate();
  auto next_seed = next_key.export_seed();
  auto next_vk = next_key.export_public();
  write_atomic(impl_->pending_key_path(), next_seed.view(), /*secret_mode=*/true);

  TrustTransition tr{};
  tr.from_epoch = impl_->epoch;
  tr.to_epoch = impl_->epoch + 1;
  tr.at_sequence = impl_->checkpoint_seq;
  tr.anchor_checkpoint_digest =
      (impl_->checkpoint_seq == 0) ? Digest{} : impl_->last_checkpoint_digest;
  tr.issued_at = impl_->now;
  tr.expires_at = impl_->now + ttl;
  tr.operator_id = impl_->operator_id;
  tr.new_authority_verify_key = std::move(next_vk);
  tr.new_witness_set_digest = new_quorum.digest();

  const auto body = encode_trust_transition_body(tr);
  tr.prev_authority_signature = impl_->authority_key.sign(body, kTransitionPrevAuthContext);
  tr.new_authority_pop_signature = next_key.sign(body, kTransitionNewPopContext);
  return tr;
}

void Directory::commit_trust_transition(const TrustTransition& tr, const WitnessQuorum& old_quorum,
                                        const WitnessQuorum& new_quorum) {
  if (!eq32(old_quorum.digest(), impl_->witness_set_digest)) {
    throw Denied("old_quorum does not match current directory witness_set_digest");
  }
  if (!eq32(new_quorum.digest(), tr.new_witness_set_digest)) {
    throw Denied("new_quorum does not match transition new_witness_set_digest");
  }
  if (!old_quorum.verify_trust_transition(tr, impl_->authority_vk, impl_->operator_id, impl_->epoch,
                                          impl_->checkpoint_seq, impl_->last_checkpoint_digest,
                                          impl_->now)) {
    throw Denied("trust transition failed outgoing quorum verification");
  }

  auto pending_seed = read_bounded(impl_->pending_key_path(), 64);
  auto next_key = crypto::SigningKey::import_seed(pending_seed);
  auto next_vk = next_key.export_public();
  if (next_vk.size() != tr.new_authority_verify_key.size() ||
      CRYPTO_memcmp(next_vk.data(), tr.new_authority_verify_key.data(), kVerifyKeyLen) != 0) {
    OPENSSL_cleanse(pending_seed.data(), pending_seed.size());
    throw Denied("pending authority key does not match trust transition");
  }

  // Re-authorize existing active descriptors under the new authority key while preserving node PoP.
  std::map<std::string, NodeDescriptor> updated_nodes;
  for (const auto& [k, desc] : impl_->nodes) {
    if (impl_->revoked.contains(k)) continue;
    NodeDescriptor reauth = desc;
    const auto auth_msg = authority_signing_input(reauth);
    reauth.authority_signature = next_key.sign(auth_msg, kAuthorityContext);
    updated_nodes[k] = std::move(reauth);
  }

  write_atomic(impl_->root / "authority.key", pending_seed, /*secret_mode=*/true);
  OPENSSL_cleanse(pending_seed.data(), pending_seed.size());
  write_atomic(impl_->root / "authority.pub", next_vk);

  impl_->authority_key = std::move(next_key);
  impl_->authority_vk = std::move(next_vk);
  impl_->epoch = tr.to_epoch;
  impl_->witness_set_digest = tr.new_witness_set_digest;
  impl_->nodes = std::move(updated_nodes);
  impl_->persist_state();

  std::error_code ec;
  std::filesystem::remove(impl_->pending_key_path(), ec);
}

bool Directory::verify_published(const NodeDescriptor& desc) const {
  if (impl_->revoked.contains(hex(desc.id))) {
    return false;
  }
  return verify_descriptor_offline(desc, impl_->authority_vk, impl_->operator_id);
}

}  // namespace sealed::network
