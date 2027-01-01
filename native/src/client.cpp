#include "sealed/call_signal.hpp"
#include "sealed/client.hpp"
#include "sealed/recovery.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <optional>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__linux__)
#include <linux/fs.h>
#endif

namespace sealed::client {
namespace {

constexpr std::size_t kMaxWrappedBytes = 4096;
constexpr std::size_t kMlDsaVkLen = 1952;
constexpr std::size_t kMlDsaSigLen = 3309;
constexpr std::size_t kMaxLabelBytes = 256;
constexpr std::int64_t kMaxRequestTtlSec = 86400;
constexpr std::int64_t kMaxCredentialTtlSec = 365LL * 86400LL;

constexpr char kReqMagic[5] = {'S', 'L', 'R', 'Q', '1'};
constexpr char kRotReqMagic[5] = {'S', 'L', 'R', 'T', '1'};
constexpr char kCredMagic[5] = {'S', 'L', 'C', 'R', '1'};
constexpr char kRevMagic[5] = {'S', 'L', 'R', 'V', '1'};
constexpr Byte kWireVersion1 = 1;

const View kLinkReqCtx{reinterpret_cast<const Byte*>("sealed.v2.client.device-link-request.v1"), 39};
const View kRotReqOldCtx{reinterpret_cast<const Byte*>("sealed.v2.client.device-rot-old.v1"), 34};
const View kRotReqNewCtx{reinterpret_cast<const Byte*>("sealed.v2.client.device-rot-new.v1"), 34};
const View kCredCtx{reinterpret_cast<const Byte*>("sealed.v2.client.device-credential.v1"), 37};
const View kRevCtx{reinterpret_cast<const Byte*>("sealed.v2.client.device-revocation.v1"), 37};

[[noreturn]] void fail(const char* why) { throw std::runtime_error(why); }
void need(bool ok, const char* why) {
  if (!ok) {
    fail(why);
  }
}

std::int64_t current_unix_s(std::int64_t override_s) {
  if (override_s > 0) return override_s;
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

void put_be16(Bytes& out, std::uint16_t v) {
  out.push_back(static_cast<Byte>((v >> 8) & 0xffU));
  out.push_back(static_cast<Byte>(v & 0xffU));
}

std::uint16_t get_be16(View in, std::size_t off) {
  need(off + 2 <= in.size(), "truncated uint16");
  return static_cast<std::uint16_t>((static_cast<std::uint16_t>(in[off]) << 8) |
                                    static_cast<std::uint16_t>(in[off + 1]));
}

void put_be64(Bytes& out, std::int64_t v) {
  const auto u = static_cast<std::uint64_t>(v);
  for (int i = 7; i >= 0; --i) {
    out.push_back(static_cast<Byte>((u >> (i * 8)) & 0xffU));
  }
}

std::int64_t get_be64(View in, std::size_t off) {
  need(off + 8 <= in.size(), "truncated int64");
  std::uint64_t u = 0;
  for (int i = 0; i < 8; ++i) {
    u = (u << 8) | static_cast<std::uint64_t>(in[off + static_cast<std::size_t>(i)]);
  }
  return static_cast<std::int64_t>(u);
}

std::array<Byte, 32> derive_tagged_id(std::string_view tag, View pubkey) {
  Bytes buf;
  buf.reserve(tag.size() + pubkey.size());
  buf.insert(buf.end(), reinterpret_cast<const Byte*>(tag.data()),
             reinterpret_cast<const Byte*>(tag.data()) + tag.size());
  buf.insert(buf.end(), pubkey.begin(), pubkey.end());
  return crypto::sha256(buf);
}

AccountId account_id_from_root_vk(View root_vk) {
  need(root_vk.size() == kMlDsaVkLen, "invalid root verify key length");
  return derive_tagged_id("sealed.v2.account-root-id.v1:", root_vk);
}

DeviceId device_id_from_device_vk(View device_vk) {
  need(device_vk.size() == kMlDsaVkLen, "invalid device verify key length");
  return derive_tagged_id("sealed.v2.device-id.v1:", device_vk);
}

template <std::size_t N>
std::array<Byte, N> random_id() {
  auto secret = crypto::random_secret(N);
  std::array<Byte, N> out{};
  std::copy_n(secret.view().begin(), N, out.begin());
  return out;
}

std::string random_hex8() {
  auto r = crypto::random_secret(8);
  static constexpr char alphabet[] = "0123456789abcdef";
  std::string out(16, '\0');
  for (std::size_t i = 0; i < 8; ++i) {
    out[2 * i] = alphabet[r.view()[i] >> 4];
    out[2 * i + 1] = alphabet[r.view()[i] & 15];
  }
  return out;
}

void reject_legacy_raw_keys(const std::filesystem::path& root) {
  std::error_code ec;
  need(!std::filesystem::exists(root / "keys" / "active.key", ec) &&
           !std::filesystem::exists(root / "keys" / "history.key", ec),
       "legacy unwrapped development key files refused");
  need(!std::filesystem::exists(root / "account.bin", ec) &&
           !std::filesystem::exists(root / "contacts", ec),
       "legacy plaintext client metadata refused");
}

void require_fresh_output_path(const std::filesystem::path& path) {
  need(!path.empty(), "output path required");
  platform::reject_symlink(path);
  struct stat st{};
  if (::lstat(path.c_str(), &st) == 0 || errno != ENOENT) {
    fail("destination already exists");
  }
}

void write_exclusive_artifact(const std::filesystem::path& path, View bytes) {
  require_fresh_output_path(path);
  if (path.has_parent_path() && !path.parent_path().empty()) {
    platform::ensure_private_dir(path.parent_path());
  }
  platform::write_private_file_atomic(path, bytes);
}

Bytes build_signed_credential(const AccountId& account, const DeviceId& approver_device,
                              const std::array<Byte, 32>& request_id, const DeviceId& device,
                              CredentialPurpose purpose, DeviceRole role,
                              std::int64_t issued_at_s, std::int64_t expires_at_s,
                              const DeviceId& prev_device, View root_vk, View device_vk,
                              crypto::SigningKey& root_sk, crypto::Signature& out_sig) {
  constexpr std::size_t kBodyLen =
      5 + 1 + 32 + 32 + 32 + 32 + 1 + 1 + 8 + 8 + 32 + kMlDsaVkLen + kMlDsaVkLen;
  Bytes wire;
  wire.reserve(kBodyLen + kMlDsaSigLen);
  wire.insert(wire.end(), std::begin(kCredMagic), std::end(kCredMagic));
  wire.push_back(kWireVersion1);
  wire.insert(wire.end(), account.begin(), account.end());
  wire.insert(wire.end(), approver_device.begin(), approver_device.end());
  wire.insert(wire.end(), request_id.begin(), request_id.end());
  wire.insert(wire.end(), device.begin(), device.end());
  wire.push_back(static_cast<Byte>(purpose));
  wire.push_back(static_cast<Byte>(role));
  put_be64(wire, issued_at_s);
  put_be64(wire, expires_at_s);
  wire.insert(wire.end(), prev_device.begin(), prev_device.end());
  wire.insert(wire.end(), root_vk.begin(), root_vk.end());
  wire.insert(wire.end(), device_vk.begin(), device_vk.end());
  need(wire.size() == kBodyLen, "credential body size mismatch");

  out_sig = root_sk.sign(wire, kCredCtx);
  wire.insert(wire.end(), out_sig.begin(), out_sig.end());
  return wire;
}

Bytes build_signed_revocation(const AccountId& account, const DeviceId& revoked_device,
                              std::int64_t revoked_at_s, View root_vk,
                              crypto::SigningKey& root_sk) {
  constexpr std::size_t kBodyLen = 5 + 1 + 32 + 32 + 8 + kMlDsaVkLen;
  Bytes wire;
  wire.reserve(kBodyLen + kMlDsaSigLen);
  wire.insert(wire.end(), std::begin(kRevMagic), std::end(kRevMagic));
  wire.push_back(kWireVersion1);
  wire.insert(wire.end(), account.begin(), account.end());
  wire.insert(wire.end(), revoked_device.begin(), revoked_device.end());
  put_be64(wire, revoked_at_s);
  wire.insert(wire.end(), root_vk.begin(), root_vk.end());
  need(wire.size() == kBodyLen, "revocation body size mismatch");

  auto sig = root_sk.sign(wire, kRevCtx);
  wire.insert(wire.end(), sig.begin(), sig.end());
  return wire;
}

void rename_dir_exclusive(const std::filesystem::path& from, const std::filesystem::path& to) {
  platform::reject_symlink(to);
  struct stat st{};
  if (::lstat(to.c_str(), &st) == 0 || errno != ENOENT) {
    fail("destination already exists");
  }
#if defined(__APPLE__)
  if (::renameatx_np(AT_FDCWD, from.c_str(), AT_FDCWD, to.c_str(), RENAME_EXCL) != 0) {
    fail("exclusive backup publish failed");
  }
#elif defined(__linux__) && !defined(__ANDROID__)
  if (::renameat2(AT_FDCWD, from.c_str(), AT_FDCWD, to.c_str(), RENAME_NOREPLACE) != 0) {
    fail("exclusive backup publish failed");
  }
#else
  if (::rename(from.c_str(), to.c_str()) != 0) {
    fail("backup publish rename failed");
  }
#endif
}

struct StagingCleanup {
  std::filesystem::path dir;
  bool active = true;
  ~StagingCleanup() {
    if (active && !dir.empty()) {
      std::error_code ec;
      std::filesystem::remove_all(dir, ec);
    }
  }
};

}  // namespace

VerifiedDeviceLinkRequest verify_device_link_request(View wire, std::int64_t now_s_override) {
  constexpr std::size_t kMinLen = 5 + 1 + 32 + 32 + 8 + 8 + 2 + kMlDsaVkLen + kMlDsaSigLen;
  need(wire.size() >= kMinLen && wire.size() <= kMinLen + kMaxLabelBytes,
       "invalid device-link request length");
  need(std::memcmp(wire.data(), kReqMagic, 5) == 0 && wire[5] == kWireVersion1,
       "invalid device-link request magic/version");

  VerifiedDeviceLinkRequest out{};
  std::size_t off = 6;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), 32, out.request_id.begin());
  off += 32;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), 32, out.device.begin());
  off += 32;
  out.created_at_s = get_be64(wire, off);
  off += 8;
  out.expires_at_s = get_be64(wire, off);
  off += 8;
  const std::uint16_t label_len = get_be16(wire, off);
  off += 2;
  need(label_len <= kMaxLabelBytes, "device-link request label too long");
  const std::size_t body_len = off + label_len + kMlDsaVkLen;
  need(wire.size() == body_len + kMlDsaSigLen, "device-link request trailing or truncated bytes");

  out.label.assign(reinterpret_cast<const char*>(wire.data() + off), label_len);
  off += label_len;
  out.device_vk.assign(wire.begin() + static_cast<std::ptrdiff_t>(off),
                       wire.begin() + static_cast<std::ptrdiff_t>(off + kMlDsaVkLen));
  off += kMlDsaVkLen;

  const auto bound_dev = device_id_from_device_vk(out.device_vk);
  need(CRYPTO_memcmp(bound_dev.data(), out.device.data(), 32) == 0,
       "device-link request device_id does not match device_vk");
  need(out.created_at_s > 0 && out.expires_at_s > out.created_at_s &&
           (out.expires_at_s - out.created_at_s) <= kMaxRequestTtlSec,
       "device-link request validity window invalid");
  const std::int64_t now_s = current_unix_s(now_s_override);
  need(now_s <= out.expires_at_s, "device-link request expired");

  View body{wire.data(), body_len};
  View pop_sig{wire.data() + body_len, kMlDsaSigLen};
  auto dev_vk = crypto::VerificationKey::import_raw(out.device_vk);
  need(dev_vk.verify(body, kLinkReqCtx, pop_sig),
       "device-link request ML-DSA-65 proof-of-possession failed");
  return out;
}

VerifiedDeviceRotationRequest verify_device_rotation_request(View wire, View enrolled_old_device_vk,
                                                             std::int64_t now_s_override) {
  constexpr std::size_t kBodyLen = 5 + 1 + 32 + 32 + 32 + 32 + 8 + 8 + kMlDsaVkLen;
  constexpr std::size_t kTotalLen = kBodyLen + kMlDsaSigLen + kMlDsaSigLen;
  need(wire.size() == kTotalLen, "invalid device-rotation request length");
  need(std::memcmp(wire.data(), kRotReqMagic, 5) == 0 && wire[5] == kWireVersion1,
       "invalid device-rotation request magic/version");

  VerifiedDeviceRotationRequest out{};
  std::size_t off = 6;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), 32, out.account.begin());
  off += 32;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), 32, out.request_id.begin());
  off += 32;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), 32, out.old_device.begin());
  off += 32;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), 32, out.new_device.begin());
  off += 32;
  out.created_at_s = get_be64(wire, off);
  off += 8;
  out.expires_at_s = get_be64(wire, off);
  off += 8;
  out.new_device_vk.assign(wire.begin() + static_cast<std::ptrdiff_t>(off),
                           wire.begin() + static_cast<std::ptrdiff_t>(off + kMlDsaVkLen));
  off += kMlDsaVkLen;
  need(off == kBodyLen, "rotation request offset mismatch");

  need(out.old_device != out.new_device, "rotation new device equals old device");
  const auto bound_new = device_id_from_device_vk(out.new_device_vk);
  need(CRYPTO_memcmp(bound_new.data(), out.new_device.data(), 32) == 0,
       "rotation request new_device_id mismatch");
  need(out.created_at_s > 0 && out.expires_at_s > out.created_at_s &&
           (out.expires_at_s - out.created_at_s) <= kMaxRequestTtlSec,
       "rotation request validity window invalid");
  const std::int64_t now_s = current_unix_s(now_s_override);
  need(now_s <= out.expires_at_s, "rotation request expired");

  View body{wire.data(), kBodyLen};
  View old_sig{wire.data() + kBodyLen, kMlDsaSigLen};
  View new_sig{wire.data() + kBodyLen + kMlDsaSigLen, kMlDsaSigLen};

  // Verify proof-of-possession of new device key.
  auto new_vk = crypto::VerificationKey::import_raw(out.new_device_vk);
  need(new_vk.verify(body, kRotReqNewCtx, new_sig),
       "rotation request new-device ML-DSA-65 proof-of-possession failed");

  // Verify authenticated continuity signature by the currently enrolled old device key.
  need(enrolled_old_device_vk.size() == kMlDsaVkLen, "enrolled old device vk required");
  const auto bound_old = device_id_from_device_vk(enrolled_old_device_vk);
  need(CRYPTO_memcmp(bound_old.data(), out.old_device.data(), 32) == 0,
       "rotation request old_device_id does not match enrolled old device key");
  auto old_vk = crypto::VerificationKey::import_raw(enrolled_old_device_vk);
  need(old_vk.verify(body, kRotReqOldCtx, old_sig),
       "rotation request old-device continuity signature failed");

  std::copy_n(old_sig.begin(), kMlDsaSigLen, out.old_device_sig.begin());
  out.signable_body.assign(body.begin(), body.end());
  return out;
}

VerifiedDeviceCredential verify_device_credential(View wire, std::int64_t now_s_override,
                                                  std::optional<AccountId> expected_account) {
  constexpr std::size_t kBodyLen =
      5 + 1 + 32 + 32 + 32 + 32 + 1 + 1 + 8 + 8 + 32 + kMlDsaVkLen + kMlDsaVkLen;
  constexpr std::size_t kTotalLen = kBodyLen + kMlDsaSigLen;
  need(wire.size() == kTotalLen, "invalid device credential length");
  need(std::memcmp(wire.data(), kCredMagic, 5) == 0 && wire[5] == kWireVersion1,
       "invalid device credential magic/version");

  VerifiedDeviceCredential out{};
  std::size_t off = 6;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), 32, out.account.begin());
  off += 32;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), 32, out.approver_device.begin());
  off += 32;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), 32, out.request_id.begin());
  off += 32;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), 32, out.device.begin());
  off += 32;
  const Byte purpose_b = wire[off++];
  const Byte role_b = wire[off++];
  need(purpose_b <= 2 && role_b <= 1, "invalid credential purpose or role");
  out.purpose = static_cast<CredentialPurpose>(purpose_b);
  out.role = static_cast<DeviceRole>(role_b);
  out.issued_at_s = get_be64(wire, off);
  off += 8;
  out.expires_at_s = get_be64(wire, off);
  off += 8;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), 32, out.prev_device.begin());
  off += 32;
  out.root_vk.assign(wire.begin() + static_cast<std::ptrdiff_t>(off),
                     wire.begin() + static_cast<std::ptrdiff_t>(off + kMlDsaVkLen));
  off += kMlDsaVkLen;
  out.device_vk.assign(wire.begin() + static_cast<std::ptrdiff_t>(off),
                       wire.begin() + static_cast<std::ptrdiff_t>(off + kMlDsaVkLen));
  off += kMlDsaVkLen;
  need(off == kBodyLen, "credential parse offset mismatch");

  // Bind AccountId -> root_vk and DeviceId -> device_vk, and refuse root_vk == device_vk.
  const auto bound_acct = account_id_from_root_vk(out.root_vk);
  need(CRYPTO_memcmp(bound_acct.data(), out.account.data(), 32) == 0,
       "credential account_id does not match root_vk");
  if (expected_account.has_value()) {
    need(CRYPTO_memcmp(expected_account->data(), out.account.data(), 32) == 0,
         "credential account_id mismatch");
  }
  const auto bound_dev = device_id_from_device_vk(out.device_vk);
  need(CRYPTO_memcmp(bound_dev.data(), out.device.data(), 32) == 0,
       "credential device_id does not match device_vk");
  need(CRYPTO_memcmp(out.root_vk.data(), out.device_vk.data(), kMlDsaVkLen) != 0,
       "device key cannot reuse account root key");

  const DeviceId zero_id{};
  if (out.purpose == CredentialPurpose::device_rotation) {
    need(out.prev_device != zero_id && out.prev_device != out.device,
         "rotation credential missing valid prev_device");
  } else {
    need(out.prev_device == zero_id, "non-rotation credential must have zero prev_device");
  }

  need(out.issued_at_s > 0 && out.expires_at_s > out.issued_at_s &&
           (out.expires_at_s - out.issued_at_s) <= kMaxCredentialTtlSec,
       "credential validity window invalid");
  const std::int64_t now_s = current_unix_s(now_s_override);
  need(now_s <= out.expires_at_s, "device credential expired");

  // Independent account-root ML-DSA-65 signature verification (never accepts self-signed).
  View body{wire.data(), kBodyLen};
  View sig{wire.data() + kBodyLen, kMlDsaSigLen};
  auto root_vk = crypto::VerificationKey::import_raw(out.root_vk);
  need(root_vk.verify(body, kCredCtx, sig), "credential root ML-DSA-65 signature invalid");
  std::copy_n(sig.begin(), kMlDsaSigLen, out.root_signature.begin());
  return out;
}

VerifiedDeviceRevocation verify_device_revocation(View wire,
                                                  std::optional<AccountId> expected_account) {
  constexpr std::size_t kBodyLen = 5 + 1 + 32 + 32 + 8 + kMlDsaVkLen;
  constexpr std::size_t kTotalLen = kBodyLen + kMlDsaSigLen;
  need(wire.size() == kTotalLen, "invalid device revocation length");
  need(std::memcmp(wire.data(), kRevMagic, 5) == 0 && wire[5] == kWireVersion1,
       "invalid device revocation magic/version");

  VerifiedDeviceRevocation out{};
  std::size_t off = 6;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), 32, out.account.begin());
  off += 32;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), 32, out.revoked_device.begin());
  off += 32;
  out.revoked_at_s = get_be64(wire, off);
  off += 8;
  out.root_vk.assign(wire.begin() + static_cast<std::ptrdiff_t>(off),
                     wire.begin() + static_cast<std::ptrdiff_t>(off + kMlDsaVkLen));
  off += kMlDsaVkLen;
  need(off == kBodyLen, "revocation offset mismatch");

  const auto bound_acct = account_id_from_root_vk(out.root_vk);
  need(CRYPTO_memcmp(bound_acct.data(), out.account.data(), 32) == 0,
       "revocation account_id does not match root_vk");
  if (expected_account.has_value()) {
    need(CRYPTO_memcmp(expected_account->data(), out.account.data(), 32) == 0,
         "revocation account_id mismatch");
  }
  need(out.revoked_at_s > 0, "invalid revocation timestamp");

  View body{wire.data(), kBodyLen};
  View sig{wire.data() + kBodyLen, kMlDsaSigLen};
  auto root_vk = crypto::VerificationKey::import_raw(out.root_vk);
  need(root_vk.verify(body, kRevCtx, sig), "revocation root ML-DSA-65 signature invalid");
  std::copy_n(sig.begin(), kMlDsaSigLen, out.root_signature.begin());
  return out;
}

struct Core::Impl {
  std::filesystem::path root;
  platform::Session session;
  mutable std::optional<storage::Vault> vault;

  std::filesystem::path wrapped_path() const { return root / "keys" / "wrapped.bin"; }

  void require_unlocked() const {
    if (!vault.has_value() || !session.unlocked()) {
      throw platform::LockedError("client locked");
    }
  }

  void require_activated() const {
    require_unlocked();
    need(vault->account_meta().has_value(), "device is pending link approval; complete_device_link required");
  }
};

Core::Core(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Core::~Core() = default;
Core::Core(Core&&) noexcept = default;
Core& Core::operator=(Core&&) noexcept = default;

Core Core::create_with_passphrase(const std::filesystem::path& root, View passphrase,
                                  std::string_view label) {
  need(!root.empty(), "client root required");
  need(!passphrase.empty(), "passphrase required");
  need(label.size() <= kMaxLabelBytes, "label too long");
  platform::reject_symlink(root);
  if (root.has_parent_path() && !root.parent_path().empty()) {
    platform::ensure_private_dir(root.parent_path());
  }
  platform::create_exclusive_private_dir(root);
  StagingCleanup rollback{root, true};

  platform::create_exclusive_private_dir(root / "keys");
  auto active = crypto::random_secret(32);
  auto history = crypto::random_secret(32);
  auto wrapped = platform::wrap_with_passphrase(passphrase, active.view(), history.view());
  platform::write_private_file_atomic(root / "keys" / "wrapped.bin", wrapped.blob);
  platform::write_private_file_atomic(
      root / "keys" / "protection.txt",
      View{reinterpret_cast<const Byte*>("passphrase-wrap-v2"), 18});

  auto vault = storage::Vault::create(root / "vault", active.view(), history.view());
  auto root_sk = crypto::SigningKey::generate();
  auto root_seed = root_sk.export_seed();
  auto root_vk = root_sk.export_public();
  auto dev_sk = crypto::SigningKey::generate();
  auto dev_seed = dev_sk.export_seed();
  auto dev_vk = dev_sk.export_public();

  storage::AccountMeta meta{};
  meta.account_id = account_id_from_root_vk(root_vk);
  meta.device_id = device_id_from_device_vk(dev_vk);
  meta.label = std::string(label);
  vault.init_account_meta(meta);
  vault.store_identity_keys(root_seed.view(), root_vk, dev_seed.view(), dev_vk);

  const std::int64_t now_s = current_unix_s(0);
  const std::int64_t exp_s = now_s + 365LL * 86400LL;
  const DeviceId zero_id{};
  const auto genesis_req = random_id<32>();
  crypto::Signature cred_sig{};
  auto cred_wire = build_signed_credential(meta.account_id, meta.device_id, genesis_req,
                                           meta.device_id, CredentialPurpose::primary_genesis,
                                           DeviceRole::primary_root, now_s, exp_s, zero_id,
                                           root_vk, dev_vk, root_sk, cred_sig);
  storage::DeviceRecord self_dev{};
  self_dev.device_id = meta.device_id;
  self_dev.verify_key = dev_vk;
  self_dev.label = meta.label;
  self_dev.role = static_cast<std::uint8_t>(DeviceRole::primary_root);
  self_dev.status = static_cast<std::uint8_t>(DeviceStatus::active);
  self_dev.issued_at_s = now_s;
  self_dev.revoked_at_s = 0;
  self_dev.cert_sig.assign(cred_sig.begin(), cred_sig.end());
  vault.upsert_device(self_dev);

  storage::DeviceCredentialRecord cred_rec{};
  cred_rec.device_id = meta.device_id;
  cred_rec.prev_device_id = zero_id;
  cred_rec.purpose = static_cast<std::uint8_t>(CredentialPurpose::primary_genesis);
  cred_rec.expires_at_s = exp_s;
  cred_rec.credential_blob = std::move(cred_wire);
  vault.store_device_credential(cred_rec);

  platform::fsync_dir(root);

  auto impl = std::make_unique<Impl>();
  impl->root = root;
  impl->session.unlock(std::move(active), std::move(history));
  impl->vault = std::move(vault);
  rollback.active = false;
  return Core{std::move(impl)};
}

Core Core::create_pending_device_with_passphrase(const std::filesystem::path& root, View passphrase,
                                                 const std::filesystem::path& request_out_path,
                                                 std::string_view label, std::int64_t ttl_seconds,
                                                 std::int64_t now_s_override) {
  need(!root.empty(), "client root required");
  need(!passphrase.empty(), "passphrase required");
  need(label.size() <= kMaxLabelBytes, "label too long");
  need(ttl_seconds >= 1 && ttl_seconds <= kMaxRequestTtlSec, "request TTL out of bounds");
  require_fresh_output_path(request_out_path);
  platform::reject_symlink(root);
  if (root.has_parent_path() && !root.parent_path().empty()) {
    platform::ensure_private_dir(root.parent_path());
  }
  platform::create_exclusive_private_dir(root);
  StagingCleanup rollback{root, true};

  platform::create_exclusive_private_dir(root / "keys");
  auto active = crypto::random_secret(32);
  auto history = crypto::random_secret(32);
  auto wrapped = platform::wrap_with_passphrase(passphrase, active.view(), history.view());
  platform::write_private_file_atomic(root / "keys" / "wrapped.bin", wrapped.blob);
  platform::write_private_file_atomic(
      root / "keys" / "protection.txt",
      View{reinterpret_cast<const Byte*>("passphrase-wrap-v2"), 18});

  auto vault = storage::Vault::create(root / "vault", active.view(), history.view());

  // New device generates independent ML-DSA-65 keypair locally BEFORE root approval.
  auto dev_sk = crypto::SigningKey::generate();
  auto dev_seed = dev_sk.export_seed();
  auto dev_vk = dev_sk.export_public();
  const auto dev_id = device_id_from_device_vk(dev_vk);
  const auto req_id = random_id<32>();
  const std::int64_t now_s = current_unix_s(now_s_override);
  const std::int64_t exp_s = now_s + ttl_seconds;

  storage::PendingLinkRecord pend{};
  pend.request_id = req_id;
  pend.device_id = dev_id;
  std::copy_n(dev_seed.view().begin(), 32, pend.device_seed.writable().begin());
  pend.device_vk = dev_vk;
  pend.label = std::string(label);
  pend.created_at_s = now_s;
  pend.expires_at_s = exp_s;
  vault.store_pending_link(pend);

  // Build PoP-signed SLRQ1 wire request.
  Bytes wire;
  wire.reserve(5 + 1 + 32 + 32 + 8 + 8 + 2 + label.size() + kMlDsaVkLen + kMlDsaSigLen);
  wire.insert(wire.end(), std::begin(kReqMagic), std::end(kReqMagic));
  wire.push_back(kWireVersion1);
  wire.insert(wire.end(), req_id.begin(), req_id.end());
  wire.insert(wire.end(), dev_id.begin(), dev_id.end());
  put_be64(wire, now_s);
  put_be64(wire, exp_s);
  put_be16(wire, static_cast<std::uint16_t>(label.size()));
  wire.insert(wire.end(), reinterpret_cast<const Byte*>(label.data()),
              reinterpret_cast<const Byte*>(label.data()) + label.size());
  wire.insert(wire.end(), dev_vk.begin(), dev_vk.end());

  auto pop_sig = dev_sk.sign(wire, kLinkReqCtx);
  wire.insert(wire.end(), pop_sig.begin(), pop_sig.end());

  write_exclusive_artifact(request_out_path, wire);
  platform::fsync_dir(root);

  auto impl = std::make_unique<Impl>();
  impl->root = root;
  impl->session.unlock(std::move(active), std::move(history));
  impl->vault = std::move(vault);
  rollback.active = false;
  return Core{std::move(impl)};
}

Core Core::open_with_passphrase(const std::filesystem::path& root, View passphrase) {
  need(!root.empty(), "client root required");
  platform::reject_symlink(root);
  platform::reject_symlink(root / "keys");
  platform::reject_symlink(root / "vault");
  reject_legacy_raw_keys(root);

  auto marker = platform::read_private_file_bounded(root / "keys" / "protection.txt", 64);
  need(std::string(marker.begin(), marker.end()) == "passphrase-wrap-v2",
       "unsupported or legacy key protection marker");
  auto blob = platform::read_private_file_bounded(root / "keys" / "wrapped.bin", kMaxWrappedBytes);
  platform::WrappedKeys wrapped;
  wrapped.kind = platform::ProtectorKind::passphrase_wrap;
  wrapped.blob = std::move(blob);

  crypto::Secret active(32);
  crypto::Secret history(32);
  platform::unwrap_with_passphrase(passphrase, wrapped, active, history);
  auto vault = storage::Vault::reopen(root / "vault", active.view(), history.view());
  need(vault.account_meta().has_value() || vault.pending_link().has_value(),
       "encrypted account metadata missing");

  auto impl = std::make_unique<Impl>();
  impl->root = root;
  impl->session.unlock(std::move(active), std::move(history));
  impl->vault = std::move(vault);
  return Core{std::move(impl)};
}

std::string Core::protection_marker(const std::filesystem::path& root) {
  const auto path = root / "keys" / "protection.txt";
  if (!std::filesystem::exists(path)) {
    return {};
  }
  platform::reject_symlink(root);
  platform::reject_symlink(root / "keys");
  auto marker = platform::read_private_file_bounded(path, 64);
  return std::string(marker.begin(), marker.end());
}

#if defined(__APPLE__) && defined(SEALED_HAVE_KEYCHAIN)
namespace {
std::string keychain_account_name(const std::filesystem::path& root) {
  return root.lexically_normal().string();
}
}  // namespace

Core Core::create_with_keychain(const std::filesystem::path& root, std::string_view label,
                                std::string_view keychain_service) {
  need(!root.empty(), "client root required");
  need(label.size() <= kMaxLabelBytes, "label too long");
  need(!keychain_service.empty(), "keychain service required");
  platform::reject_symlink(root);
  if (root.has_parent_path() && !root.parent_path().empty()) {
    platform::ensure_private_dir(root.parent_path());
  }
  platform::create_exclusive_private_dir(root);
  StagingCleanup rollback{root, true};

  platform::create_exclusive_private_dir(root / "keys");
  auto active = crypto::random_secret(32);
  auto history = crypto::random_secret(32);
  auto wrapped =
      platform::wrap_with_keychain(keychain_service, keychain_account_name(root), active.view(),
                                   history.view());
  platform::write_private_file_atomic(root / "keys" / "wrapped.bin", wrapped.blob);
  platform::write_private_file_atomic(
      root / "keys" / "protection.txt",
      View{reinterpret_cast<const Byte*>("keychain-wrap-v2"), 16});

  auto vault = storage::Vault::create(root / "vault", active.view(), history.view());
  auto root_sk = crypto::SigningKey::generate();
  auto root_seed = root_sk.export_seed();
  auto root_vk = root_sk.export_public();
  auto dev_sk = crypto::SigningKey::generate();
  auto dev_seed = dev_sk.export_seed();
  auto dev_vk = dev_sk.export_public();

  storage::AccountMeta meta{};
  meta.account_id = account_id_from_root_vk(root_vk);
  meta.device_id = device_id_from_device_vk(dev_vk);
  meta.label = std::string(label);
  vault.init_account_meta(meta);
  vault.store_identity_keys(root_seed.view(), root_vk, dev_seed.view(), dev_vk);

  const std::int64_t now_s = current_unix_s(0);
  const std::int64_t exp_s = now_s + 365LL * 86400LL;
  const DeviceId zero_id{};
  const auto genesis_req = random_id<32>();
  crypto::Signature cred_sig{};
  auto cred_wire = build_signed_credential(meta.account_id, meta.device_id, genesis_req,
                                           meta.device_id, CredentialPurpose::primary_genesis,
                                           DeviceRole::primary_root, now_s, exp_s, zero_id,
                                           root_vk, dev_vk, root_sk, cred_sig);
  storage::DeviceRecord self_dev{};
  self_dev.device_id = meta.device_id;
  self_dev.verify_key = dev_vk;
  self_dev.label = meta.label;
  self_dev.role = static_cast<std::uint8_t>(DeviceRole::primary_root);
  self_dev.status = static_cast<std::uint8_t>(DeviceStatus::active);
  self_dev.issued_at_s = now_s;
  self_dev.revoked_at_s = 0;
  self_dev.cert_sig.assign(cred_sig.begin(), cred_sig.end());
  vault.upsert_device(self_dev);

  storage::DeviceCredentialRecord cred_rec{};
  cred_rec.device_id = meta.device_id;
  cred_rec.prev_device_id = zero_id;
  cred_rec.purpose = static_cast<std::uint8_t>(CredentialPurpose::primary_genesis);
  cred_rec.expires_at_s = exp_s;
  cred_rec.credential_blob = std::move(cred_wire);
  vault.store_device_credential(cred_rec);

  platform::fsync_dir(root);

  auto impl = std::make_unique<Impl>();
  impl->root = root;
  impl->session.unlock(std::move(active), std::move(history));
  impl->vault = std::move(vault);
  rollback.active = false;
  return Core{std::move(impl)};
}

Core Core::open_with_keychain(const std::filesystem::path& root,
                              std::string_view keychain_service) {
  need(!root.empty(), "client root required");
  need(!keychain_service.empty(), "keychain service required");
  platform::reject_symlink(root);
  platform::reject_symlink(root / "keys");
  platform::reject_symlink(root / "vault");
  reject_legacy_raw_keys(root);

  auto marker = platform::read_private_file_bounded(root / "keys" / "protection.txt", 64);
  need(std::string(marker.begin(), marker.end()) == "keychain-wrap-v2",
       "unsupported or legacy key protection marker");
  auto blob = platform::read_private_file_bounded(root / "keys" / "wrapped.bin", kMaxWrappedBytes);
  platform::WrappedKeys wrapped;
  wrapped.kind = platform::ProtectorKind::macos_keychain;
  wrapped.blob = std::move(blob);

  crypto::Secret active(32);
  crypto::Secret history(32);
  platform::unwrap_with_keychain(keychain_service, keychain_account_name(root), wrapped, active,
                                 history);
  auto vault = storage::Vault::reopen(root / "vault", active.view(), history.view());
  need(vault.account_meta().has_value() || vault.pending_link().has_value(),
       "encrypted account metadata missing");

  auto impl = std::make_unique<Impl>();
  impl->root = root;
  impl->session.unlock(std::move(active), std::move(history));
  impl->vault = std::move(vault);
  return Core{std::move(impl)};
}

void Core::unlock_with_keychain(std::string_view keychain_service) {
  need(!impl_->vault.has_value(), "already unlocked");
  need(!keychain_service.empty(), "keychain service required");
  platform::reject_symlink(impl_->root);
  platform::reject_symlink(impl_->root / "keys");
  platform::reject_symlink(impl_->root / "vault");
  reject_legacy_raw_keys(impl_->root);

  auto marker = platform::read_private_file_bounded(impl_->root / "keys" / "protection.txt", 64);
  need(std::string(marker.begin(), marker.end()) == "keychain-wrap-v2",
       "unsupported or legacy key protection marker");
  auto blob = platform::read_private_file_bounded(impl_->wrapped_path(), kMaxWrappedBytes);
  platform::WrappedKeys wrapped;
  wrapped.kind = platform::ProtectorKind::macos_keychain;
  wrapped.blob = std::move(blob);
  crypto::Secret active(32);
  crypto::Secret history(32);
  platform::unwrap_with_keychain(keychain_service, keychain_account_name(impl_->root), wrapped,
                                 active, history);
  auto vault = storage::Vault::reopen(impl_->root / "vault", active.view(), history.view());
  need(vault.account_meta().has_value() || vault.pending_link().has_value(),
       "encrypted account metadata missing");
  impl_->vault = std::move(vault);
  impl_->session.unlock(std::move(active), std::move(history));
}

void Core::migrate_passphrase_wrap_to_keychain(View passphrase,
                                               std::string_view keychain_service) {
  need(unlocked(), "unlock required");
  need(!passphrase.empty(), "passphrase required");
  need(!keychain_service.empty(), "keychain service required");
  auto marker = protection_marker(impl_->root);
  need(marker == "passphrase-wrap-v2", "account is not passphrase-wrapped");

  // Authenticate with the current passphrase before re-wrapping session vault keys.
  crypto::Secret active(32);
  crypto::Secret history(32);
  {
    auto blob = platform::read_private_file_bounded(impl_->wrapped_path(), kMaxWrappedBytes);
    platform::WrappedKeys old_wrap;
    old_wrap.kind = platform::ProtectorKind::passphrase_wrap;
    old_wrap.blob = std::move(blob);
    platform::unwrap_with_passphrase(passphrase, old_wrap, active, history);
  }

  auto wrapped = platform::wrap_with_keychain(keychain_service, keychain_account_name(impl_->root),
                                              active.view(), history.view());
  // Verify the Keychain item actually unwraps back to identical keys before modifying on-disk state.
  {
    crypto::Secret verify_active(32);
    crypto::Secret verify_history(32);
    platform::unwrap_with_keychain(keychain_service, keychain_account_name(impl_->root), wrapped,
                                   verify_active, verify_history);
    need(CRYPTO_memcmp(verify_active.view().data(), active.view().data(), 32) == 0 &&
             CRYPTO_memcmp(verify_history.view().data(), history.view().data(), 32) == 0,
         "keychain wrap self-check failed");
  }
  // Keep a recoverable backup of the passphrase-wrapped blob until both files are durably committed.
  const auto keys_dir = impl_->root / "keys";
  const auto backup_path = keys_dir / "wrapped.bin.pre-keychain";
  const auto old_blob = platform::read_private_file_bounded(impl_->wrapped_path(), kMaxWrappedBytes);
  platform::write_private_file_atomic(backup_path, old_blob);
  platform::write_private_file_atomic(impl_->wrapped_path(), wrapped.blob);
  platform::write_private_file_atomic(
      keys_dir / "protection.txt",
      View{reinterpret_cast<const Byte*>("keychain-wrap-v2"), 16});
  platform::fsync_dir(keys_dir);
  std::error_code ec;
  std::filesystem::remove(backup_path, ec);
}
#endif

const std::filesystem::path& Core::root() const noexcept { return impl_->root; }

ProtocolStatus Core::status() const { return ProtocolStatus{}; }

bool Core::unlocked() const noexcept {
  return impl_ && impl_->vault.has_value() && impl_->session.unlocked();
}

void Core::lock() noexcept {
  if (!impl_) {
    return;
  }
  impl_->vault.reset();
  impl_->session.lock();
}

void Core::unlock(View passphrase) {
  need(!impl_->vault.has_value(), "already unlocked");
  platform::reject_symlink(impl_->root);
  platform::reject_symlink(impl_->root / "keys");
  platform::reject_symlink(impl_->root / "vault");
  reject_legacy_raw_keys(impl_->root);

  auto blob = platform::read_private_file_bounded(impl_->wrapped_path(), kMaxWrappedBytes);
  platform::WrappedKeys wrapped;
  wrapped.kind = platform::ProtectorKind::passphrase_wrap;
  wrapped.blob = std::move(blob);
  crypto::Secret active(32);
  crypto::Secret history(32);
  platform::unwrap_with_passphrase(passphrase, wrapped, active, history);
  auto vault = storage::Vault::reopen(impl_->root / "vault", active.view(), history.view());
  need(vault.account_meta().has_value() || vault.pending_link().has_value(),
       "encrypted account metadata missing");
  impl_->vault = std::move(vault);
  impl_->session.unlock(std::move(active), std::move(history));
}

bool Core::is_pending_link() const {
  impl_->require_unlocked();
  return impl_->vault->pending_link().has_value() && !impl_->vault->account_meta().has_value();
}

Account Core::account() const {
  impl_->require_activated();
  auto meta = impl_->vault->account_meta();
  need(meta.has_value(), "account metadata missing");
  return Account{.account = meta->account_id, .device = meta->device_id, .label = meta->label};
}

void Core::set_account_label(std::string_view label) {
  impl_->require_activated();
  impl_->vault->set_account_label(label);
}

void Core::upsert_contact(const PeerId& peer, std::string_view label, Trust trust) {
  impl_->require_activated();
  storage::ContactRecord rec{};
  rec.peer = peer;
  rec.label = std::string(label);
  rec.trust = static_cast<std::uint8_t>(trust);
  impl_->vault->upsert_contact(rec);
}

void Core::remove_contact(const PeerId& peer) {
  impl_->require_activated();
  impl_->vault->remove_contact(peer);
}

std::vector<Contact> Core::contacts() const {
  impl_->require_activated();
  auto recs = impl_->vault->contacts();
  std::vector<Contact> out;
  out.reserve(recs.size());
  for (auto& r : recs) {
    out.push_back(Contact{
        .peer = r.peer,
        .label = std::move(r.label),
        .trust = static_cast<Trust>(r.trust),
        .key_changed = r.key_changed,
        .identity_pinned = r.identity_pinned,
    });
  }
  return out;
}

void Core::enqueue(const Id& op, const Id& stream, std::int64_t expected_revision, View next_state,
                   View wire) {
  impl_->require_activated();
  need(!can_send_direct() && !can_send_group(), "messaging gates unexpectedly open");
  impl_->vault->enqueue(op, stream, expected_revision, next_state, wire);
}

std::optional<Bytes> Core::queued(const Id& op) {
  impl_->require_activated();
  return impl_->vault->queued(op);
}
std::optional<Id> Core::pending_outgoing() {
  impl_->require_activated();
  return impl_->vault->pending_outgoing();
}
void Core::confirm_delivered(const Id& op) {
  impl_->require_activated();
  impl_->vault->confirm_delivered(op);
}

void Core::stage_verified(const Id& op, const Id& stream, std::int64_t expected_revision,
                          View next_state, View authenticated_wire, View history_record) {
  impl_->require_activated();
  impl_->vault->stage_verified(op, stream, expected_revision, next_state, authenticated_wire,
                               history_record);
}
void Core::complete_received(const Id& op) {
  impl_->require_activated();
  impl_->vault->complete_received(op);
}
std::optional<Id> Core::pending_received() {
  impl_->require_activated();
  return impl_->vault->pending_received();
}
std::optional<crypto::Secret> Core::history(const Id& op) {
  impl_->require_activated();
  return impl_->vault->history(op);
}

std::vector<HistoryItem> Core::list_history(std::size_t limit) const {
  impl_->require_activated();
  auto rows = impl_->vault->list_history(limit);
  std::vector<HistoryItem> out;
  out.reserve(rows.size());
  for (auto& r : rows) {
    out.push_back(HistoryItem{.op = r.op, .stream = r.stream, .payload = std::move(r.payload)});
  }
  return out;
}

std::vector<HistoryItem> Core::search_history(std::string_view needle, std::size_t limit) const {
  impl_->require_activated();
  auto rows = impl_->vault->search_history(needle, limit);
  std::vector<HistoryItem> out;
  out.reserve(rows.size());
  for (auto& r : rows) {
    out.push_back(HistoryItem{.op = r.op, .stream = r.stream, .payload = std::move(r.payload)});
  }
  return out;
}

bool Core::has_root_authority() const {
  impl_->require_activated();
  auto keys = impl_->vault->identity_keys();
  return keys.has_value() && keys->root_seed.has_value();
}

bool Core::linked_from_credential() const {
  impl_->require_activated();
  return impl_->vault->link_provenance().has_value();
}

DeviceId Core::approve_device_link_request(const std::filesystem::path& request_path,
                                           const std::filesystem::path& credential_out_path,
                                           std::int64_t credential_ttl_seconds,
                                           std::uint32_t max_active_devices,
                                           std::int64_t now_s_override) {
  impl_->require_activated();
  need(credential_ttl_seconds >= 1 && credential_ttl_seconds <= kMaxCredentialTtlSec,
       "credential TTL out of bounds");
  require_fresh_output_path(credential_out_path);
  platform::reject_symlink(request_path);

  auto meta = impl_->vault->account_meta();
  auto keys = impl_->vault->identity_keys();
  need(meta.has_value() && keys.has_value(), "encrypted identity missing");
  need(keys->root_seed.has_value(), "only root-authorized devices may approve device linking");

  const std::int64_t now_s = current_unix_s(now_s_override);
  auto req_wire = platform::read_private_file_bounded(request_path, 16384);
  const auto req = verify_device_link_request(req_wire, now_s);
  need(req.device != meta->device_id && req.device != meta->account_id,
       "requested device_id collides with approver or account");

  auto root_sk = crypto::SigningKey::import_seed(keys->root_seed->view());
  const std::int64_t exp_s = now_s + credential_ttl_seconds;
  const DeviceId zero_id{};
  crypto::Signature cred_sig{};
  auto cred_wire = build_signed_credential(meta->account_id, meta->device_id, req.request_id,
                                           req.device, CredentialPurpose::device_link,
                                           DeviceRole::linked, now_s, exp_s, zero_id,
                                           keys->root_vk, req.device_vk, root_sk, cred_sig);

  storage::LinkRequestApproval approval{};
  approval.request_id = req.request_id;
  approval.device_id = req.device;
  approval.device_vk = req.device_vk;
  approval.label = req.label;
  approval.purpose = static_cast<std::uint8_t>(CredentialPurpose::device_link);
  approval.issued_at_s = now_s;
  approval.expires_at_s = exp_s;
  approval.credential_blob = cred_wire;

  storage::DeviceRecord dev{};
  dev.device_id = req.device;
  dev.verify_key = req.device_vk;
  dev.label = req.label;
  dev.role = static_cast<std::uint8_t>(DeviceRole::linked);
  dev.status = static_cast<std::uint8_t>(DeviceStatus::active);
  dev.issued_at_s = now_s;
  dev.revoked_at_s = 0;
  dev.cert_sig.assign(cred_sig.begin(), cred_sig.end());

  storage::DeviceCredentialRecord cred_rec{};
  cred_rec.device_id = req.device;
  cred_rec.prev_device_id = zero_id;
  cred_rec.purpose = static_cast<std::uint8_t>(CredentialPurpose::device_link);
  cred_rec.expires_at_s = exp_s;
  cred_rec.credential_blob = cred_wire;

  auto committed_wire = impl_->vault->approve_link_request_atomic(
      approval, dev, cred_rec, max_active_devices);
  write_exclusive_artifact(credential_out_path, committed_wire);
  return req.device;
}

void Core::complete_device_link(const std::filesystem::path& credential_path,
                                std::int64_t now_s_override) {
  impl_->require_unlocked();
  platform::reject_symlink(credential_path);

  const std::int64_t now_s = current_unix_s(now_s_override);
  auto cred_wire = platform::read_private_file_bounded(credential_path, 16384);
  const auto cred = verify_device_credential(cred_wire, now_s);
  need(cred.purpose == CredentialPurpose::device_link && cred.role == DeviceRole::linked,
       "credential is not a linked-device authorization");

  // Determine label from pending_link (or already activated account_meta on idempotent retry).
  std::string label;
  if (auto pend = impl_->vault->pending_link()) {
    need(pend->request_id == cred.request_id && pend->device_id == cred.device &&
             pend->device_vk == cred.device_vk,
         "credential does not match this device's pending link request and key");
    label = pend->label;
  } else if (auto meta = impl_->vault->account_meta()) {
    label = meta->label;
  } else {
    fail("no pending device-link state");
  }

  storage::AccountMeta meta{};
  meta.account_id = cred.account;
  meta.device_id = cred.device;
  meta.label = label;

  storage::DeviceRecord self_dev{};
  self_dev.device_id = cred.device;
  self_dev.verify_key = cred.device_vk;
  self_dev.label = label;
  self_dev.role = static_cast<std::uint8_t>(DeviceRole::linked);
  self_dev.status = static_cast<std::uint8_t>(DeviceStatus::active);
  self_dev.issued_at_s = cred.issued_at_s;
  self_dev.revoked_at_s = 0;
  self_dev.cert_sig.assign(cred.root_signature.begin(), cred.root_signature.end());

  storage::DeviceCredentialRecord cred_rec{};
  cred_rec.device_id = cred.device;
  cred_rec.prev_device_id = cred.prev_device;
  cred_rec.purpose = static_cast<std::uint8_t>(cred.purpose);
  cred_rec.expires_at_s = cred.expires_at_s;
  cred_rec.credential_blob = std::move(cred_wire);

  storage::LinkProvenanceRecord prov{};
  prov.issuer_device_id = cred.approver_device;
  prov.offer_id = cred.request_id;
  prov.issued_at_s = cred.issued_at_s;
  prov.expires_at_s = cred.expires_at_s;

  impl_->vault->finalize_pending_device_link_atomic(meta, cred.root_vk, self_dev, cred_rec, prov);
}

std::vector<DeviceInfo> Core::devices() const {
  impl_->require_activated();
  auto meta = impl_->vault->account_meta();
  need(meta.has_value(), "account metadata missing");
  auto rows = impl_->vault->devices();
  std::vector<DeviceInfo> out;
  out.reserve(rows.size());
  for (const auto& r : rows) {
    out.push_back(DeviceInfo{
        .device = r.device_id,
        .label = r.label,
        .role = static_cast<DeviceRole>(r.role),
        .status = static_cast<DeviceStatus>(r.status),
        .issued_at_s = r.issued_at_s,
        .revoked_at_s = r.revoked_at_s,
        .is_self = (r.device_id == meta->device_id),
    });
  }
  return out;
}

std::optional<Bytes> Core::device_credential_wire(const DeviceId& device_id) const {
  impl_->require_activated();
  auto rec = impl_->vault->device_credential(device_id);
  if (!rec.has_value()) return std::nullopt;
  return rec->credential_blob;
}

DeviceId Core::rotate_device_key(std::int64_t credential_ttl_seconds, std::int64_t now_s_override) {
  impl_->require_activated();
  need(credential_ttl_seconds >= 1 && credential_ttl_seconds <= kMaxCredentialTtlSec,
       "credential TTL out of bounds");
  auto meta = impl_->vault->account_meta();
  auto keys = impl_->vault->identity_keys();
  need(meta.has_value() && keys.has_value(), "encrypted identity missing");
  need(keys->root_seed.has_value(),
       "linked devices cannot self-sign key rotation; use export/approve/complete_device_rotation");

  const std::int64_t now_s = current_unix_s(now_s_override);
  const std::int64_t exp_s = now_s + credential_ttl_seconds;
  const auto old_dev_id = meta->device_id;

  auto new_sk = crypto::SigningKey::generate();
  auto new_seed = new_sk.export_seed();
  auto new_vk = new_sk.export_public();
  const auto new_dev_id = device_id_from_device_vk(new_vk);
  need(new_dev_id != old_dev_id, "rotated device id collision");

  auto root_sk = crypto::SigningKey::import_seed(keys->root_seed->view());
  const auto req_id = random_id<32>();
  crypto::Signature cred_sig{};
  auto cred_wire = build_signed_credential(meta->account_id, old_dev_id, req_id, new_dev_id,
                                           CredentialPurpose::device_rotation,
                                           DeviceRole::primary_root, now_s, exp_s, old_dev_id,
                                           keys->root_vk, new_vk, root_sk, cred_sig);

  storage::DeviceRecord new_dev{};
  new_dev.device_id = new_dev_id;
  new_dev.verify_key = new_vk;
  new_dev.label = meta->label;
  new_dev.role = static_cast<std::uint8_t>(DeviceRole::primary_root);
  new_dev.status = static_cast<std::uint8_t>(DeviceStatus::active);
  new_dev.issued_at_s = now_s;
  new_dev.revoked_at_s = 0;
  new_dev.cert_sig.assign(cred_sig.begin(), cred_sig.end());

  storage::DeviceCredentialRecord cred_rec{};
  cred_rec.device_id = new_dev_id;
  cred_rec.prev_device_id = old_dev_id;
  cred_rec.purpose = static_cast<std::uint8_t>(CredentialPurpose::device_rotation);
  cred_rec.expires_at_s = exp_s;
  cred_rec.credential_blob = std::move(cred_wire);

  impl_->vault->atomic_rotate_device(old_dev_id, new_dev, cred_rec, keys->root_seed->view(),
                                     keys->root_vk, new_seed.view(), now_s, false);
  return new_dev_id;
}

DeviceId Core::export_device_rotation_request(const std::filesystem::path& request_out_path,
                                              std::int64_t ttl_seconds,
                                              std::int64_t now_s_override) {
  impl_->require_activated();
  need(ttl_seconds >= 1 && ttl_seconds <= kMaxRequestTtlSec, "rotation request TTL out of bounds");
  require_fresh_output_path(request_out_path);

  auto meta = impl_->vault->account_meta();
  auto keys = impl_->vault->identity_keys();
  need(meta.has_value() && keys.has_value(), "encrypted identity missing");

  auto old_sk = crypto::SigningKey::import_seed(keys->device_seed.view());
  auto new_sk = crypto::SigningKey::generate();
  auto new_seed = new_sk.export_seed();
  auto new_vk = new_sk.export_public();
  const auto new_dev_id = device_id_from_device_vk(new_vk);
  need(new_dev_id != meta->device_id, "rotated device id collision");

  const auto req_id = random_id<32>();
  const std::int64_t now_s = current_unix_s(now_s_override);
  const std::int64_t exp_s = now_s + ttl_seconds;

  storage::PendingRotationRecord pend{};
  pend.request_id = req_id;
  pend.old_device_id = meta->device_id;
  pend.new_device_id = new_dev_id;
  std::copy_n(new_seed.view().begin(), 32, pend.new_device_seed.writable().begin());
  pend.new_device_vk = new_vk;
  pend.created_at_s = now_s;
  pend.expires_at_s = exp_s;
  impl_->vault->store_pending_rotation(pend);

  Bytes wire;
  wire.reserve(5 + 1 + 32 * 4 + 16 + kMlDsaVkLen + 2 * kMlDsaSigLen);
  wire.insert(wire.end(), std::begin(kRotReqMagic), std::end(kRotReqMagic));
  wire.push_back(kWireVersion1);
  wire.insert(wire.end(), meta->account_id.begin(), meta->account_id.end());
  wire.insert(wire.end(), req_id.begin(), req_id.end());
  wire.insert(wire.end(), meta->device_id.begin(), meta->device_id.end());
  wire.insert(wire.end(), new_dev_id.begin(), new_dev_id.end());
  put_be64(wire, now_s);
  put_be64(wire, exp_s);
  wire.insert(wire.end(), new_vk.begin(), new_vk.end());

  // Dual signatures: old device continuity signature + new device proof-of-possession.
  auto old_sig = old_sk.sign(wire, kRotReqOldCtx);
  auto new_sig = new_sk.sign(wire, kRotReqNewCtx);
  wire.insert(wire.end(), old_sig.begin(), old_sig.end());
  wire.insert(wire.end(), new_sig.begin(), new_sig.end());

  write_exclusive_artifact(request_out_path, wire);
  return new_dev_id;
}

DeviceId Core::approve_device_rotation_request(const std::filesystem::path& request_path,
                                               const std::filesystem::path& credential_out_path,
                                               std::int64_t credential_ttl_seconds,
                                               std::int64_t now_s_override) {
  impl_->require_activated();
  need(credential_ttl_seconds >= 1 && credential_ttl_seconds <= kMaxCredentialTtlSec,
       "credential TTL out of bounds");
  require_fresh_output_path(credential_out_path);
  platform::reject_symlink(request_path);

  auto meta = impl_->vault->account_meta();
  auto keys = impl_->vault->identity_keys();
  need(meta.has_value() && keys.has_value(), "encrypted identity missing");
  need(keys->root_seed.has_value(), "only root-authorized devices may approve device rotation");

  const std::int64_t now_s = current_unix_s(now_s_override);
  auto req_wire = platform::read_private_file_bounded(request_path, 16384);
  need(req_wire.size() >= 6 + 32 * 4, "truncated rotation request");
  DeviceId claimed_old_id{};
  std::copy_n(req_wire.begin() + 6 + 64, 32, claimed_old_id.begin());

  // Find enrolled active old device key in root's encrypted roster.
  std::optional<storage::DeviceRecord> enrolled_old;
  for (const auto& d : impl_->vault->devices()) {
    if (d.device_id == claimed_old_id) {
      enrolled_old = d;
      break;
    }
  }
  need(enrolled_old.has_value(), "rotation old device not enrolled");
  // Allow idempotent retry if request_id was already approved (old device is already revoked in that case).
  const auto req = verify_device_rotation_request(req_wire, enrolled_old->verify_key, now_s);
  need(req.account == meta->account_id, "rotation request account mismatch");

  auto root_sk = crypto::SigningKey::import_seed(keys->root_seed->view());
  const std::int64_t exp_s = now_s + credential_ttl_seconds;
  crypto::Signature cred_sig{};
  auto cred_wire = build_signed_credential(meta->account_id, meta->device_id, req.request_id,
                                           req.new_device, CredentialPurpose::device_rotation,
                                           static_cast<DeviceRole>(enrolled_old->role), now_s,
                                           exp_s, req.old_device, keys->root_vk,
                                           req.new_device_vk, root_sk, cred_sig);

  storage::LinkRequestApproval approval{};
  approval.request_id = req.request_id;
  approval.device_id = req.new_device;
  approval.device_vk = req.new_device_vk;
  approval.label = enrolled_old->label;
  approval.purpose = static_cast<std::uint8_t>(CredentialPurpose::device_rotation);
  approval.issued_at_s = now_s;
  approval.expires_at_s = exp_s;
  approval.credential_blob = cred_wire;

  storage::DeviceRecord new_dev{};
  new_dev.device_id = req.new_device;
  new_dev.verify_key = req.new_device_vk;
  new_dev.label = enrolled_old->label;
  new_dev.role = enrolled_old->role;
  new_dev.status = static_cast<std::uint8_t>(DeviceStatus::active);
  new_dev.issued_at_s = now_s;
  new_dev.revoked_at_s = 0;
  new_dev.cert_sig.assign(cred_sig.begin(), cred_sig.end());

  storage::DeviceCredentialRecord cred_rec{};
  cred_rec.device_id = req.new_device;
  cred_rec.prev_device_id = req.old_device;
  cred_rec.purpose = static_cast<std::uint8_t>(CredentialPurpose::device_rotation);
  cred_rec.expires_at_s = exp_s;
  cred_rec.credential_blob = cred_wire;

  auto committed_wire = impl_->vault->approve_link_request_atomic(approval, new_dev, cred_rec, 64);
  write_exclusive_artifact(credential_out_path, committed_wire);
  return req.new_device;
}

void Core::complete_device_rotation(const std::filesystem::path& credential_path,
                                    std::int64_t now_s_override) {
  impl_->require_activated();
  platform::reject_symlink(credential_path);

  auto meta = impl_->vault->account_meta();
  auto keys = impl_->vault->identity_keys();
  auto pend = impl_->vault->pending_rotation();
  need(meta.has_value() && keys.has_value(), "encrypted identity missing");
  need(pend.has_value(), "no pending device rotation");

  const std::int64_t now_s = current_unix_s(now_s_override);
  auto cred_wire = platform::read_private_file_bounded(credential_path, 16384);
  const auto cred = verify_device_credential(cred_wire, now_s, meta->account_id);
  need(cred.purpose == CredentialPurpose::device_rotation, "credential is not a device rotation");
  need(cred.root_vk == keys->root_vk, "credential root_vk does not match pinned account root");
  need(cred.request_id == pend->request_id && cred.prev_device == meta->device_id &&
           cred.prev_device == pend->old_device_id && cred.device == pend->new_device_id &&
           cred.device_vk == pend->new_device_vk,
       "rotation credential does not match staged pending rotation");

  storage::DeviceRecord new_dev{};
  new_dev.device_id = cred.device;
  new_dev.verify_key = cred.device_vk;
  new_dev.label = meta->label;
  new_dev.role = static_cast<std::uint8_t>(cred.role);
  new_dev.status = static_cast<std::uint8_t>(DeviceStatus::active);
  new_dev.issued_at_s = cred.issued_at_s;
  new_dev.revoked_at_s = 0;
  new_dev.cert_sig.assign(cred.root_signature.begin(), cred.root_signature.end());

  storage::DeviceCredentialRecord cred_rec{};
  cred_rec.device_id = cred.device;
  cred_rec.prev_device_id = cred.prev_device;
  cred_rec.purpose = static_cast<std::uint8_t>(cred.purpose);
  cred_rec.expires_at_s = cred.expires_at_s;
  cred_rec.credential_blob = std::move(cred_wire);

  impl_->vault->atomic_rotate_device(
      meta->device_id, new_dev, cred_rec,
      keys->root_seed.has_value() ? std::optional<View>(keys->root_seed->view()) : std::nullopt,
      keys->root_vk, pend->new_device_seed.view(), now_s, true);
}

Bytes Core::revoke_device(const DeviceId& device_id,
                          const std::filesystem::path& revocation_out_path,
                          std::int64_t now_s_override) {
  impl_->require_activated();
  auto meta = impl_->vault->account_meta();
  auto keys = impl_->vault->identity_keys();
  need(meta.has_value() && keys.has_value(), "encrypted identity missing");
  need(keys->root_seed.has_value(), "only root-authorized devices may revoke other devices");
  need(device_id != meta->device_id, "use rotate_device_key() instead of revoking active self");
  if (!revocation_out_path.empty()) {
    require_fresh_output_path(revocation_out_path);
  }

  const std::int64_t now_s = current_unix_s(now_s_override);
  auto root_sk = crypto::SigningKey::import_seed(keys->root_seed->view());
  auto rev_wire =
      build_signed_revocation(meta->account_id, device_id, now_s, keys->root_vk, root_sk);
  impl_->vault->revoke_device_with_cert(device_id, now_s, rev_wire);
  if (!revocation_out_path.empty()) {
    write_exclusive_artifact(revocation_out_path, rev_wire);
  }
  return rev_wire;
}

void Core::backup_history(const std::filesystem::path& destination, View backup_passphrase) {
  impl_->require_activated();
  need(!destination.empty(), "backup destination required");
  need(!backup_passphrase.empty(), "backup passphrase required");
  platform::reject_symlink(destination);
  const auto parent = destination.parent_path().empty() ? std::filesystem::current_path()
                                                        : destination.parent_path();
  platform::reject_symlink(parent);
  need(std::filesystem::exists(parent) && std::filesystem::is_directory(parent),
       "backup parent directory missing");
  struct stat st{};
  if (::lstat(destination.c_str(), &st) == 0 || errno != ENOENT) {
    fail("backup destination already exists");
  }

  const auto staging = parent / (".sealed-backup-staging-" + random_hex8());
  StagingCleanup cleanup{staging, true};

  auto backup_key = crypto::random_secret(32);
  const auto backup_id = random_id<16>();
  impl_->vault->backup_history(staging, backup_key.view());
  const auto db_sha256 = platform::sha256_file_nofollow(staging / "history-backup.db");
  const auto wrapped = platform::wrap_backup_key(backup_passphrase, backup_key.view(), db_sha256,
                                                 backup_id);
  platform::write_private_file_atomic(staging / "backup.wrap", wrapped);
  platform::fsync_dir(staging);
  platform::assert_history_backup_only(staging);

  rename_dir_exclusive(staging, destination);
  cleanup.active = false;
  platform::fsync_dir(parent);
}

std::uint32_t Core::import_offline_history(const std::filesystem::path& backup_directory,
                                           View backup_passphrase) {
  return import_offline_history_report(backup_directory, backup_passphrase).rows_added;
}

storage::HistoryImportResult Core::import_offline_history_report(
    const std::filesystem::path& backup_directory, View backup_passphrase) {
  impl_->require_activated();
  need(!backup_passphrase.empty(), "backup passphrase required");
  platform::assert_history_backup_only(backup_directory);

  const auto wrapped_blob =
      platform::read_private_file_bounded(backup_directory / "backup.wrap", kMaxWrappedBytes);
  auto payload = platform::unwrap_backup_key(backup_passphrase, wrapped_blob);

  const auto actual_sha256 = platform::sha256_file_nofollow(backup_directory / "history-backup.db");
  need(CRYPTO_memcmp(actual_sha256.data(), payload.db_sha256.data(), actual_sha256.size()) == 0,
       "backup archive integrity mismatch");

  return impl_->vault->import_history_report(backup_directory, payload.backup_key.view(),
                                             payload.backup_id, payload.db_sha256);
}

std::vector<ImportProvenance> Core::import_provenance() const {
  impl_->require_activated();
  auto recs = impl_->vault->import_provenance();
  std::vector<ImportProvenance> out;
  out.reserve(recs.size());
  for (const auto& r : recs) {
    out.push_back(ImportProvenance{
        .import_id = r.import_id,
        .source_sha256 = r.source_sha256,
        .complete = r.complete,
        .imported_rows = r.imported_rows,
    });
  }
  return out;
}

bool Core::has_incomplete_import() const {
  impl_->require_activated();
  return impl_->vault->has_incomplete_import();
}

PrivacySettings Core::privacy_settings() const {
  impl_->require_activated();
  const auto r = impl_->vault->privacy_settings();
  return PrivacySettings{
      .retention_days = r.retention_days,
      .auto_lock_minutes = r.auto_lock_minutes,
      .hide_previews_when_locked = r.hide_previews_when_locked,
      .no_clobber_downloads = r.no_clobber_downloads,
  };
}

void Core::set_privacy_settings(const PrivacySettings& settings) {
  impl_->require_activated();
  impl_->vault->set_privacy_settings(storage::PrivacySettingsRecord{
      .retention_days = settings.retention_days,
      .auto_lock_minutes = settings.auto_lock_minutes,
      .hide_previews_when_locked = settings.hide_previews_when_locked,
      .no_clobber_downloads = settings.no_clobber_downloads,
  });
}

void Core::upsert_network_endpoint(const NetworkEndpoint& endpoint) {
  impl_->require_activated();
  impl_->vault->upsert_network_endpoint(storage::NetworkEndpointRecord{
      .role = endpoint.role,
      .h2_port = endpoint.h2_port,
      .h3_port = endpoint.h3_port,
      .ca_cert_path = endpoint.ca_cert_path,
      .spki_pin_hex = endpoint.spki_pin_hex,
  });
}

void Core::remove_network_endpoint(std::string_view role) {
  impl_->require_activated();
  impl_->vault->remove_network_endpoint(role);
}

std::vector<NetworkEndpoint> Core::network_endpoints() const {
  impl_->require_activated();
  auto recs = impl_->vault->network_endpoints();
  std::vector<NetworkEndpoint> out;
  out.reserve(recs.size());
  for (auto& r : recs) {
    out.push_back(NetworkEndpoint{
        .role = std::move(r.role),
        .h2_port = r.h2_port,
        .h3_port = r.h3_port,
        .ca_cert_path = std::move(r.ca_cert_path),
        .spki_pin_hex = std::move(r.spki_pin_hex),
    });
  }
  return out;
}

bool Core::can_send_direct() const noexcept { return false; }
bool Core::can_send_group() const noexcept { return false; }

Bytes Core::export_root_verify_key() const {
  impl_->require_activated();
  auto keys = impl_->vault->identity_keys();
  need(keys.has_value(), "missing identity keys");
  return keys->root_vk;
}

void Core::pin_peer_identity(const DeviceId& peer_device_id, View peer_root_vk,
                             std::string_view label) {
  impl_->require_activated();
  const auto acct_id = direct::derive_account_id(peer_root_vk);
  storage::D2bPeerRootRecord rec{};
  rec.peer_device_id = peer_device_id;
  rec.account_id = acct_id;
  rec.root_vk.assign(peer_root_vk.begin(), peer_root_vk.end());
  impl_->vault->pin_d2b_peer_root(rec, label);
}

void Core::import_pairing_contact(const DeviceId& peer, const AccountId& account,
                                  const std::array<Byte, 32>& root_vk_sha256,
                                  std::string_view label) {
  impl_->require_activated();
  impl_->vault->upsert_contact({.peer = peer, .label = std::string(label)},
                               storage::PairingObservation{account, root_vk_sha256});
}

bool Core::peer_key_changed(const DeviceId& peer_device_id) const {
  impl_->require_activated();
  return impl_->vault->peer_key_changed(peer_device_id);
}

void Core::confirm_peer_safety_number(const DeviceId& peer_device_id, std::string_view compared,
                                      bool saw_conflict) {
  const auto actual = compute_peer_safety_number(peer_device_id);
  auto digits = [](std::string_view value) {
    std::string result;
    for (char c : value) {
      if (c == ' ') continue;
      need(c >= '0' && c <= '9' && result.size() < 60, "invalid safety number");
      result.push_back(c);
    }
    return result;
  };
  const auto expected = digits(compared);
  need(expected.size() == 60 && expected == digits(actual), "Safety number mismatch");
  impl_->vault->confirm_d2b_peer_root(peer_device_id, saw_conflict);
}

std::string Core::compute_peer_safety_number(const DeviceId& peer_device_id) const {
  impl_->require_activated();
  auto acct = account();
  auto keys = impl_->vault->identity_keys();
  need(keys.has_value(), "missing local identity keys");
  auto peer_root = impl_->vault->d2b_peer_root(peer_device_id);
  need(peer_root.has_value(), "peer identity root_vk not pinned");
  return recovery::compute_safety_number(acct.account, keys->root_vk, peer_root->account_id,
                                         peer_root->root_vk);
}

Bytes Core::d2b_export_prekey_bundle(std::size_t replenish_batch, std::int64_t ttl_seconds,
                                     std::int64_t now_s_override, DirectOutputLimits output) {
  impl_->require_activated();
  need(replenish_batch >= 1 && replenish_batch <= 256, "invalid OPK replenish batch size");
  need(ttl_seconds > 0 && ttl_seconds <= 30 * 86400, "invalid prekey bundle TTL");
  const auto acct = account();
  auto keys = impl_->vault->identity_keys();
  need(keys.has_value(), "missing identity keys");
  auto cred = impl_->vault->device_credential(acct.device);
  need(cred.has_value(), "missing local SLCR1 device credential");

  direct::PrekeyStore ks;
  auto blob = impl_->vault->load_d2b_prekeys();
  if (blob.has_value()) {
    ks = direct::PrekeyStore::deserialize(blob->view());
  }
  if (!ks.active_spk_id().has_value()) {
    (void)ks.generate_spk(1);
  }
  if (!ks.next_available_opk_id().has_value()) {
    // Generate monotonic fresh OPK IDs starting from random nonzero base to avoid reuse across batches.
    auto r = crypto::random_secret(6);
    std::uint64_t base = 1;
    for (std::size_t i = 0; i < 6; ++i) {
      base = (base << 8) | static_cast<std::uint64_t>(r.view()[i]);
    }
    base = (base & 0x0000FFFFFFFFFFFFULL) | 0x1000ULL;
    (void)ks.generate_opks(base, replenish_batch);
  }
  const std::uint64_t opk_id = *ks.next_available_opk_id();
  auto dev_sk = crypto::SigningKey::import_seed(keys->device_seed.view());
  const std::int64_t now_s = current_unix_s(now_s_override);
  auto bundle = ks.export_bundle(acct.device, cred->credential_blob, dev_sk, opk_id,
                                 static_cast<std::uint64_t>(now_s - 60),
                                 static_cast<std::uint64_t>(now_s + ttl_seconds));
  output.require(bundle.size());
  auto ks_blob = ks.serialize();
  impl_->vault->store_d2b_prekeys(ks_blob.view(), blob ? std::optional<View>{blob->view()} : std::nullopt);
  return bundle;
}

DirectSendResult Core::d2b_send_message(const DeviceId& peer_device_id, View plaintext,
                                        std::optional<View> peer_bundle_wire,
                                        std::int64_t now_s_override, DirectOutputLimits output,
                                        DirectDelivery delivery) {
  impl_->require_activated();
  const auto acct = account();
  auto keys = impl_->vault->identity_keys();
  need(keys.has_value(), "missing identity keys");
  auto cred = impl_->vault->device_credential(acct.device);
  need(cred.has_value(), "missing local SLCR1 device credential");
  auto peer_root = impl_->vault->d2b_peer_root(peer_device_id);
  need(peer_root.has_value(), "peer identity root_vk must be pinned before messaging");
  need(!impl_->vault->peer_key_changed(peer_device_id),
       "peer key changed, compare original safety number before sending");

  direct::RevocationList revs;
  for (const auto& r : impl_->vault->list_d2b_peer_revocations()) {
    try {
      revs.add_verified_revocation(r.rev_blob, peer_root->root_vk);
    } catch (const std::exception&) {
    }
  }
  need(!revs.is_revoked(peer_device_id), "cannot send to revoked peer device");

  const std::int64_t now_s = current_unix_s(now_s_override);
  const auto msg_id = random_id<16>();
  auto existing = impl_->vault->load_d2b_session(peer_device_id);

  if (existing.has_value()) {
    auto sess = direct::DirectSession::deserialize(existing->state_blob.view());
    need(!sess.is_terminated(), "direct session with peer was terminated");
    // A caller retrying with a larger buffer must not have sealed a discarded
    // message at the same persisted session index.
    output.require(sess.encrypted_message_size(plaintext.size()));
    auto wire = sess.encrypt_message(plaintext);
    output.require(wire.size());
    const std::uint64_t epoch = sess.send_epoch();
    const std::uint64_t idx = sess.send_msg_index() - 1;

    storage::D2bSessionRecord srec{};
    srec.peer_device_id = peer_device_id;
    srec.session_id = sess.session_id();
    srec.state_blob = sess.serialize();
    srec.revision = existing->revision + 1;

    storage::D2bMessageRecord mrec{};
    mrec.msg_id = msg_id;
    mrec.peer_device_id = peer_device_id;
    mrec.direction = 0;
    mrec.epoch = epoch;
    mrec.msg_index = idx;
    mrec.status = 0;  // queued
    mrec.timestamp_s = now_s;
    mrec.body = preview_call::history_body(plaintext);
    mrec.wire_blob = wire;
    mrec.recover_to_outbox = delivery == DirectDelivery::preview_mailbox;

    impl_->vault->store_d2b_session_atomic(srec, &mrec);
    return DirectSendResult{
        .msg_id = msg_id,
        .session_id = sess.session_id(),
        .epoch = epoch,
        .msg_index = idx,
        .initiated_new_session = false,
        .wire = std::move(wire),
    };
  }

  need(peer_bundle_wire.has_value(),
       "no active session for peer; signed SLPK1 prekey bundle required to initiate");
  auto dev_sk = crypto::SigningKey::import_seed(keys->device_seed.view());
  auto init_res = direct::DirectSession::initiate(acct.device, cred->credential_blob, dev_sk,
                                                  *peer_bundle_wire, peer_root->root_vk, revs,
                                                  plaintext, now_s);
  need(init_res.session.peer_device_id() == peer_device_id,
       "SLPK1 bundle belongs to a different peer device");
  output.require(init_res.init_wire.size());

  storage::D2bSessionRecord srec{};
  srec.peer_device_id = peer_device_id;
  srec.session_id = init_res.session.session_id();
  srec.state_blob = init_res.session.serialize();
  srec.revision = 1;

  storage::D2bMessageRecord mrec{};
  mrec.msg_id = msg_id;
  mrec.peer_device_id = peer_device_id;
  mrec.direction = 0;
  mrec.epoch = 0;
  mrec.msg_index = 0;
  mrec.status = 0;  // queued
  mrec.timestamp_s = now_s;
  mrec.body = preview_call::history_body(plaintext);
  mrec.wire_blob = init_res.init_wire;
  mrec.recover_to_outbox = delivery == DirectDelivery::preview_mailbox;

  impl_->vault->store_d2b_session_atomic(srec, &mrec);
  return DirectSendResult{
      .msg_id = msg_id,
      .session_id = init_res.session.session_id(),
      .epoch = 0,
      .msg_index = 0,
      .initiated_new_session = true,
      .wire = std::move(init_res.init_wire),
  };
}

std::optional<storage::InboxProgress> Core::inbox_progress(const DeviceId& peer) const {
  impl_->require_activated();
  return impl_->vault->inbox_progress(peer);
}

DirectReceiveResult Core::d2b_receive_wire(View wire, std::int64_t now_s_override,
                                           DirectOutputLimits output, DirectDelivery receipts,
                                           std::optional<storage::InboxSlot> slot) {
  impl_->require_activated();
  need(!slot || receipts == DirectDelivery::preview_mailbox, "unexpected mailbox slot");
  const auto kind = direct::inspect_wire_kind(wire);
  const std::int64_t now_s = current_unix_s(now_s_override);

  if (kind == direct::WireKind::session_init) {
    need(wire.size() >= 5 + 1 + 2 + 32, "truncated SLD2I");
    DeviceId peer_dev{};
    std::copy_n(wire.begin() + 8, 32, peer_dev.begin());
    need(!slot || slot->peer == peer_dev, "mailbox sender mismatch");
    auto peer_root = impl_->vault->d2b_peer_root(peer_dev);
    need(peer_root.has_value(), "SLD2I from unpinned peer device refused");

    direct::RevocationList revs;
    for (const auto& r : impl_->vault->list_d2b_peer_revocations()) {
      try {
        revs.add_verified_revocation(r.rev_blob, peer_root->root_vk);
      } catch (const std::exception&) {
      }
    }

    const auto acct = account();
    auto cred = impl_->vault->device_credential(acct.device);
    need(cred.has_value(), "missing local SLCR1 device credential");
    auto ks_blob = impl_->vault->load_d2b_prekeys();
    need(ks_blob.has_value(), "no local D2b prekey store initialized");
    auto ks = direct::PrekeyStore::deserialize(ks_blob->view());

    auto acc = direct::DirectSession::accept(acct.device, cred->credential_blob, ks, wire,
                                             peer_root->root_vk, revs, now_s);
    output.require(acc.dm0_plaintext.view().size(), acc.ack_wire.size());
    auto updated_ks = ks.serialize();

    // Check simultaneous offline initiation: resolve canonically if outbound session exists!
    auto existing = impl_->vault->load_d2b_session(peer_dev);
    need(!slot || slot->seq >= slot->next || !existing, "late setup cannot replace a session");
    direct::DirectSession stored_sess = acc.session;
    std::optional<storage::D2bSessionRecord> retired;
    std::int64_t next_rev = 1;
    if (existing.has_value()) {
      auto existing_sess = direct::DirectSession::deserialize(existing->state_blob.view());
      next_rev = existing->revision + 1;
      if (existing_sess.is_initiator() && !existing_sess.is_terminated()) {
        const bool keep_existing =
            direct::DirectSession::resolve_simultaneous_initiation(existing_sess, acc.session);
        const auto& loser = keep_existing ? acc.session : existing_sess;
        retired.emplace();
        retired->peer_device_id = peer_dev;
        retired->session_id = loser.session_id();
        retired->draining = true;
        retired->state_blob = loser.serialize();
        if (keep_existing) stored_sess = existing_sess;
      }
    }

    storage::D2bSessionRecord srec{};
    srec.peer_device_id = peer_dev;
    srec.session_id = stored_sess.session_id();
    srec.state_blob = stored_sess.serialize();
    srec.revision = next_rev;

    storage::D2bMessageRecord mrec{};
    mrec.msg_id = random_id<16>();
    mrec.peer_device_id = peer_dev;
    mrec.direction = 1;
    mrec.epoch = 0;
    mrec.msg_index = 0;
    mrec.status = 2;  // received
    mrec.timestamp_s = now_s;
    mrec.body = preview_call::history_body(acc.dm0_plaintext.view());
    if (receipts == DirectDelivery::preview_mailbox) mrec.pending_receipt = acc.ack_wire;

    impl_->vault->store_d2b_session_atomic(srec, &mrec, updated_ks.view(), slot, ks_blob->view(),
                                           retired ? &*retired : nullptr, acc.session.is_superseded());
    return DirectReceiveResult{
        .kind = DirectWireEvent::received_init,
        .peer_device = peer_dev,
        .session_id = acc.session.session_id(),
        .epoch = 0,
        .msg_index = 0,
        .plaintext = std::move(acc.dm0_plaintext),
        .ack_wire = std::move(acc.ack_wire),
        .key_confirmed_now = true,
        .kem_ratcheted_now = false,
        .superseded = acc.session.is_superseded(),
    };
  }

  if (kind == direct::WireKind::direct_msg) {
    need(wire.size() >= 5 + 1 + 2 + 1 + 32, "truncated SLD2M");
    direct::SessionId sid{};
    std::copy_n(wire.begin() + 9, 32, sid.begin());
    auto srec_opt = impl_->vault->load_d2b_session_by_id(sid, now_s);
    need(srec_opt.has_value(), "SLD2M for unknown session_id");
    need(!slot || slot->peer == srec_opt->peer_device_id, "mailbox sender mismatch");

    // Verify peer has not been revoked since session establishment.
    auto peer_root = impl_->vault->d2b_peer_root(srec_opt->peer_device_id);
    if (peer_root.has_value()) {
      direct::RevocationList revs;
      for (const auto& r : impl_->vault->list_d2b_peer_revocations()) {
        try {
          revs.add_verified_revocation(r.rev_blob, peer_root->root_vk);
        } catch (const std::exception&) {
        }
      }
      need(!revs.is_revoked(srec_opt->peer_device_id), "SLD2M from revoked peer device refused");
    }

    auto sess = direct::DirectSession::deserialize(srec_opt->state_blob.view());
    need(sess.session_id() == sid && sess.peer_device_id() == srec_opt->peer_device_id &&
             sess.local_device_id() == account().device && sess.is_superseded() == srec_opt->draining,
         "inconsistent receive session");
    auto dec = sess.decrypt_message(wire);
    output.require(dec.plaintext.view().size(), dec.ack_wire.size());

    storage::D2bSessionRecord updated{};
    updated.peer_device_id = srec_opt->peer_device_id;
    updated.session_id = sess.session_id();
    updated.state_blob = sess.serialize();
    updated.revision = srec_opt->revision + 1;
    updated.draining = srec_opt->draining;

    storage::D2bMessageRecord mrec{};
    mrec.msg_id = random_id<16>();
    mrec.peer_device_id = srec_opt->peer_device_id;
    mrec.direction = 1;
    mrec.epoch = dec.epoch;
    mrec.msg_index = dec.msg_index;
    mrec.status = 2;  // received
    mrec.timestamp_s = now_s;
    mrec.body = preview_call::history_body(dec.plaintext.view());
    if (receipts == DirectDelivery::preview_mailbox) mrec.pending_receipt = dec.ack_wire;

    impl_->vault->store_d2b_session_atomic(updated, &mrec, std::nullopt, slot);
    return DirectReceiveResult{
        .kind = DirectWireEvent::received_message,
        .peer_device = srec_opt->peer_device_id,
        .session_id = sess.session_id(),
        .epoch = dec.epoch,
        .msg_index = dec.msg_index,
        .plaintext = std::move(dec.plaintext),
        .ack_wire = std::move(dec.ack_wire),
        .key_confirmed_now = dec.key_confirmed_now,
        .kem_ratcheted_now = dec.kem_ratcheted_now,
        .superseded = sess.is_superseded(),
    };
  }

  if (kind == direct::WireKind::delivery_ack) {
    need(wire.size() >= 5 + 1 + 32, "truncated SLD2A");
    direct::SessionId sid{};
    std::copy_n(wire.begin() + 6, 32, sid.begin());
    auto srec_opt = impl_->vault->load_d2b_session_by_id(sid, now_s);
    need(srec_opt.has_value(), "SLD2A for unknown session_id");
    need(!slot || slot->peer == srec_opt->peer_device_id, "mailbox sender mismatch");
    auto sess = direct::DirectSession::deserialize(srec_opt->state_blob.view());
    need(sess.session_id() == sid && sess.peer_device_id() == srec_opt->peer_device_id &&
             sess.local_device_id() == account().device && sess.is_superseded() == srec_opt->draining,
         "inconsistent receive session");
    auto ack = sess.verify_ack(wire);
    need(ack.acked_dir == (sess.is_initiator() ? 0 : 1), "wrong ACK direction");
    (void)impl_->vault->mark_d2b_message_acked(srec_opt->peer_device_id, ack.session_id,
                                               ack.acked_epoch, ack.acked_index, slot,
                                               srec_opt->draining ? srec_opt->revision : 0, now_s);
    return DirectReceiveResult{
        .kind = DirectWireEvent::received_ack,
        .peer_device = srec_opt->peer_device_id,
        .session_id = ack.session_id,
        .epoch = ack.acked_epoch,
        .msg_index = ack.acked_index,
        .plaintext = crypto::Secret(0),
        .ack_wire = {},
        .key_confirmed_now = false,
        .kem_ratcheted_now = false,
        .superseded = sess.is_superseded(),
    };
  }

  fail("unrecognized direct wire frame");
}

void Core::d2b_import_peer_revocation(const DeviceId& peer_device_id, View slrv1_wire) {
  impl_->require_activated();
  auto peer_root = impl_->vault->d2b_peer_root(peer_device_id);
  need(peer_root.has_value(), "peer identity root_vk not pinned");
  auto rev = direct::verify_slrv1(slrv1_wire, peer_root->root_vk);
  need(rev.revoked_device == peer_device_id, "SLRV1 revoked_device does not match target peer");
  storage::D2bRevocationRecord rec{};
  rec.device_id = peer_device_id;
  rec.rev_blob.assign(slrv1_wire.begin(), slrv1_wire.end());
  impl_->vault->store_d2b_peer_revocation(rec);

  if (auto existing = impl_->vault->load_d2b_session(peer_device_id); existing.has_value()) {
    auto sess = direct::DirectSession::deserialize(existing->state_blob.view());
    sess.terminate();
    storage::D2bSessionRecord updated{};
    updated.peer_device_id = peer_device_id;
    updated.session_id = sess.session_id();
    updated.state_blob = sess.serialize();
    updated.revision = existing->revision + 1;
    impl_->vault->store_d2b_session_atomic(updated, nullptr);
  }
}

std::vector<DirectMessage> Core::d2b_conversation_messages(const DeviceId& peer_device_id,
                                                           std::size_t limit) const {
  impl_->require_activated();
  auto rows = impl_->vault->list_d2b_messages(
      peer_device_id, limit, storage::Vault::MessageWindow::recent_conversation);
  std::vector<DirectMessage> out;
  out.reserve(rows.size());
  for (auto& r : rows) {
    out.push_back(DirectMessage{
        .msg_id = r.msg_id,
        .peer_device = r.peer_device_id,
        .direction = r.direction == 0 ? DirectMessageDirection::outgoing
                                      : DirectMessageDirection::incoming,
        .epoch = r.epoch,
        .msg_index = r.msg_index,
        .status = static_cast<DirectMessageStatus>(r.status),
        .timestamp_s = r.timestamp_s,
        .body = std::move(r.body),
        .dispatch = r.dispatch,
    });
  }
  return out;
}

std::vector<DirectPendingWire> Core::d2b_pending_outgoing_wires(const DeviceId& peer_device_id,
                                                                std::size_t limit) const {
  impl_->require_activated();
  auto rows = impl_->vault->list_d2b_messages(peer_device_id, limit);
  std::vector<DirectPendingWire> out;
  for (auto& r : rows) {
    if (r.direction == 0 && r.status == 0 && !r.wire_blob.empty()) {
      out.push_back(DirectPendingWire{
          .msg_id = r.msg_id,
          .peer_device = r.peer_device_id,
          .epoch = r.epoch,
          .msg_index = r.msg_index,
          .wire = std::move(r.wire_blob),
      });
    }
  }
  return out;
}

std::uint64_t Core::next_outbox_seq(const DeviceId& peer) const {
  impl_->require_activated();
  return impl_->vault->next_outbox_seq(peer);
}

std::vector<storage::D2bHandoff> Core::pending_handoffs(const DeviceId& peer) const {
  impl_->require_activated();
  return impl_->vault->pending_handoffs(peer);
}

std::optional<Id> Core::pending_handoff_id(const DeviceId& peer, View wire) const {
  impl_->require_activated();
  return impl_->vault->pending_handoff_id(peer, wire);
}

void Core::bind_outbox(const DeviceId& peer, std::uint64_t seq, View wire) {
  impl_->require_activated();
  const auto kind = direct::inspect_wire_kind(wire);
  impl_->vault->bind_outbox(peer, seq, wire, kind == direct::WireKind::delivery_ack);
}

void Core::require_outbox_files(const std::vector<storage::OutboxFile>& files) const {
  impl_->require_activated();
  impl_->vault->require_outbox_files(files);
}

std::optional<std::uint64_t> Core::recorded_outbox_seq(const DeviceId& peer, View wire) const {
  impl_->require_activated();
  return impl_->vault->recorded_outbox_seq(peer, wire);
}

storage::OutboxState Core::outbox_state(const DeviceId& peer, std::uint64_t seq, View wire) const {
  impl_->require_activated();
  return impl_->vault->outbox_state(peer, seq, wire);
}

bool Core::retire_outbox(const DeviceId& peer, View wire, bool cancelled,
                         std::optional<std::uint64_t> expected_slot) {
  impl_->require_activated();
  return impl_->vault->retire_outbox(peer, wire, cancelled, expected_slot);
}

std::vector<Id> Core::d2b_acknowledged_ids(const std::vector<Id>& candidates) const {
  impl_->require_activated();
  return impl_->vault->acknowledged_d2b_ids(candidates);
}

std::vector<DirectSessionInfo> Core::d2b_sessions() const {
  impl_->require_activated();
  auto rows = impl_->vault->list_d2b_sessions();
  std::vector<DirectSessionInfo> out;
  out.reserve(rows.size());
  for (const auto& r : rows) {
    auto sess = direct::DirectSession::deserialize(r.state_blob.view());
    out.push_back(DirectSessionInfo{
        .peer_device = r.peer_device_id,
        .session_id = r.session_id,
        .is_initiator = sess.is_initiator(),
        .key_confirmed = sess.is_key_confirmed(),
        .terminated = sess.is_terminated(),
        .send_epoch = sess.send_epoch(),
        .recv_epoch = sess.recv_epoch(),
        .send_msg_index = sess.send_msg_index(),
        .recv_msg_index = sess.recv_msg_index(),
    });
  }
  return out;
}

std::string availability_name(Availability value) {
  switch (value) {
    case Availability::unavailable:
      return "unavailable";
    case Availability::research_only:
      return "research_only";
    case Availability::development_only:
      return "development_only";
    case Availability::ready:
      return "ready";
  }
  return "unknown";
}

}  // namespace sealed::client
