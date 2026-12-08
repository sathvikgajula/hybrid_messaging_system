#include "sealed/client.hpp"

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

[[noreturn]] void fail(const char* why) { throw std::runtime_error(why); }
void need(bool ok, const char* why) {
  if (!ok) {
    fail(why);
  }
}

constexpr char kLinkMagic[5] = {'S', 'L', 'N', 'K', '2'};
constexpr Byte kLinkVersion = 2;
constexpr std::size_t kMlDsaVkLen = 1952;
constexpr std::size_t kMlDsaSigLen = 3309;
constexpr std::int64_t kMaxOfferTtlSec = 86400;
constexpr std::size_t kLinkBodyLen = 5 + 1 + 32 + 32 + 32 + 8 + 8 + kMlDsaVkLen;
constexpr std::size_t kLinkTotalLen = kLinkBodyLen + kMlDsaSigLen;

std::int64_t current_unix_s(std::int64_t override_s) {
  if (override_s > 0) return override_s;
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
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

Bytes device_cert_body(const AccountId& account, const DeviceId& device, View device_vk,
                       std::uint8_t role, std::int64_t issued_at_s) {
  Bytes out;
  static constexpr char kTag[] = "SLDC2";
  out.insert(out.end(), reinterpret_cast<const Byte*>(kTag),
             reinterpret_cast<const Byte*>(kTag) + 5);
  out.insert(out.end(), account.begin(), account.end());
  out.insert(out.end(), device.begin(), device.end());
  out.push_back(role);
  put_be64(out, issued_at_s);
  out.insert(out.end(), device_vk.begin(), device_vk.end());
  return out;
}

const View kLinkContext{reinterpret_cast<const Byte*>("sealed.v2.client.device-link.v2"), 31};
const View kDeviceCertContext{reinterpret_cast<const Byte*>("sealed.v2.client.device-cert.v2"), 31};

struct ParsedLinkOffer {
  AccountId account{};
  DeviceId issuer{};
  std::array<Byte, 32> offer_id{};
  std::int64_t issued_at_s = 0;
  std::int64_t expires_at_s = 0;
  Bytes root_vk;
};

ParsedLinkOffer parse_and_verify_offer(View wire, std::int64_t now_s) {
  need(wire.size() == kLinkTotalLen, "invalid device-link offer length");
  need(std::memcmp(wire.data(), kLinkMagic, 5) == 0 && wire[5] == kLinkVersion,
       "invalid device-link offer magic or version");
  ParsedLinkOffer p{};
  std::size_t off = 6;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), 32, p.account.begin());
  off += 32;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), 32, p.issuer.begin());
  off += 32;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), 32, p.offer_id.begin());
  off += 32;
  p.issued_at_s = get_be64(wire, off);
  off += 8;
  p.expires_at_s = get_be64(wire, off);
  off += 8;
  p.root_vk.assign(wire.begin() + static_cast<std::ptrdiff_t>(off),
                   wire.begin() + static_cast<std::ptrdiff_t>(off + kMlDsaVkLen));
  off += kMlDsaVkLen;
  need(off == kLinkBodyLen, "offer parse offset mismatch");

  // Cryptographic account-root binding: prevents forged offers claiming another AccountId.
  const auto bound_account = account_id_from_root_vk(p.root_vk);
  need(CRYPTO_memcmp(bound_account.data(), p.account.data(), 32) == 0,
       "device-link offer account_id does not match root verify key");
  need(p.account != p.issuer, "issuer device id collides with account id");
  need(p.issued_at_s > 0 && p.expires_at_s > p.issued_at_s &&
           (p.expires_at_s - p.issued_at_s) <= kMaxOfferTtlSec,
       "device-link offer validity window invalid");
  need(now_s <= p.expires_at_s, "device-link offer expired");

  View body{wire.data(), kLinkBodyLen};
  View sig{wire.data() + kLinkBodyLen, kMlDsaSigLen};
  auto vk = crypto::VerificationKey::import_raw(p.root_vk);
  need(vk.verify(body, kLinkContext, sig), "device-link offer ML-DSA-65 signature invalid");
  return p;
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
#elif defined(__linux__)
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

struct Core::Impl {
  std::filesystem::path root;
  platform::Session session;
  std::optional<storage::Vault> vault;

  std::filesystem::path wrapped_path() const { return root / "keys" / "wrapped.bin"; }

  void require_unlocked() const {
    if (!vault.has_value() || !session.unlocked()) {
      throw platform::LockedError("client locked");
    }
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
  auto cert_body = device_cert_body(meta.account_id, meta.device_id, dev_vk,
                                    static_cast<std::uint8_t>(DeviceRole::primary_root), now_s);
  auto cert_sig = root_sk.sign(cert_body, kDeviceCertContext);
  storage::DeviceRecord self_dev{};
  self_dev.device_id = meta.device_id;
  self_dev.verify_key = dev_vk;
  self_dev.label = meta.label;
  self_dev.role = static_cast<std::uint8_t>(DeviceRole::primary_root);
  self_dev.status = static_cast<std::uint8_t>(DeviceStatus::active);
  self_dev.issued_at_s = now_s;
  self_dev.revoked_at_s = 0;
  self_dev.cert_sig.assign(cert_sig.begin(), cert_sig.end());
  vault.upsert_device(self_dev);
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
  need(vault.account_meta().has_value(), "encrypted account metadata missing");

  auto impl = std::make_unique<Impl>();
  impl->root = root;
  impl->session.unlock(std::move(active), std::move(history));
  impl->vault = std::move(vault);
  return Core{std::move(impl)};
}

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
  need(vault.account_meta().has_value(), "encrypted account metadata missing");
  impl_->vault = std::move(vault);
  impl_->session.unlock(std::move(active), std::move(history));
}

Account Core::account() const {
  impl_->require_unlocked();
  auto meta = impl_->vault->account_meta();
  need(meta.has_value(), "account metadata missing");
  return Account{.account = meta->account_id, .device = meta->device_id, .label = meta->label};
}

void Core::set_account_label(std::string_view label) {
  impl_->require_unlocked();
  impl_->vault->set_account_label(label);
}

void Core::upsert_contact(const PeerId& peer, std::string_view label, Trust trust) {
  impl_->require_unlocked();
  storage::ContactRecord rec{};
  rec.peer = peer;
  rec.label = std::string(label);
  rec.trust = static_cast<std::uint8_t>(trust);
  impl_->vault->upsert_contact(rec);
}

void Core::remove_contact(const PeerId& peer) {
  impl_->require_unlocked();
  impl_->vault->remove_contact(peer);
}

std::vector<Contact> Core::contacts() const {
  impl_->require_unlocked();
  auto recs = impl_->vault->contacts();
  std::vector<Contact> out;
  out.reserve(recs.size());
  for (auto& r : recs) {
    out.push_back(Contact{
        .peer = r.peer,
        .label = std::move(r.label),
        .trust = static_cast<Trust>(r.trust),
    });
  }
  return out;
}

void Core::enqueue(const Id& op, const Id& stream, std::int64_t expected_revision, View next_state,
                   View wire) {
  impl_->require_unlocked();
  need(!can_send_direct() && !can_send_group(), "messaging gates unexpectedly open");
  impl_->vault->enqueue(op, stream, expected_revision, next_state, wire);
}

std::optional<Bytes> Core::queued(const Id& op) {
  impl_->require_unlocked();
  return impl_->vault->queued(op);
}
std::optional<Id> Core::pending_outgoing() {
  impl_->require_unlocked();
  return impl_->vault->pending_outgoing();
}
void Core::confirm_delivered(const Id& op) {
  impl_->require_unlocked();
  impl_->vault->confirm_delivered(op);
}

void Core::stage_verified(const Id& op, const Id& stream, std::int64_t expected_revision,
                          View next_state, View authenticated_wire, View history_record) {
  impl_->require_unlocked();
  impl_->vault->stage_verified(op, stream, expected_revision, next_state, authenticated_wire,
                               history_record);
}
void Core::complete_received(const Id& op) {
  impl_->require_unlocked();
  impl_->vault->complete_received(op);
}
std::optional<Id> Core::pending_received() {
  impl_->require_unlocked();
  return impl_->vault->pending_received();
}
std::optional<crypto::Secret> Core::history(const Id& op) {
  impl_->require_unlocked();
  return impl_->vault->history(op);
}

std::vector<HistoryItem> Core::list_history(std::size_t limit) const {
  impl_->require_unlocked();
  auto rows = impl_->vault->list_history(limit);
  std::vector<HistoryItem> out;
  out.reserve(rows.size());
  for (auto& r : rows) {
    out.push_back(HistoryItem{.op = r.op, .stream = r.stream, .payload = std::move(r.payload)});
  }
  return out;
}

std::vector<HistoryItem> Core::search_history(std::string_view needle, std::size_t limit) const {
  impl_->require_unlocked();
  auto rows = impl_->vault->search_history(needle, limit);
  std::vector<HistoryItem> out;
  out.reserve(rows.size());
  for (auto& r : rows) {
    out.push_back(HistoryItem{.op = r.op, .stream = r.stream, .payload = std::move(r.payload)});
  }
  return out;
}

bool Core::has_root_authority() const {
  impl_->require_unlocked();
  auto keys = impl_->vault->identity_keys();
  return keys.has_value() && keys->root_seed.has_value();
}

bool Core::linked_from_offer() const {
  impl_->require_unlocked();
  return impl_->vault->link_provenance().has_value();
}

std::array<Byte, 32> Core::export_device_link_offer(const std::filesystem::path& offer_path,
                                                    std::int64_t ttl_seconds,
                                                    std::int64_t now_s_override) {
  impl_->require_unlocked();
  need(!offer_path.empty(), "offer path required");
  need(ttl_seconds >= 1 && ttl_seconds <= kMaxOfferTtlSec, "offer TTL out of bounds");
  platform::reject_symlink(offer_path);
  struct stat st{};
  if (::lstat(offer_path.c_str(), &st) == 0 || errno != ENOENT) {
    fail("offer destination already exists");
  }

  auto meta = impl_->vault->account_meta();
  auto keys = impl_->vault->identity_keys();
  need(meta.has_value() && keys.has_value(), "encrypted identity keys missing");
  need(keys->root_seed.has_value(), "only root-authorized devices may issue device-link offers");

  auto root_sk = crypto::SigningKey::import_seed(keys->root_seed->view());
  const auto offer_id = random_id<32>();
  const std::int64_t now_s = current_unix_s(now_s_override);
  const std::int64_t exp_s = now_s + ttl_seconds;

  Bytes wire;
  wire.reserve(kLinkTotalLen);
  wire.insert(wire.end(), std::begin(kLinkMagic), std::end(kLinkMagic));
  wire.push_back(kLinkVersion);
  wire.insert(wire.end(), meta->account_id.begin(), meta->account_id.end());
  wire.insert(wire.end(), meta->device_id.begin(), meta->device_id.end());
  wire.insert(wire.end(), offer_id.begin(), offer_id.end());
  put_be64(wire, now_s);
  put_be64(wire, exp_s);
  wire.insert(wire.end(), keys->root_vk.begin(), keys->root_vk.end());
  need(wire.size() == kLinkBodyLen, "offer body length mismatch");

  auto sig = root_sk.sign(wire, kLinkContext);
  wire.insert(wire.end(), sig.begin(), sig.end());
  need(wire.size() == kLinkTotalLen, "offer total length mismatch");

  storage::LinkOfferRecord rec{};
  rec.offer_id = offer_id;
  rec.issuer_device_id = meta->device_id;
  rec.issued_at_s = now_s;
  rec.expires_at_s = exp_s;
  rec.status = 0;  // issued
  impl_->vault->record_link_offer(rec);

  if (offer_path.has_parent_path() && !offer_path.parent_path().empty()) {
    platform::ensure_private_dir(offer_path.parent_path());
  }
  platform::write_private_file_atomic(offer_path, wire);
  return offer_id;
}

void Core::revoke_device_link_offer(const std::array<Byte, 32>& offer_id) {
  impl_->require_unlocked();
  auto existing = impl_->vault->link_offer(offer_id);
  need(existing.has_value(), "unknown device-link offer");
  impl_->vault->set_link_offer_status(offer_id, 2);  // revoked
}

std::vector<LinkOfferInfo> Core::link_offers() const {
  impl_->require_unlocked();
  auto rows = impl_->vault->link_offers();
  std::vector<LinkOfferInfo> out;
  out.reserve(rows.size());
  for (const auto& r : rows) {
    out.push_back(LinkOfferInfo{
        .offer_id = r.offer_id,
        .issuer = r.issuer_device_id,
        .issued_at_s = r.issued_at_s,
        .expires_at_s = r.expires_at_s,
        .status = r.status,
    });
  }
  return out;
}

Core Core::create_from_device_link_offer_with_passphrase(
    const std::filesystem::path& root, const std::filesystem::path& offer_path,
    View passphrase, std::string_view label, std::int64_t now_s_override) {
  need(!root.empty(), "client root required");
  need(!passphrase.empty(), "passphrase required");
  platform::reject_symlink(root);
  platform::reject_symlink(offer_path);

  auto wire = platform::read_private_file_bounded(offer_path, kLinkTotalLen + 1);
  const std::int64_t now_s = current_unix_s(now_s_override);
  const auto parsed = parse_and_verify_offer(wire, now_s);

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
  auto dev_sk = crypto::SigningKey::generate();
  auto dev_seed = dev_sk.export_seed();
  auto dev_vk = dev_sk.export_public();
  const auto dev_id = device_id_from_device_vk(dev_vk);
  need(dev_id != parsed.issuer && dev_id != parsed.account, "linked device id collision");

  storage::AccountMeta meta{};
  meta.account_id = parsed.account;
  meta.device_id = dev_id;
  meta.label = std::string(label);
  vault.init_account_meta(meta);
  // Least privilege: linked device holds root_vk (for verification) and its own ML-DSA-65 device key,
  // never the root signing seed.
  vault.store_identity_keys(std::nullopt, parsed.root_vk, dev_seed.view(), dev_vk);

  // Self-attest the linked device record (signed by own device key, referencing the root-signed offer).
  auto cert_body = device_cert_body(meta.account_id, dev_id, dev_vk,
                                    static_cast<std::uint8_t>(DeviceRole::linked), now_s);
  auto cert_sig = dev_sk.sign(cert_body, kDeviceCertContext);
  storage::DeviceRecord self_dev{};
  self_dev.device_id = dev_id;
  self_dev.verify_key = dev_vk;
  self_dev.label = meta.label;
  self_dev.role = static_cast<std::uint8_t>(DeviceRole::linked);
  self_dev.status = static_cast<std::uint8_t>(DeviceStatus::active);
  self_dev.issued_at_s = now_s;
  self_dev.revoked_at_s = 0;
  self_dev.cert_sig.assign(cert_sig.begin(), cert_sig.end());
  vault.upsert_device(self_dev);

  storage::LinkProvenanceRecord prov{};
  prov.issuer_device_id = parsed.issuer;
  prov.offer_id = parsed.offer_id;
  prov.issued_at_s = parsed.issued_at_s;
  prov.expires_at_s = parsed.expires_at_s;
  vault.store_link_provenance(prov);

  storage::LinkOfferRecord consumed{};
  consumed.offer_id = parsed.offer_id;
  consumed.issuer_device_id = parsed.issuer;
  consumed.issued_at_s = parsed.issued_at_s;
  consumed.expires_at_s = parsed.expires_at_s;
  consumed.status = 1;  // accepted
  vault.record_link_offer(consumed);

  platform::fsync_dir(root);

  auto impl = std::make_unique<Impl>();
  impl->root = root;
  impl->session.unlock(std::move(active), std::move(history));
  impl->vault = std::move(vault);
  rollback.active = false;
  return Core{std::move(impl)};
}

std::vector<DeviceInfo> Core::devices() const {
  impl_->require_unlocked();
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

DeviceId Core::rotate_device_key(std::int64_t now_s_override) {
  impl_->require_unlocked();
  auto meta = impl_->vault->account_meta();
  auto keys = impl_->vault->identity_keys();
  need(meta.has_value() && keys.has_value(), "encrypted identity missing");

  const std::int64_t now_s = current_unix_s(now_s_override);
  const auto old_dev_id = meta->device_id;

  auto new_sk = crypto::SigningKey::generate();
  auto new_seed = new_sk.export_seed();
  auto new_vk = new_sk.export_public();
  const auto new_dev_id = device_id_from_device_vk(new_vk);
  need(new_dev_id != old_dev_id, "rotated device id collision");

  const auto role = keys->root_seed.has_value() ? DeviceRole::primary_root : DeviceRole::linked;
  auto cert_body =
      device_cert_body(meta->account_id, new_dev_id, new_vk, static_cast<std::uint8_t>(role), now_s);
  crypto::Signature sig{};
  if (keys->root_seed.has_value()) {
    auto root_sk = crypto::SigningKey::import_seed(keys->root_seed->view());
    sig = root_sk.sign(cert_body, kDeviceCertContext);
  } else {
    sig = new_sk.sign(cert_body, kDeviceCertContext);
  }

  // Mark old device revoked, enroll new device key, update identity_keys & account_meta.
  impl_->vault->revoke_device(old_dev_id, now_s);
  storage::DeviceRecord rec{};
  rec.device_id = new_dev_id;
  rec.verify_key = new_vk;
  rec.label = meta->label;
  rec.role = static_cast<std::uint8_t>(role);
  rec.status = static_cast<std::uint8_t>(DeviceStatus::active);
  rec.issued_at_s = now_s;
  rec.revoked_at_s = 0;
  rec.cert_sig.assign(sig.begin(), sig.end());
  impl_->vault->upsert_device(rec);
  impl_->vault->store_identity_keys(
      keys->root_seed.has_value() ? std::optional<View>(keys->root_seed->view()) : std::nullopt,
      keys->root_vk, new_seed.view(), new_vk);
  impl_->vault->set_account_device_id(new_dev_id);
  return new_dev_id;
}

void Core::revoke_device(const DeviceId& device_id, std::int64_t now_s_override) {
  impl_->require_unlocked();
  auto meta = impl_->vault->account_meta();
  auto keys = impl_->vault->identity_keys();
  need(meta.has_value() && keys.has_value(), "encrypted identity missing");
  need(keys->root_seed.has_value(), "only root-authorized devices may revoke other devices");
  need(device_id != meta->device_id, "use rotate_device_key() instead of revoking active self");
  impl_->vault->revoke_device(device_id, current_unix_s(now_s_override));
}

void Core::backup_history(const std::filesystem::path& destination, View backup_passphrase) {
  impl_->require_unlocked();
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
  impl_->require_unlocked();
  need(!backup_passphrase.empty(), "backup passphrase required");
  platform::assert_history_backup_only(backup_directory);

  const auto wrapped_blob =
      platform::read_private_file_bounded(backup_directory / "backup.wrap", kMaxWrappedBytes);
  auto payload = platform::unwrap_backup_key(backup_passphrase, wrapped_blob);

  const auto actual_sha256 = platform::sha256_file_nofollow(backup_directory / "history-backup.db");
  need(CRYPTO_memcmp(actual_sha256.data(), payload.db_sha256.data(), actual_sha256.size()) == 0,
       "backup archive integrity mismatch");

  return impl_->vault->import_history_with_fresh_trust(backup_directory, payload.backup_key.view(),
                                                       payload.backup_id, payload.db_sha256);
}

std::vector<ImportProvenance> Core::import_provenance() const {
  impl_->require_unlocked();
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
  impl_->require_unlocked();
  return impl_->vault->has_incomplete_import();
}

bool Core::can_send_direct() const noexcept { return false; }
bool Core::can_send_group() const noexcept { return false; }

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
