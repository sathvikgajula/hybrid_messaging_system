#include "sealed/client.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <optional>
#include <stdexcept>

namespace sealed::client {
namespace {

[[noreturn]] void fail(const char* why) { throw std::runtime_error(why); }
void need(bool ok, const char* why) {
  if (!ok) {
    fail(why);
  }
}

constexpr char kLinkMagic[] = "SEALEDLNK";
constexpr Byte kLinkVersion = 1;
constexpr std::size_t kLinkVerifyKeyLen = 1952;
constexpr std::size_t kLinkSigLen = 3309;
constexpr std::size_t kLinkSeedLen = 32;
const View kLinkContext{reinterpret_cast<const Byte*>("sealed.v2.client.device-link.v1"), 33};
const View kLinkSeedAad{reinterpret_cast<const Byte*>("link-seed-v1"), 12};

void write_atomic(const std::filesystem::path& path, View bytes) {
  auto tmp = path;
  tmp += ".tmp";
  {
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    need(static_cast<bool>(out), "open tmp");
    if (!bytes.empty()) {
      out.write(reinterpret_cast<const char*>(bytes.data()),
                static_cast<std::streamsize>(bytes.size()));
    }
    out.flush();
    out.close();
    need(static_cast<bool>(out), "close tmp");
  }
  std::filesystem::rename(tmp, path);
}

Bytes read_all(const std::filesystem::path& path) {
  std::ifstream in(path, std::ios::binary);
  need(static_cast<bool>(in), "open");
  in.seekg(0, std::ios::end);
  const auto n = in.tellg();
  need(n >= 0, "size");
  in.seekg(0, std::ios::beg);
  Bytes out(static_cast<std::size_t>(n));
  if (!out.empty()) {
    in.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size()));
    need(static_cast<bool>(in), "read");
  }
  return out;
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

std::array<Byte, 32> require_id() {
  auto secret = crypto::random_secret(32);
  std::array<Byte, 32> out{};
  std::copy_n(secret.view().begin(), 32, out.begin());
  return out;
}

void append_bytes(Bytes& out, View v) { out.insert(out.end(), v.begin(), v.end()); }

crypto::SigningKey load_or_create_link_key(const std::filesystem::path& root, View active_key) {
  const auto sealed_path = root / "keys" / "link.sealed";
  if (std::filesystem::exists(sealed_path)) {
    auto blob = read_all(sealed_path);
    need(blob.size() == 12 + kLinkSeedLen + 16, "link sealed size");
    View nonce{blob.data(), 12};
    View ct{blob.data() + 12, kLinkSeedLen};
    View tag{blob.data() + 12 + kLinkSeedLen, 16};
    auto seed = crypto::open(active_key, nonce, kLinkSeedAad, ct, tag);
    return crypto::SigningKey::import_seed(seed.view());
  }
  auto key = crypto::SigningKey::generate();
  auto seed = key.export_seed();
  need(seed.view().size() == kLinkSeedLen, "link seed length");
  auto nonce_secret = crypto::random_secret(12);
  auto sealed = crypto::seal(active_key, nonce_secret.view(), kLinkSeedAad, seed.view());
  Bytes blob;
  append_bytes(blob, nonce_secret.view());
  append_bytes(blob, sealed.ciphertext);
  append_bytes(blob, sealed.tag);
  write_atomic(sealed_path, blob);
  return key;
}

Bytes encode_link_offer_body(const AccountId& account, const DeviceId& issuer,
                             const std::array<Byte, 32>& offer_id, View verify_key) {
  Bytes body;
  append_bytes(body, View{reinterpret_cast<const Byte*>(kLinkMagic), 8});
  body.push_back(kLinkVersion);
  append_bytes(body, View{account.data(), account.size()});
  append_bytes(body, View{issuer.data(), issuer.size()});
  append_bytes(body, View{offer_id.data(), offer_id.size()});
  need(verify_key.size() == kLinkVerifyKeyLen, "verify key length");
  append_bytes(body, verify_key);
  return body;
}

}  // namespace

struct DevelopmentKeyMaterial::Impl {
  crypto::Secret active{32};
  crypto::Secret history{32};
};

DevelopmentKeyMaterial::DevelopmentKeyMaterial(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
DevelopmentKeyMaterial::~DevelopmentKeyMaterial() = default;
DevelopmentKeyMaterial::DevelopmentKeyMaterial(DevelopmentKeyMaterial&&) noexcept = default;
DevelopmentKeyMaterial& DevelopmentKeyMaterial::operator=(DevelopmentKeyMaterial&&) noexcept = default;

DevelopmentKeyMaterial DevelopmentKeyMaterial::create(const std::filesystem::path& root) {
  need(!std::filesystem::exists(root / "keys"), "key material exists");
  std::filesystem::create_directories(root / "keys");
  auto active = crypto::random_secret(32);
  auto history = crypto::random_secret(32);
  write_atomic(root / "keys" / "active.key", active.view());
  write_atomic(root / "keys" / "history.key", history.view());
  // Marker distinguishes development file keys from future platform wrapping.
  write_atomic(root / "keys" / "protection.txt",
               View{reinterpret_cast<const Byte*>("development-file-keys-v1"), 24});
  auto impl = std::make_unique<Impl>();
  std::copy(active.view().begin(), active.view().end(), impl->active.writable().begin());
  std::copy(history.view().begin(), history.view().end(), impl->history.writable().begin());
  return DevelopmentKeyMaterial{std::move(impl)};
}

DevelopmentKeyMaterial DevelopmentKeyMaterial::open(const std::filesystem::path& root) {
  need(std::filesystem::exists(root / "keys" / "protection.txt"), "missing key protection marker");
  auto marker = read_all(root / "keys" / "protection.txt");
  need(std::string(marker.begin(), marker.end()) == "development-file-keys-v1",
       "unsupported key protection");
  auto active_bytes = read_all(root / "keys" / "active.key");
  auto history_bytes = read_all(root / "keys" / "history.key");
  need(active_bytes.size() == 32 && history_bytes.size() == 32, "key length");
  auto impl = std::make_unique<Impl>();
  std::copy(active_bytes.begin(), active_bytes.end(), impl->active.writable().begin());
  std::copy(history_bytes.begin(), history_bytes.end(), impl->history.writable().begin());
  return DevelopmentKeyMaterial{std::move(impl)};
}

View DevelopmentKeyMaterial::active_key() const { return impl_->active.view(); }
View DevelopmentKeyMaterial::history_key() const { return impl_->history.view(); }

struct Core::Impl {
  std::filesystem::path root;
  bool passphrase_mode = false;
  std::optional<DevelopmentKeyMaterial> file_keys;
  platform::Session session;
  std::optional<storage::Vault> vault;
  Account account{};

  std::filesystem::path account_path() const { return root / "account.bin"; }
  std::filesystem::path contacts_dir() const { return root / "contacts"; }
  std::filesystem::path wrapped_path() const { return root / "keys" / "wrapped.bin"; }

  void persist_account() {
    Bytes blob;
    blob.insert(blob.end(), account.account.begin(), account.account.end());
    blob.insert(blob.end(), account.device.begin(), account.device.end());
    const auto label_bytes = reinterpret_cast<const Byte*>(account.label.data());
    blob.insert(blob.end(), label_bytes, label_bytes + account.label.size());
    write_atomic(account_path(), blob);
  }

  void load_account() {
    auto blob = read_all(account_path());
    need(blob.size() >= 64, "account size");
    std::copy_n(blob.begin(), 32, account.account.begin());
    std::copy_n(blob.begin() + 32, 32, account.device.begin());
    account.label.assign(reinterpret_cast<const char*>(blob.data() + 64), blob.size() - 64);
  }

  void persist_contact(const Contact& contact) {
    Bytes blob;
    blob.insert(blob.end(), contact.peer.begin(), contact.peer.end());
    blob.push_back(static_cast<Byte>(contact.trust));
    const auto label_bytes = reinterpret_cast<const Byte*>(contact.label.data());
    blob.insert(blob.end(), label_bytes, label_bytes + contact.label.size());
    write_atomic(contacts_dir() / (hex(contact.peer) + ".contact"), blob);
  }

  void require_unlocked() const {
    need(vault.has_value(), "client locked");
  }

  View active_key() const {
    if (passphrase_mode) {
      return session.active_key();
    }
    need(file_keys.has_value(), "keys");
    return file_keys->active_key();
  }

  View history_key() const {
    if (passphrase_mode) {
      return session.history_key();
    }
    need(file_keys.has_value(), "keys");
    return file_keys->history_key();
  }
};

Core::Core(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Core::~Core() = default;
Core::Core(Core&&) noexcept = default;
Core& Core::operator=(Core&&) noexcept = default;

Core Core::create(const std::filesystem::path& root, std::string_view label) {
  need(!std::filesystem::exists(root), "client root exists");
  std::filesystem::create_directories(root);
  std::filesystem::create_directories(root / "contacts");
  auto keys = DevelopmentKeyMaterial::create(root);
  // Vault::create exclusively mkdir(0700)s its own directory.
  auto vault = storage::Vault::create(root / "vault", keys.active_key(), keys.history_key());
  auto impl = std::make_unique<Impl>();
  impl->root = root;
  impl->passphrase_mode = false;
  impl->file_keys = std::move(keys);
  impl->vault = std::move(vault);
  impl->account.account = require_id();
  impl->account.device = require_id();
  impl->account.label = std::string(label);
  impl->persist_account();
  return Core{std::move(impl)};
}

Core Core::open(const std::filesystem::path& root) {
  need(std::filesystem::exists(root / "account.bin"), "client missing");
  need(!std::filesystem::exists(root / "keys" / "wrapped.bin"), "use open_with_passphrase");
  auto keys = DevelopmentKeyMaterial::open(root);
  auto vault = storage::Vault::reopen(root / "vault", keys.active_key(), keys.history_key());
  auto impl = std::make_unique<Impl>();
  impl->root = root;
  impl->passphrase_mode = false;
  impl->file_keys = std::move(keys);
  impl->vault = std::move(vault);
  impl->load_account();
  return Core{std::move(impl)};
}

Core Core::create_with_passphrase(const std::filesystem::path& root, View passphrase,
                                  std::string_view label) {
  need(!std::filesystem::exists(root), "client root exists");
  need(!passphrase.empty(), "passphrase");
  std::filesystem::create_directories(root);
  std::filesystem::create_directories(root / "contacts");
  std::filesystem::create_directories(root / "keys");
  auto active = crypto::random_secret(32);
  auto history = crypto::random_secret(32);
  auto wrapped = platform::wrap_with_passphrase(passphrase, active.view(), history.view());
  write_atomic(root / "keys" / "wrapped.bin", wrapped.blob);
  write_atomic(root / "keys" / "protection.txt",
               View{reinterpret_cast<const Byte*>("passphrase-wrap-v1"), 18});
  auto vault = storage::Vault::create(root / "vault", active.view(), history.view());
  auto impl = std::make_unique<Impl>();
  impl->root = root;
  impl->passphrase_mode = true;
  impl->session.unlock(std::move(active), std::move(history));
  impl->vault = std::move(vault);
  impl->account.account = require_id();
  impl->account.device = require_id();
  impl->account.label = std::string(label);
  impl->persist_account();
  return Core{std::move(impl)};
}

Core Core::open_with_passphrase(const std::filesystem::path& root, View passphrase) {
  need(std::filesystem::exists(root / "account.bin"), "client missing");
  need(std::filesystem::exists(root / "keys" / "wrapped.bin"), "missing wrapped keys");
  auto marker = read_all(root / "keys" / "protection.txt");
  need(std::string(marker.begin(), marker.end()) == "passphrase-wrap-v1", "protection marker");
  auto blob = read_all(root / "keys" / "wrapped.bin");
  need(!blob.empty(), "wrapped empty");
  platform::WrappedKeys wrapped;
  wrapped.kind = static_cast<platform::ProtectorKind>(blob[0]);
  wrapped.blob = blob;
  crypto::Secret active(32);
  crypto::Secret history(32);
  platform::unwrap_with_passphrase(passphrase, wrapped, active, history);
  auto vault = storage::Vault::reopen(root / "vault", active.view(), history.view());
  auto impl = std::make_unique<Impl>();
  impl->root = root;
  impl->passphrase_mode = true;
  impl->session.unlock(std::move(active), std::move(history));
  impl->vault = std::move(vault);
  impl->load_account();
  return Core{std::move(impl)};
}

const std::filesystem::path& Core::root() const noexcept { return impl_->root; }
Account Core::account() const { return impl_->account; }

void Core::set_account_label(std::string_view label) {
  impl_->account.label = std::string(label);
  impl_->persist_account();
}

ProtocolStatus Core::status() const {
  ProtocolStatus st;
  if (impl_->passphrase_mode) {
    st.platform = Availability::development_only;
    st.platform_reason = "passphrase Argon2id wrap via sealed-platform; mobile shells outstanding";
  }
  return st;
}

bool Core::unlocked() const noexcept { return impl_ && impl_->vault.has_value(); }

void Core::lock() noexcept {
  if (!impl_ || !impl_->passphrase_mode) {
    return;
  }
  impl_->vault.reset();
  impl_->session.lock();
}

void Core::unlock(View passphrase) {
  need(impl_->passphrase_mode, "not passphrase mode");
  need(!impl_->vault.has_value(), "already unlocked");
  auto blob = read_all(impl_->wrapped_path());
  need(!blob.empty(), "wrapped empty");
  platform::WrappedKeys wrapped;
  wrapped.kind = static_cast<platform::ProtectorKind>(blob[0]);
  wrapped.blob = blob;
  crypto::Secret active(32);
  crypto::Secret history(32);
  platform::unwrap_with_passphrase(passphrase, wrapped, active, history);
  impl_->vault = storage::Vault::reopen(impl_->root / "vault", active.view(), history.view());
  impl_->session.unlock(std::move(active), std::move(history));
}

void Core::upsert_contact(const PeerId& peer, std::string_view label, Trust trust) {
  Contact contact{.peer = peer, .label = std::string(label), .trust = trust};
  std::filesystem::create_directories(impl_->contacts_dir());
  impl_->persist_contact(contact);
}

std::vector<Contact> Core::contacts() const {
  std::vector<Contact> out;
  if (!std::filesystem::exists(impl_->contacts_dir())) {
    return out;
  }
  for (const auto& entry : std::filesystem::directory_iterator(impl_->contacts_dir())) {
    if (!entry.is_regular_file() || entry.path().extension() != ".contact") {
      continue;
    }
    auto blob = read_all(entry.path());
    need(blob.size() >= 33, "contact size");
    Contact contact{};
    std::copy_n(blob.begin(), 32, contact.peer.begin());
    contact.trust = static_cast<Trust>(blob[32]);
    contact.label.assign(reinterpret_cast<const char*>(blob.data() + 33), blob.size() - 33);
    out.push_back(std::move(contact));
  }
  std::sort(out.begin(), out.end(), [](const Contact& a, const Contact& b) {
    return a.label < b.label;
  });
  return out;
}

void Core::enqueue(const Id& op, const Id& stream, std::int64_t expected_revision, View next_state,
                   View wire) {
  impl_->require_unlocked();
  need(!can_send_direct() && !can_send_group(), "messaging gates unexpectedly open");
  // Durable opaque queue only — not a protocol send.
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

void Core::backup_history(const std::filesystem::path& destination) {
  impl_->require_unlocked();
  auto backup_key = crypto::random_secret(32);
  impl_->vault->backup_history(destination, backup_key.view());
  write_atomic(destination / "backup.key", backup_key.view());
  platform::assert_history_backup_only(destination);
}

std::uint32_t Core::import_offline_history(const std::filesystem::path& backup_directory) {
  impl_->require_unlocked();
  platform::assert_history_backup_only(backup_directory);
  need(std::filesystem::exists(backup_directory / "backup.key"), "backup key missing");
  auto key_bytes = read_all(backup_directory / "backup.key");
  need(key_bytes.size() == 32, "backup key length");
  const auto imported =
      impl_->vault->import_history_backup(backup_directory, View{key_bytes.data(), key_bytes.size()});
  // Fresh trust: strip local trust markers. Sessions are not restored (none exist / gates blocked).
  for (auto& contact : contacts()) {
    upsert_contact(contact.peer, contact.label, Trust::unverified);
  }
  write_atomic(impl_->root / "import-fresh-trust.marker",
               View{reinterpret_cast<const Byte*>("offline-history-import-v1"), 26});
  return imported;
}

void Core::export_device_link_offer(const std::filesystem::path& offer_path) {
  impl_->require_unlocked();
  auto link_key = load_or_create_link_key(impl_->root, impl_->active_key());
  const auto verify_key = link_key.export_public();
  const auto offer_id = require_id();
  auto body =
      encode_link_offer_body(impl_->account.account, impl_->account.device, offer_id, verify_key);
  const auto signature = link_key.sign(body, kLinkContext);
  Bytes offer = body;
  append_bytes(offer, View{signature.data(), signature.size()});
  write_atomic(offer_path, offer);
  std::filesystem::create_directories(impl_->root / "links" / "issued");
  write_atomic(impl_->root / "links" / "issued" / (hex(offer_id) + ".offer"),
               View{reinterpret_cast<const Byte*>("issued"), 6});
}

namespace {

struct ParsedOffer {
  AccountId account{};
  DeviceId issuer{};
  std::array<Byte, 32> offer_id{};
  Bytes verify_key;
};

ParsedOffer parse_and_verify_offer(View offer) {
  const std::size_t body_len = 8 + 1 + 32 + 32 + 32 + kLinkVerifyKeyLen;
  need(offer.size() == body_len + kLinkSigLen, "offer size");
  need(std::memcmp(offer.data(), kLinkMagic, 8) == 0, "offer magic");
  need(offer[8] == kLinkVersion, "offer version");
  ParsedOffer parsed{};
  std::copy_n(offer.begin() + 9, 32, parsed.account.begin());
  std::copy_n(offer.begin() + 41, 32, parsed.issuer.begin());
  std::copy_n(offer.begin() + 73, 32, parsed.offer_id.begin());
  parsed.verify_key.assign(offer.begin() + 105,
                           offer.begin() + 105 + static_cast<std::ptrdiff_t>(kLinkVerifyKeyLen));
  View body{offer.data(), body_len};
  View sig{offer.data() + body_len, kLinkSigLen};
  auto vk = crypto::VerificationKey::import_raw(parsed.verify_key);
  need(vk.verify(body, kLinkContext, sig), "offer signature");
  need(parsed.account != parsed.issuer, "account/device distinct");
  return parsed;
}

}  // namespace

void Core::bind_linked_account(const AccountId& account, const DeviceId& issuer,
                               const std::array<Byte, 32>& offer_id, View verify_key,
                               std::string_view label) {
  impl_->account.account = account;
  impl_->account.device = require_id();
  need(impl_->account.device != issuer && impl_->account.device != account, "device id");
  impl_->account.label = std::string(label);
  impl_->persist_account();
  Bytes marker;
  marker.insert(marker.end(), issuer.begin(), issuer.end());
  marker.insert(marker.end(), offer_id.begin(), offer_id.end());
  write_atomic(impl_->root / "linked-from.offer", marker);
  write_atomic(impl_->root / "keys" / "link.verify", verify_key);
}

Core Core::create_from_device_link_offer(const std::filesystem::path& root,
                                        const std::filesystem::path& offer_path,
                                        std::string_view label) {
  need(!std::filesystem::exists(root), "client root exists");
  auto offer_bytes = read_all(offer_path);
  const auto parsed = parse_and_verify_offer(offer_bytes);
  std::filesystem::create_directories(root);
  std::filesystem::create_directories(root / "contacts");
  auto keys = DevelopmentKeyMaterial::create(root);
  auto vault = storage::Vault::create(root / "vault", keys.active_key(), keys.history_key());
  auto impl = std::make_unique<Impl>();
  impl->root = root;
  impl->passphrase_mode = false;
  impl->file_keys = std::move(keys);
  impl->vault = std::move(vault);
  Core core{std::move(impl)};
  core.bind_linked_account(parsed.account, parsed.issuer, parsed.offer_id, parsed.verify_key, label);
  return core;
}

Core Core::create_from_device_link_offer_with_passphrase(const std::filesystem::path& root,
                                                        const std::filesystem::path& offer_path,
                                                        View passphrase, std::string_view label) {
  need(!std::filesystem::exists(root), "client root exists");
  need(!passphrase.empty(), "passphrase");
  auto offer_bytes = read_all(offer_path);
  const auto parsed = parse_and_verify_offer(offer_bytes);
  std::filesystem::create_directories(root);
  std::filesystem::create_directories(root / "contacts");
  std::filesystem::create_directories(root / "keys");
  auto active = crypto::random_secret(32);
  auto history = crypto::random_secret(32);
  auto wrapped = platform::wrap_with_passphrase(passphrase, active.view(), history.view());
  write_atomic(root / "keys" / "wrapped.bin", wrapped.blob);
  write_atomic(root / "keys" / "protection.txt",
               View{reinterpret_cast<const Byte*>("passphrase-wrap-v1"), 18});
  auto vault = storage::Vault::create(root / "vault", active.view(), history.view());
  auto impl = std::make_unique<Impl>();
  impl->root = root;
  impl->passphrase_mode = true;
  impl->session.unlock(std::move(active), std::move(history));
  impl->vault = std::move(vault);
  Core core{std::move(impl)};
  core.bind_linked_account(parsed.account, parsed.issuer, parsed.offer_id, parsed.verify_key, label);
  return core;
}

bool Core::linked_from_offer() const {
  return impl_ && std::filesystem::exists(impl_->root / "linked-from.offer");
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
