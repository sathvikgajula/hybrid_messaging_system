#include "sealed/client.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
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
  storage::AccountMeta meta{};
  meta.account_id = random_id<32>();
  meta.device_id = random_id<32>();
  meta.label = std::string(label);
  vault.init_account_meta(meta);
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
