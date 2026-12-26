#pragma once

#include "sealed/fs_atomic.hpp"
#include "sealed/services.hpp"

#include <cerrno>
#include <filesystem>
#include <stdexcept>
#include <sys/stat.h>

namespace sealed::preview {

struct MailboxStores {
  mailbox::Node mailbox;
  services::ShardStore shards;
};

// Distinguish preview stores created with Unix time from the old fixture epoch.
// This local format marker assumes trusted operator storage. It is not attestation.
inline MailboxStores open_mailbox_stores(const std::filesystem::path& root,
                                         const mailbox::NodeId& id,
                                         std::uint64_t max_shard_bytes) {
  namespace fs = std::filesystem;
  const auto marker = root / "unix-time-v1";
  const auto mail = root / "mailbox";
  const auto shards = root / "shardstore";
  const crypto::Bytes expected(id.begin(), id.end());
  if (::mkdir(root.c_str(), 0700) == 0) {
    auto mb = mailbox::Node::provision(mail, id);
    auto store = services::ShardStore::open_or_create(shards, id, max_shard_bytes);
    // Publish last. An interrupted first boot must never trigger automatic repair.
    fs_atomic::write_file_atomic(marker, expected);
    return {std::move(mb), std::move(store)};
  }
  if (errno != EEXIST) throw std::runtime_error("cannot create private mailbox data directory");
  auto directory = [](const fs::path& path) { return fs::is_directory(fs::symlink_status(path)); };
  auto regular = [](const fs::path& path) { return fs::is_regular_file(fs::symlink_status(path)); };
  // Check both stores before opening SQLite or allowing shard key generation.
  if (!directory(root) || !regular(marker) ||
      fs_atomic::read_file_bounded_no_symlink(marker, expected.size()) != expected ||
      !directory(mail) || !directory(mail / "objects") || !directory(mail / "staging") ||
      !regular(mail / "mailbox.db") || !regular(mail / "receipt.key") ||
      !regular(mail / "node.key") || !regular(mail / ".lock") ||
      !directory(shards) || !directory(shards / "shards") || !regular(shards / "shard.key") ||
      !regular(shards / "shard.pub") || !regular(shards / "shard_caps.bin")) {
    throw std::runtime_error("legacy or incomplete mailbox data refused pending review");
  }
  return {mailbox::Node::reopen(mail, id),
          services::ShardStore::open_or_create(shards, id, max_shard_bytes)};
}

}  // namespace sealed::preview
