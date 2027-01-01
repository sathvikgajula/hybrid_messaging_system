#pragma once

// Shared by both desktop frontends. Acquire preview-seq before the outbox
// lock, release both before transport and never attempt to regenerate a wire.
#include "sealed/client.hpp"
#include "sealed/dispatch_capacity.h"
#include "sealed/fs_atomic.hpp"
#include "sealed/outbox_codec.hpp"

#include <algorithm>
#include <filesystem>
#include <functional>
#include <limits>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace sealed::preview_transport {
inline std::uint64_t load_seq(const std::filesystem::path& path) {
  std::error_code ec;
  if (!std::filesystem::exists(path, ec)) {
    return 0;
  }
  const auto raw = fs_atomic::read_file_bounded_no_symlink(path, 64);
  std::string s(reinterpret_cast<const char*>(raw.data()), raw.size());
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) {
    s.pop_back();
  }
  if (s.empty()) return 0;
  std::size_t pos = 0;
  const auto v = std::stoull(s, &pos, 10);
  if (pos != s.size()) {
    throw std::runtime_error("corrupt sequence counter file");
  }
  return static_cast<std::uint64_t>(v);
}

inline InboxPoll inbox_poll(const client::Core& core, const client::DeviceId& peer,
                            const std::filesystem::path& legacy_cursor, std::uint64_t round,
                            unsigned budget) {
  auto progress = core.inbox_progress(peer);
  if (!progress) {
    // Only the first confirmed receive migrates the previous file cursor.
    const auto type = std::filesystem::symlink_status(legacy_cursor).type();
    std::uint64_t start = 0;
    if (type != std::filesystem::file_type::not_found) {
      if (type != std::filesystem::file_type::regular) throw std::runtime_error("unsafe inbox cursor");
      const auto raw = fs_atomic::read_file_bounded_no_symlink(legacy_cursor, 64);
      std::string digits(raw.begin(), raw.end());
      if (digits.ends_with('\n')) digits.pop_back();
      if (digits.empty() || digits.find_first_not_of("0123456789") != std::string::npos)
        throw std::runtime_error("invalid inbox cursor");
      start = std::stoull(digits);
    }
    progress = storage::InboxProgress{start, {}};
  }
  return InboxPoll(*progress, round, budget);
}

inline void store_seq(const std::filesystem::path& path, std::uint64_t v) {
  if (v == std::numeric_limits<std::uint64_t>::max()) {
    throw std::runtime_error("sequence counter overflow (UINT64_MAX refused)");
  }
  if (path.has_parent_path()) {
    std::filesystem::create_directories(path.parent_path());
  }
  const std::string s = std::to_string(v) + "\n";
  fs_atomic::write_file_atomic(
      path,
      {reinterpret_cast<const crypto::Byte*>(s.data()), s.size()}, 0600U, 64);
}

inline std::string hex_encode(sealed::crypto::View v) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(v.size() * 2);
  for (auto b : v) {
    out.push_back(kHex[b >> 4]);
    out.push_back(kHex[b & 0x0f]);
  }
  return out;
}

template <std::size_t N>
std::array<sealed::crypto::Byte, N> parse_hex_fixed(std::string_view hex) {
  if (hex.size() != N * 2) {
    throw std::runtime_error("invalid hex identifier length");
  }
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    throw std::runtime_error("invalid hex character");
  };
  std::array<sealed::crypto::Byte, N> out{};
  for (std::size_t i = 0; i < N; ++i) {
    out[i] = static_cast<sealed::crypto::Byte>((nib(hex[2 * i]) << 4) | nib(hex[2 * i + 1]));
  }
  return out;
}

// A complete directory scan only proves which files are present. Also check
// what the vault expects, under the same queue lock, before acting on a scan.
inline void check_bound_files(const client::Core& core,
                              const std::vector<outbox::PendingOutboxEntry>& entries) {
  std::vector<storage::OutboxFile> files;
  files.reserve(entries.size());
  for (const auto& entry : entries) files.push_back({entry.peer, entry.seq, entry.wire});
  core.require_outbox_files(files);
}

inline auto check_bindings(const client::Core& core) {
  return [&core](const auto& entries) { check_bound_files(core, entries); };
}

// Read the conversation, when requested, before releasing the same queue
// lock used to validate every active peer, sequence and encrypted file.
inline std::vector<outbox::PendingOutboxEntry> validated_outbox(
    const client::Core& core, const std::filesystem::path& dir,
    std::set<client::DeviceId>* held = nullptr, const std::function<void()>& on_snapshot = {}) {
  std::vector<bool> retired;
  auto entries = outbox::PendingWireOutbox::list_entries(
      dir, std::nullopt, [&](const auto& snapshot) {
        check_bound_files(core, snapshot);
        if (on_snapshot) on_snapshot();
        std::set<client::DeviceId> checked;
        for (const auto& entry : snapshot) {
          const auto state = core.outbox_state(entry.peer, entry.seq, entry.wire);
          if (held && state != storage::OutboxState::retired &&
              (state == storage::OutboxState::held ||
               (checked.insert(entry.peer).second && core.peer_key_changed(entry.peer))))
            held->insert(entry.peer);
          retired.push_back(state == storage::OutboxState::retired);
        }
      });
  for (std::size_t i = entries.size(); i-- > 0;)
    if (retired[i]) entries.erase(entries.begin() + static_cast<std::ptrdiff_t>(i));
  return entries;
}

struct ConversationSnapshot {
  std::vector<client::DirectMessage> messages;
  std::optional<outbox::OutboxUsage> usage;
  bool held = false;

  std::string_view local_status(const client::DirectMessage& m) const {
    using State = storage::MessageDispatch::State;
    if (m.dispatch.state == State::cancelled) return "cancelled";
    if (!usage) return "unavailable";
    switch (m.dispatch.state) {
      case State::pending: return "pending";
      case State::bound: return held ? "held" : "queued";
      case State::retired: return "not_queued";
      default: return "unknown";
    }
  }
};

inline ConversationSnapshot conversation_snapshot(const client::Core& core,
    const std::filesystem::path& dir, const client::DeviceId& peer,
    std::size_t limit = 200, bool recovery_blocked = false) {
  ConversationSnapshot result;
  if (!recovery_blocked) {
    try {
      std::set<client::DeviceId> held;
      const auto entries = validated_outbox(core, dir, &held, [&] {
        result.messages = core.d2b_conversation_messages(peer, limit);
      });
      // An absent directory has no lock and a concurrent ACK can retire a
      // slot. Only report a binding present in the validated snapshot.
      std::set<std::uint64_t> verified_sequences;
      for (const auto& entry : entries)
        if (entry.peer == peer) verified_sequences.insert(entry.seq);
      for (const auto& m : result.messages)
        if (m.dispatch.state == storage::MessageDispatch::State::bound &&
            !verified_sequences.contains(m.dispatch.seq)) return result;
      result.usage = outbox::PendingWireOutbox::summarize(entries, peer);
      result.held = held.contains(peer);
      return result;
    } catch (const std::exception&) {
      // Queue failure must not suppress readable history or imply delivery.
    }
  }
  result.messages = core.d2b_conversation_messages(peer, limit);
  return result;
}

class DesktopDispatch {
  using Queue = outbox::PendingWireOutbox;
  client::Core& core;
  std::filesystem::path vault_root, outbox_dir;

  std::set<std::string> load_dispatched_msg_ids_locked() const {
    std::set<std::string> ids;
    const auto p = vault_root / "preview-seq" / "dispatched_msg_ids.txt";
    const auto type = std::filesystem::symlink_status(p).type();
    if (type == std::filesystem::file_type::not_found) return ids;
    if (type != std::filesystem::file_type::regular)
      throw std::runtime_error("Unsafe dispatch record");
    constexpr std::size_t row = SEALED_DISPATCH_ROW;
    const auto raw = sealed::fs_atomic::read_file_bounded_no_symlink(p, SEALED_DISPATCH_IDS * row);
    if (raw.empty() || raw.size() % row != 0)
      throw std::runtime_error("Incomplete dispatch record");
    for (std::size_t i = 0; i < raw.size(); i += row) {
      const std::string id(reinterpret_cast<const char*>(raw.data() + i), row - 1);
      if (raw[i + row - 1] != '\n' || id.find_first_not_of("0123456789abcdef") != std::string::npos ||
          !ids.insert(id).second)
        throw std::runtime_error("Invalid dispatch record");
    }
    return ids;
  }

  // Keep unknown, cancelled and unacknowledged IDs. The vault only returns
  // positive matches from outgoing rows with a verified delivery ACK.
  bool make_dispatch_space_locked(std::set<std::string>& ids) const {
    if (sealed_dispatch_size_after_insert(ids.size(), 0)) return true;
    std::vector<sealed::client::Id> candidates;
    candidates.reserve(ids.size());
    for (const auto& id : ids) candidates.push_back(parse_hex_fixed<16>(id));
    const auto confirmed = core.d2b_acknowledged_ids(candidates);
    const auto next = sealed_dispatch_size_after_insert(ids.size(), confirmed.size());
    if (!next) return false;
    for (const auto& id : confirmed) {
      if (ids.erase(hex_encode(id)) != 1) throw std::runtime_error("Dispatch ACK mismatch");
    }
    return ids.size() == next - 1;
  }

  // Called with the dispatch lock held. The queue lock protects selection
  // through both metadata writes, including after a partial previous attempt.
  std::optional<std::uint64_t> queue_committed_wire_locked(
      const sealed::client::DeviceId& peer, const std::string& mid, sealed::crypto::View wire,
      std::set<std::string>& ids) {
    const auto seq_path = vault_root / "preview-seq" / (hex_encode(peer) + ".out");
    const bool receipt = sealed::direct::inspect_wire_kind(wire) == sealed::direct::WireKind::delivery_ack;
    std::optional<std::uint64_t> selected;
    Queue::recover_committed(
        outbox_dir, peer, wire,
        [&](bool queued) -> std::optional<std::uint64_t> {
          // A page read outside the queue lock may have been cancelled or ACKed.
          const auto pending = core.pending_handoff_id(peer, wire);
          if (!pending) return std::nullopt;
          if (hex_encode(*pending) != mid) throw std::runtime_error("Dispatch ID mismatch");
          if (!receipt && ids.contains(mid) && !queued) {
            // Dispatch was recorded but the original file is gone. Never
            // assign a second sequence to an uncertain earlier submission.
            core.retire_outbox(peer, wire, false);
            return std::nullopt;
          }
          if (!receipt && !ids.contains(mid) && !make_dispatch_space_locked(ids)) {
            // A vault-only send can wait while the existing queue drains.
            // A queued wire without a dispatch record must stay put.
            if (queued) throw std::runtime_error("Dispatch record full");
            throw Queue::Full("Dispatch record full");
          }
          return std::max(core.next_outbox_seq(peer), sealed::preview_transport::load_seq(seq_path));
        },
        [&](std::uint64_t seq, std::uint64_t next) {
          sealed::preview_transport::store_seq(seq_path, next);
          if (!receipt) {
            ids.insert(mid);
            std::ostringstream oss;
            for (const auto& id : ids) oss << id << "\n";
            const auto str = oss.str();
            sealed::fs_atomic::write_file_atomic(
                vault_root / "preview-seq" / "dispatched_msg_ids.txt",
                {reinterpret_cast<const sealed::crypto::Byte*>(str.data()), str.size()}, 0600);
          }
          core.bind_outbox(peer, seq, wire);
          selected = seq;
        });
    return selected;
  }

 public:
  DesktopDispatch(client::Core& client, const std::filesystem::path& root)
      : core(client), vault_root(root), outbox_dir(root / "preview-outbox") {}

  std::size_t recover() {
    std::size_t recovered = 0;
    sealed::outbox::OutboxLock dispatch(vault_root / "preview-seq");
    auto ids = load_dispatched_msg_ids_locked();
    // Repair already staged files first, even behind a full per-peer queue
    // or a backlog of vault-only sends. Only an exact match may be adopted.
    for (const auto& entry : Queue::list_entries(outbox_dir, std::nullopt, check_bindings(core))) {
      const auto mid = core.pending_handoff_id(entry.peer, entry.wire);
      if (mid && queue_committed_wire_locked(entry.peer, hex_encode(*mid), entry.wire, ids))
        ++recovered;
    }
    Queue::remove_retired(outbox_dir, [&](const auto& entry) {
      return core.outbox_state(entry.peer, entry.seq, entry.wire) != sealed::storage::OutboxState::retired;
    });
    for (const auto& session : core.d2b_sessions()) {
      const auto& peer = session.peer_device;
      try {
        for (;;) {
          const auto batch = core.pending_handoffs(peer);
          if (batch.empty()) break;
          for (const auto& item : batch) {
            if (queue_committed_wire_locked(peer, hex_encode(item.msg_id), item.wire, ids))
              ++recovered;
          }
        }
      } catch (const Queue::Full&) {
        // Leave the rest indexed for a later drain. Other peers may have room.
        continue;
      }
    }
    return recovered;
  }

  std::pair<client::DirectSendResult, std::uint64_t> send(
      const client::DeviceId& peer, crypto::View payload, std::optional<crypto::View> bundle,
      bool& recovery_blocked) {
    outbox::OutboxLock dispatch(vault_root / "preview-seq");
    auto ids = load_dispatched_msg_ids_locked();
    if (!make_dispatch_space_locked(ids)) throw std::runtime_error("Dispatch record full");
    if (!core.pending_handoffs(peer).empty())
      throw std::runtime_error("Earlier messages are waiting for outbox space");
    const auto cursor = vault_root / "preview-seq" / (hex_encode(peer) + ".out");
    const auto next = Queue::next_seq_for(outbox_dir, peer, std::max(core.next_outbox_seq(peer), load_seq(cursor)),
                                          std::nullopt, check_bindings(core));
    Queue::check_admission(outbox_dir, peer, next, payload.size() + 16384);
    auto sent = core.d2b_send_message(peer, payload, bundle);
    recovery_blocked = true;
    const auto selected = queue_committed_wire_locked(peer, hex_encode(sent.msg_id), sent.wire, ids);
    if (!selected) throw std::runtime_error("Dispatch ID already present");
    recovery_blocked = false;
    return {std::move(sent), *selected};
  }
};
}  // namespace sealed::preview_transport
