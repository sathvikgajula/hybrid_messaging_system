#pragma once

// Hardened, cross-platform, crash-safe durable pending wire outbox for opaque
// already-encrypted D2b wires (`SLD2I` / `SLD2M` / `SLD2A`).
//
// Security & Crash-Consistency Invariants (Phase 2 / inherited COR-04 #37 -> #76, #78):
// - Stores ONLY opaque already-encrypted ciphertext + routing metadata (zero plaintext, zero keys).
// - Explicitly distinguishes:
//     * `SPWO1`: unkeyed SHA-256 corruption checksum (detects accidental disk bit-rot/truncation ONLY;
//       does NOT defend against a local attacker who rewrites both payload and checksum).
//     * `SPWO2`: keyed HMAC-SHA-384 authenticated tag (48 B) using a caller-supplied 32-byte secret key
//       (detects local disk tampering, peer/seq substitution, and truncation).
// - Symlink-safe & permission-hardened: rejects symlinked outbox directories and entry files
//   (`lstat` / `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT`), creates directory `0700`, writes
//   atomically via `fs_atomic::write_file_atomic` (`0600` + fsync file + fsync parent dir), and
//   reads exclusively via `fs_atomic::read_file_bounded_no_symlink` (no unchecked `std::ifstream`).
// - Cross-process OS exclusive writer lock (`OutboxLock`: POSIX `flock(LOCK_EX|LOCK_NB)` /
//   Win32 `CreateFileW(..., dwShareMode=0, ...)`), refusing concurrent writers fail-closed.
// - Bounded admission WITHOUT silent FIFO eviction of unresolved wires:
//     * `kMaxEntries = 256` global queued wires
//     * `kMaxEntriesPerPeer = 64` per-peer quota (prevents one offline peer starving others)
//     * `kMaxTotalBytes = 16 MiB` total queued disk bytes
//     * `kMaxWireBytes = 1 MiB` single wire limit
//     * Monotonic sequence overflow guard (`seq == UINT64_MAX` rejected)
// - Idempotent write-ahead: re-enqueuing the exact identical `(peer, seq, wire)` succeeds
//   idempotently; attempting to overwrite an existing `(peer, seq)` with DIFFERENT wire bytes
//   fails closed (prevents silent overwrite / equivocation across crashes).

#include "sealed/crypto.hpp"
#include "sealed/fs_atomic.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace sealed::outbox {

struct PendingOutboxEntry {
  std::array<crypto::Byte, 32> peer{};
  std::uint64_t seq = 0;
  crypto::Bytes wire;
  bool authenticated_mac = false;  // true for SPWO2 (HMAC-SHA-384), false for SPWO1 (SHA-256 checksum)
};

struct OutboxFlushResult {
  std::size_t flushed = 0;
  std::size_t remaining = 0;
  std::size_t corrupted = 0;
  bool unavailable = false;  // No complete snapshot. No delivery was attempted.
  std::string last_error;
};

struct OutboxUsage {
  std::size_t total_entries = 0;
  std::size_t peer_entries = 0;
  std::size_t total_bytes = 0;
};

// Cross-process exclusive OS writer lock for an outbox directory.
class OutboxLock {
 public:
  explicit OutboxLock(const std::filesystem::path& outbox_dir) {
    ensure_safe_directory(outbox_dir);
    lock_path_ = outbox_dir / ".outbox.lock";
#if defined(_WIN32)
    const DWORD attrs = ::GetFileAttributesW(lock_path_.wstring().c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
      throw std::runtime_error("outbox lock reparse point rejected");
    }
    handle_ = ::CreateFileW(lock_path_.wstring().c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                            OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                            nullptr);
    if (handle_ == INVALID_HANDLE_VALUE) {
      throw std::runtime_error("outbox concurrent writer lock held");
    }
#else
    struct stat st {};
    if (::lstat(lock_path_.c_str(), &st) == 0 && S_ISLNK(st.st_mode)) {
      throw std::runtime_error("outbox lock symlink rejected");
    }
    fd_ = ::open(lock_path_.c_str(), O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd_ < 0) {
      throw std::runtime_error("outbox lock open failed");
    }
    if (::flock(fd_, LOCK_EX | LOCK_NB) != 0) {
      ::close(fd_);
      fd_ = -1;
      throw std::runtime_error("outbox concurrent writer lock held");
    }
#endif
  }

  OutboxLock(const OutboxLock&) = delete;
  OutboxLock& operator=(const OutboxLock&) = delete;

  OutboxLock(OutboxLock&& o) noexcept : lock_path_(std::move(o.lock_path_)) {
#if defined(_WIN32)
    handle_ = o.handle_;
    o.handle_ = INVALID_HANDLE_VALUE;
#else
    fd_ = o.fd_;
    o.fd_ = -1;
#endif
  }

  ~OutboxLock() {
#if defined(_WIN32)
    if (handle_ != INVALID_HANDLE_VALUE) {
      ::CloseHandle(handle_);
      handle_ = INVALID_HANDLE_VALUE;
    }
#else
    if (fd_ >= 0) {
      (void)::flock(fd_, LOCK_UN);
      ::close(fd_);
      fd_ = -1;
    }
#endif
  }

  static void ensure_safe_directory(const std::filesystem::path& dir) {
    if (dir.empty()) {
      throw std::runtime_error("outbox directory path empty");
    }
#if defined(_WIN32)
    const DWORD attrs = ::GetFileAttributesW(dir.wstring().c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
      throw std::runtime_error("outbox directory reparse point rejected");
    }
    std::filesystem::create_directories(dir);
    const DWORD attrs2 = ::GetFileAttributesW(dir.wstring().c_str());
    if (attrs2 == INVALID_FILE_ATTRIBUTES || (attrs2 & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
      throw std::runtime_error("outbox directory verification failed");
    }
#else
    struct stat st {};
    if (::lstat(dir.c_str(), &st) == 0) {
      if (S_ISLNK(st.st_mode)) {
        throw std::runtime_error("outbox directory symlink rejected");
      }
      if (!S_ISDIR(st.st_mode)) {
        throw std::runtime_error("outbox path is not a directory");
      }
    } else if (errno == ENOENT) {
      std::filesystem::create_directories(dir);
      (void)::chmod(dir.c_str(), 0700);
      if (::lstat(dir.c_str(), &st) != 0 || S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
        throw std::runtime_error("outbox directory verification failed");
      }
    } else {
      throw std::runtime_error("outbox directory lstat failed");
    }
#endif
  }

 private:
  std::filesystem::path lock_path_;
#if defined(_WIN32)
  HANDLE handle_ = INVALID_HANDLE_VALUE;
#else
  int fd_ = -1;
#endif
};

class PendingWireOutbox {
 public:
  static constexpr std::size_t kMaxEntries = 256;
  using SnapshotCheck = std::function<void(const std::vector<PendingOutboxEntry>&)>;
  static constexpr std::size_t kMaxEntriesPerPeer = 64;
  static constexpr std::size_t kMaxWireBytes = 1024 * 1024;
  static constexpr std::size_t kMaxTotalBytes = 16 * 1024 * 1024;
  static constexpr std::size_t kHeaderBytes = 5 + 32 + 8 + 4;
  static constexpr std::size_t kChecksumBytes = 32;  // SPWO1 unkeyed SHA-256 corruption checksum
  static constexpr std::size_t kMacBytes = 48;       // SPWO2 keyed HMAC-SHA-384 authenticated tag
  static constexpr std::size_t kMaxRecordBytes = kHeaderBytes + kMaxWireBytes + kMacBytes;

  // SPWO1: unkeyed SHA-256 corruption checksum (accidental disk corruption detection ONLY).
  static crypto::Bytes encode_entry(const std::array<crypto::Byte, 32>& peer, std::uint64_t seq,
                                    crypto::View wire) {
    if (seq == std::numeric_limits<std::uint64_t>::max()) {
      throw std::runtime_error("pending outbox sequence overflow (UINT64_MAX refused)");
    }
    if (wire.empty() || wire.size() > kMaxWireBytes) {
      throw std::runtime_error("pending outbox wire empty or exceeds 1 MiB limit");
    }
    crypto::Bytes out;
    out.reserve(kHeaderBytes + wire.size() + kChecksumBytes);
    const char magic[5] = {'S', 'P', 'W', 'O', '1'};
    out.insert(out.end(), reinterpret_cast<const crypto::Byte*>(magic),
               reinterpret_cast<const crypto::Byte*>(magic) + 5);
    out.insert(out.end(), peer.begin(), peer.end());
    for (int i = 7; i >= 0; --i) {
      out.push_back(static_cast<crypto::Byte>((seq >> (8 * i)) & 0xff));
    }
    const auto len = static_cast<std::uint32_t>(wire.size());
    for (int i = 3; i >= 0; --i) {
      out.push_back(static_cast<crypto::Byte>((len >> (8 * i)) & 0xff));
    }
    out.insert(out.end(), wire.begin(), wire.end());
    const auto dig = crypto::sha256(out);
    out.insert(out.end(), dig.begin(), dig.end());
    return out;
  }

  // SPWO2: keyed HMAC-SHA-384 authenticated entry (detects tampering & peer/seq substitution).
  static crypto::Bytes encode_authenticated_entry(const std::array<crypto::Byte, 32>& peer,
                                                  std::uint64_t seq, crypto::View wire,
                                                  crypto::View mac_key) {
    if (mac_key.size() < 32) {
      throw std::runtime_error("pending outbox MAC key must be at least 32 bytes");
    }
    if (seq == std::numeric_limits<std::uint64_t>::max()) {
      throw std::runtime_error("pending outbox sequence overflow (UINT64_MAX refused)");
    }
    if (wire.empty() || wire.size() > kMaxWireBytes) {
      throw std::runtime_error("pending outbox wire empty or exceeds 1 MiB limit");
    }
    crypto::Bytes out;
    out.reserve(kHeaderBytes + wire.size() + kMacBytes);
    const char magic[5] = {'S', 'P', 'W', 'O', '2'};
    out.insert(out.end(), reinterpret_cast<const crypto::Byte*>(magic),
               reinterpret_cast<const crypto::Byte*>(magic) + 5);
    out.insert(out.end(), peer.begin(), peer.end());
    for (int i = 7; i >= 0; --i) {
      out.push_back(static_cast<crypto::Byte>((seq >> (8 * i)) & 0xff));
    }
    const auto len = static_cast<std::uint32_t>(wire.size());
    for (int i = 3; i >= 0; --i) {
      out.push_back(static_cast<crypto::Byte>((len >> (8 * i)) & 0xff));
    }
    out.insert(out.end(), wire.begin(), wire.end());
    const auto tag = crypto::hmac_sha384(mac_key, out);
    out.insert(out.end(), tag.begin(), tag.end());
    return out;
  }

  // Decode SPWO1 (unkeyed corruption checksum only). Refuses SPWO2 without MAC key!
  static PendingOutboxEntry decode_entry(crypto::View raw) {
    if (raw.size() < kHeaderBytes + 1 + kChecksumBytes ||
        raw.size() > kHeaderBytes + kMaxWireBytes + kChecksumBytes) {
      throw std::runtime_error("pending outbox SPWO1 record size invalid");
    }
    static constexpr crypto::Byte kMagic[5] = {'S', 'P', 'W', 'O', '1'};
    if (!crypto::ct_equal(raw.first(5), kMagic)) {
      throw std::runtime_error("pending outbox SPWO1 magic invalid");
    }
    const auto body = raw.first(raw.size() - kChecksumBytes);
    const auto expected_dig = crypto::sha256(body);
    if (!crypto::ct_equal(raw.last(kChecksumBytes), expected_dig)) {
      throw std::runtime_error("pending outbox SPWO1 corruption checksum mismatch");
    }
    return parse_body(body, false);
  }

  // Decode SPWO2 (keyed HMAC-SHA-384). Refuses SPWO1 downgrade when authentication is required!
  static PendingOutboxEntry decode_authenticated_entry(crypto::View raw, crypto::View mac_key) {
    if (mac_key.size() < 32) {
      throw std::runtime_error("pending outbox MAC key must be at least 32 bytes");
    }
    if (raw.size() < kHeaderBytes + 1 + kMacBytes ||
        raw.size() > kHeaderBytes + kMaxWireBytes + kMacBytes) {
      throw std::runtime_error("pending outbox SPWO2 record size invalid");
    }
    static constexpr crypto::Byte kMagic[5] = {'S', 'P', 'W', 'O', '2'};
    if (!crypto::ct_equal(raw.first(5), kMagic)) {
      throw std::runtime_error("pending outbox SPWO2 magic invalid (downgrade refused)");
    }
    const auto body = raw.first(raw.size() - kMacBytes);
    const auto expected_tag = crypto::hmac_sha384(mac_key, body);
    if (!crypto::ct_equal(raw.last(kMacBytes), expected_tag)) {
      throw std::runtime_error("pending outbox SPWO2 HMAC-SHA-384 verification failed");
    }
    return parse_body(body, true);
  }

  static std::string entry_filename(const std::array<crypto::Byte, 32>& peer, std::uint64_t seq) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string name;
    name.reserve(64 + 1 + 20 + 5);
    for (auto b : peer) {
      name.push_back(kHex[b >> 4]);
      name.push_back(kHex[b & 0x0f]);
    }
    name.push_back('-');
    std::string seq_s = std::to_string(seq);
    if (seq_s.size() < 20) {
      name.append(20 - seq_s.size(), '0');
    }
    name.append(seq_s);
    name.append(".wire");
    return name;
  }

  static OutboxUsage usage(const std::filesystem::path& outbox_dir,
                           std::optional<std::array<crypto::Byte, 32>> peer_filter = std::nullopt,
                           std::optional<crypto::View> mac_key = std::nullopt) {
    OutboxUsage u{};
    std::error_code ec;
    if (!std::filesystem::exists(outbox_dir, ec)) return u;
    OutboxLock::ensure_safe_directory(outbox_dir);
    for (const auto& ent : std::filesystem::directory_iterator(outbox_dir, ec)) {
      if (ent.is_symlink()) continue;
      if (!ent.is_regular_file() || ent.path().extension() != ".wire") continue;
      ++u.total_entries;
      const auto fsz = ent.file_size(ec);
      if (!ec) u.total_bytes += static_cast<std::size_t>(fsz);
      if (peer_filter.has_value()) {
        try {
          const auto raw = fs_atomic::read_file_bounded_no_symlink(ent.path(), kMaxRecordBytes);
          const auto decoded = mac_key.has_value()
                                   ? decode_authenticated_entry(raw, *mac_key)
                                   : decode_entry(raw);
          if (decoded.peer == *peer_filter) ++u.peer_entries;
        } catch (...) {
          // Count unreadable/corrupt entries against prefix match if filename matches peer hex
          const auto fn = ent.path().filename().string();
          const auto pfx = entry_filename(*peer_filter, 0).substr(0, 64);
          if (fn.size() >= 64 && fn.compare(0, 64, pfx) == 0) ++u.peer_entries;
        }
      }
    }
    return u;
  }

  static std::size_t pending_count(const std::filesystem::path& outbox_dir) {
    return usage(outbox_dir).total_entries;
  }

  static std::uint64_t next_seq_for(const std::filesystem::path& outbox_dir,
                                    const std::array<crypto::Byte, 32>& peer,
                                    std::uint64_t persisted_seq,
                                    std::optional<crypto::View> mac_key = std::nullopt,
                                    const SnapshotCheck& check = {}) {
    if (persisted_seq == std::numeric_limits<std::uint64_t>::max()) {
      throw std::runtime_error("pending outbox sequence overflow (UINT64_MAX)");
    }
    std::uint64_t next = persisted_seq;
    for (const auto& e : list_entries(outbox_dir, mac_key, check)) {
      // The decoder rejects UINT64_MAX before this increment.
      if (e.peer == peer && e.seq >= next) next = e.seq + 1;
    }
    return next;
  }

  // Pre-admission check BEFORE advancing D2b ratchet state: verifies OS writer lock
  // availability, sequence bounds, and global/per-peer/byte quotas without modifying disk.
  static void check_admission(const std::filesystem::path& outbox_dir,
                              const std::array<crypto::Byte, 32>& peer,
                              std::uint64_t seq, std::size_t estimated_wire_bytes,
                              std::optional<crypto::View> mac_key = std::nullopt,
                              std::size_t max_entries = kMaxEntries,
                              std::size_t max_per_peer = kMaxEntriesPerPeer,
                              std::size_t max_total_bytes = kMaxTotalBytes) {
    if (seq == std::numeric_limits<std::uint64_t>::max()) {
      throw std::runtime_error("pending outbox sequence overflow (UINT64_MAX refused)");
    }
    if (estimated_wire_bytes == 0 || estimated_wire_bytes > kMaxWireBytes) {
      throw std::runtime_error("pending outbox wire size exceeds 1 MiB limit");
    }
    OutboxLock lock(outbox_dir);
    const std::size_t overhead = kHeaderBytes + (mac_key.has_value() ? kMacBytes : kChecksumBytes);
    const auto cur = summarize(read_locked(outbox_dir, mac_key), peer);
    if (cur.total_entries >= max_entries) {
      throw std::runtime_error("pending outbox global entry quota exceeded (no FIFO eviction)");
    }
    if (cur.peer_entries >= max_per_peer) {
      throw std::runtime_error("pending outbox per-peer entry quota exceeded (no FIFO eviction)");
    }
    if (cur.total_bytes + estimated_wire_bytes + overhead > max_total_bytes) {
      throw std::runtime_error("pending outbox total byte quota exceeded (no FIFO eviction)");
    }
  }

  // Enqueue with cross-process exclusive OS lock, count + per-peer + total byte quotas,
  // idempotency on exact retry, and fail-closed refusal on conflicting overwrite.
  static std::filesystem::path enqueue(const std::filesystem::path& outbox_dir,
                                       const std::array<crypto::Byte, 32>& peer,
                                       std::uint64_t seq, crypto::View wire,
                                       std::optional<crypto::View> mac_key = std::nullopt,
                                       std::size_t max_entries = kMaxEntries,
                                       std::size_t max_per_peer = kMaxEntriesPerPeer,
                                       std::size_t max_total_bytes = kMaxTotalBytes) {
    OutboxLock lock(outbox_dir);
    const auto encoded = mac_key.has_value()
                             ? encode_authenticated_entry(peer, seq, wire, *mac_key)
                             : encode_entry(peer, seq, wire);
    const auto dest = outbox_dir / entry_filename(peer, seq);
    if (std::filesystem::exists(dest)) {
      const auto existing_raw = fs_atomic::read_file_bounded_no_symlink(dest, kMaxRecordBytes);
      if (existing_raw.size() == encoded.size() && crypto::ct_equal(existing_raw, encoded)) {
        return dest;  // Exact idempotent retry
      }
      throw std::runtime_error(
          "pending outbox conflict: refusing overwrite of existing (peer, seq) with different wire");
    }
    append_locked(dest, encoded, summarize(read_locked(outbox_dir, mac_key), peer),
                  max_entries, max_per_peer, max_total_bytes);
    return dest;
  }

  struct Full : std::runtime_error { using std::runtime_error::runtime_error; };

  // Recover a committed wire after a crash on either side of enqueue. Read
  // the dispatch record and publish the repaired cursor under the same lock
  // as the complete queue scan. Neither callback may re-enter the queue.
  template <class LoadCursor, class Record>
  static bool recover_committed(const std::filesystem::path& outbox_dir,
                                const std::array<crypto::Byte, 32>& peer, crypto::View wire,
                                LoadCursor&& load_cursor, Record&& record,
                                std::optional<crypto::View> mac_key = std::nullopt,
                                const SnapshotCheck& check = {}) {
    OutboxLock lock(outbox_dir);
    const auto entries = read_locked(outbox_dir, mac_key);
    if (check) check(entries);
    std::uint64_t next = 0;
    std::optional<std::uint64_t> match;
    for (const auto& entry : entries) {
      if (entry.peer != peer) continue;
      next = std::max(next, entry.seq + 1);
      if (entry.wire.size() == wire.size() && crypto::ct_equal(entry.wire, wire)) {
        if (match) throw std::runtime_error("ambiguous duplicate outbox records");
        match = entry.seq;
      }
    }
    const std::optional<std::uint64_t> persisted = load_cursor(match.has_value());
    if (!persisted) return false;  // A concurrent recovery already recorded this ID.
    next = std::max(next, *persisted);
    constexpr auto limit = std::numeric_limits<std::uint64_t>::max();
    if (next == limit || (!match && next == limit - 1))
      throw std::runtime_error("pending outbox sequence exhausted");
    if (!match) {
      const auto encoded = mac_key ? encode_authenticated_entry(peer, next, wire, *mac_key)
                                   : encode_entry(peer, next, wire);
      append_locked(outbox_dir / entry_filename(peer, next), encoded, summarize(entries, peer),
                    kMaxEntries, kMaxEntriesPerPeer, kMaxTotalBytes);
      match = next++;
    }
    record(*match, next);
    return true;
  }

  // Explicit operator/user cancel for an unresolved queued wire (inherited COR-04/#37).
  static bool cancel(const std::filesystem::path& outbox_dir,
                     const std::array<crypto::Byte, 32>& peer, std::uint64_t seq,
                     std::optional<crypto::View> mac_key = std::nullopt,
                     const std::function<void(crypto::View)>& before_remove = {},
                     const SnapshotCheck& check = {}) {
    if (missing(outbox_dir)) {
      if (check) check({});
      return false;
    }
    OutboxLock lock(outbox_dir);
    const auto entries = read_locked(outbox_dir, mac_key);
    if (check) check(entries);
    for (const auto& entry : entries) {
      if (entry.peer == peer && entry.seq == seq) {
        if (before_remove) before_remove(entry.wire);
        // The callback may already have committed a cancellation. Its
        // caller needs the cleanup result separately from that decision.
        std::error_code error;
        return std::filesystem::remove(outbox_dir / entry_filename(peer, seq), error);
      }
    }
    return false;
  }

  // Also finish interrupted removals while offline, before reserving new slots.
  static void remove_retired(const std::filesystem::path& dir,
                             const std::function<bool(const PendingOutboxEntry&)>& ready) {
    if (missing(dir)) return;
    OutboxLock lock(dir);
    auto entries = read_locked(dir, std::nullopt);
    remove_retired_locked(dir, entries, ready);
  }

  // Return a complete, bounded snapshot or fail. A partial list is never actionable.
  static std::vector<PendingOutboxEntry> list_entries(
      const std::filesystem::path& outbox_dir,
      std::optional<crypto::View> mac_key = std::nullopt,
      const SnapshotCheck& check = {}) {
    if (missing(outbox_dir)) {
      if (check) check({});
      return {};
    }
    OutboxLock lock(outbox_dir);
    auto entries = read_locked(outbox_dir, mac_key);
    if (check) check(entries);
    return entries;
  }

  static OutboxUsage summarize(const std::vector<PendingOutboxEntry>& entries,
                               std::optional<std::array<crypto::Byte, 32>> peer = std::nullopt) {
    OutboxUsage result{};
    result.total_entries = entries.size();
    for (const auto& e : entries) {
      if (peer && e.peer == *peer) ++result.peer_entries;
      result.total_bytes += e.wire.size() + kHeaderBytes + (e.authenticated_mac ? kMacBytes : kChecksumBytes);
    }
    return result;
  }

  // Flush queued entries in strict ascending per-peer sequence order under exclusive OS lock.
  // `oid_fn(peer, sender_device, seq)` computes the deterministic mailbox ObjectId;
  // `put_fn(oid, wire)` delivers the encrypted wire and throws on transient failure.
  template <class OidFn, class PutFn>
  static OutboxFlushResult flush_with_oid(const std::filesystem::path& outbox_dir,
                                          const std::array<crypto::Byte, 32>& sender_device,
                                          OidFn&& oid_fn, PutFn&& put_fn,
                                          std::optional<crypto::View> mac_key = std::nullopt,
                                          const std::function<bool(const PendingOutboxEntry&)>& ready = {},
                                          const std::function<void(const PendingOutboxEntry&)>& accepted = {},
                                          const SnapshotCheck& check = {}) {
    OutboxFlushResult res{};
    std::optional<OutboxLock> lock;
    std::vector<PendingOutboxEntry> entries;
    try {
      if (missing(outbox_dir)) {
        if (check) check({});
        return res;
      }
      lock.emplace(outbox_dir);
      entries = read_locked(outbox_dir, mac_key, &res);
      if (check) check(entries);
      remove_retired_locked(outbox_dir, entries, ready);
    } catch (const std::exception&) {
      res.unavailable = true;
      res.last_error = "Outbox status unavailable";
      return res;
    }
    std::vector<std::array<crypto::Byte, 32>> blocked_peers;
    auto is_blocked = [&](const std::array<crypto::Byte, 32>& p) {
      return std::find(blocked_peers.begin(), blocked_peers.end(), p) != blocked_peers.end();
    };
    for (const auto& entry : entries) {
      if (is_blocked(entry.peer)) {
        ++res.remaining;
        continue;
      }
      try {
        // A different client can commit an ACK while the previous PUT is
        // in flight. Do not rely on the batch's original delivery decision.
        if (ready && !ready(entry)) {
          if (!std::filesystem::remove(outbox_dir / entry_filename(entry.peer, entry.seq)))
            throw std::runtime_error("terminal entry removal unconfirmed");
          continue;
        }
        const auto oid = oid_fn(entry.peer, sender_device, entry.seq);
        put_fn(oid, crypto::View{entry.wire});
        if (accepted) accepted(entry);
        if (!std::filesystem::remove(outbox_dir / entry_filename(entry.peer, entry.seq))) {
          throw std::runtime_error("queued entry removal unconfirmed");
        }
        ++res.flushed;
      } catch (const std::exception& ex) {
        res.last_error = ex.what();
        blocked_peers.push_back(entry.peer);
        ++res.remaining;
      }
    }
    return res;
  }

 private:
  static void remove_retired_locked(const std::filesystem::path& outbox_dir,
                                    std::vector<PendingOutboxEntry>& entries,
                                    const std::function<bool(const PendingOutboxEntry&)>& ready) {
    // Check the entire snapshot before any PUT or removal. A false result
    // means a durable terminal decision. Conflicting evidence throws.
    if (ready) {
      std::vector<bool> dispatch;
      for (const auto& entry : entries) dispatch.push_back(ready(entry));
      for (std::size_t i = entries.size(); i-- > 0;) {
        if (dispatch[i]) continue;
        const auto& e = entries[i];
        if (!std::filesystem::remove(outbox_dir / entry_filename(e.peer, e.seq)))
          throw std::runtime_error("terminal entry removal unconfirmed");
        entries.erase(entries.begin() + static_cast<std::ptrdiff_t>(i));
      }
    }
  }

  static void append_locked(const std::filesystem::path& dest, crypto::View encoded,
                            const OutboxUsage& cur, std::size_t max_entries,
                            std::size_t max_per_peer, std::size_t max_total_bytes) {
    if (cur.total_entries >= max_entries) {
      throw Full("pending outbox global entry quota exceeded (no FIFO eviction)");
    }
    if (cur.peer_entries >= max_per_peer) {
      throw Full("pending outbox per-peer entry quota exceeded (no FIFO eviction)");
    }
    if (cur.total_bytes + encoded.size() > max_total_bytes) {
      throw Full("pending outbox total byte quota exceeded (no FIFO eviction)");
    }
    fs_atomic::write_file_atomic(dest, encoded, 0600U, kMaxRecordBytes);
  }

  static bool missing(const std::filesystem::path& dir) {
    if (dir.empty()) throw std::runtime_error("outbox directory path empty");
    return std::filesystem::symlink_status(dir).type() == std::filesystem::file_type::not_found;
  }

  // All callers hold the directory lock until they finish using this snapshot.
  static std::vector<PendingOutboxEntry> read_locked(const std::filesystem::path& dir,
      std::optional<crypto::View> mac_key, OutboxFlushResult* failure = nullptr) {
    std::vector<std::filesystem::path> files;
    for (const auto& ent : std::filesystem::directory_iterator(dir)) {
      if (ent.is_symlink()) throw std::runtime_error("outbox symlink rejected");
      if (ent.path().extension() != ".wire") continue;
      if (!ent.is_regular_file() || files.size() >= kMaxEntries)
        throw std::runtime_error("invalid outbox entry or count");
      files.push_back(ent.path());
    }
    std::sort(files.begin(), files.end());
    std::vector<PendingOutboxEntry> entries;
    std::size_t total = 0;
    std::size_t peer_count = 0;
    for (const auto& f : files) {
      try {
        const auto raw = fs_atomic::read_file_bounded_no_symlink(f, kMaxRecordBytes);
        total += raw.size();
        if (total > kMaxTotalBytes) throw std::runtime_error("outbox byte quota exceeded");
        auto entry = mac_key ? decode_authenticated_entry(raw, *mac_key) : decode_entry(raw);
        if (f.filename() != entry_filename(entry.peer, entry.seq))
          throw std::runtime_error("outbox record name mismatch");
        if (entries.empty() || entries.back().peer != entry.peer) peer_count = 0;
        if (++peer_count > kMaxEntriesPerPeer) throw std::runtime_error("outbox peer quota exceeded");
        entries.push_back(std::move(entry));
      } catch (const std::exception&) {
        if (failure) {
          failure->remaining = files.size();
          failure->corrupted = 1;  // Stop at the first unreadable record.
        }
        throw std::runtime_error("Outbox status unavailable");
      }
    }
    return entries;
  }

  static PendingOutboxEntry parse_body(crypto::View body, bool authenticated) {
    PendingOutboxEntry e{};
    e.authenticated_mac = authenticated;
    std::copy_n(body.begin() + 5, 32, e.peer.begin());
    std::uint64_t seq = 0;
    for (std::size_t i = 0; i < 8; ++i) {
      seq = (seq << 8) | body[37 + i];
    }
    if (seq == std::numeric_limits<std::uint64_t>::max()) {
      throw std::runtime_error("pending outbox sequence overflow in record");
    }
    std::uint32_t len = 0;
    for (std::size_t i = 0; i < 4; ++i) {
      len = (len << 8) | body[45 + i];
    }
    if (len == 0 || len > kMaxWireBytes || kHeaderBytes + len != body.size()) {
      throw std::runtime_error("pending outbox length mismatch or trailing bytes");
    }
    e.seq = seq;
    e.wire.assign(body.begin() + kHeaderBytes, body.begin() + kHeaderBytes + len);
    return e;
  }
};

}  // namespace sealed::outbox
