#pragma once

// Private V3 preview helpers: deterministic mailbox object IDs + HTTP/2 put/get of
// opaque D2b wires. Production Gate D remains closed; this is development-candidate only.
//
// Mailbox capability vs object semantics:
// - `mailbox::Node::get` enforces single-use capability `get_budget=1` while the committed
//   ciphertext remains stored until expiry/GC.
// - Prekey bundles are generation-scoped (`prekey_oid(device, gen)`): each publish increments
//   generation and puts a fresh SLPK1; cryptographic one-time prekey (OPK) consumption is enforced
//   inside `sealed-direct-session`.
// - Sequence counters are persisted atomically via `sealed::fs_atomic::write_file_atomic`.
// - `mailbox_fetch` explicitly distinguishes an absent object (`not_found`) from transport or
//   authentication failures (`transport_error`) so network faults are never silently hidden.

#include "sealed/client.hpp"
#include "sealed/crypto.hpp"
#include "sealed/fs_atomic.hpp"
#include "sealed/mailbox.hpp"
#include "sealed/services.hpp"
#include "sealed/transport.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace sealed::preview_transport {

inline constexpr std::string_view kDmTag = "sealed.v3.preview.dm.v1";
inline constexpr std::string_view kPrekeyTag = "sealed.v3.preview.prekey.v2";
inline constexpr std::string_view kVkTag = "sealed.v3.preview.vk.v1";

inline mailbox::ObjectId oid16(std::string_view tag, crypto::View a,
                               crypto::View b = {}, std::uint64_t seq = 0) {
  std::vector<crypto::Byte> buf;
  buf.reserve(tag.size() + a.size() + b.size() + 8);
  buf.insert(buf.end(), reinterpret_cast<const crypto::Byte*>(tag.data()),
             reinterpret_cast<const crypto::Byte*>(tag.data()) + tag.size());
  buf.insert(buf.end(), a.begin(), a.end());
  buf.insert(buf.end(), b.begin(), b.end());
  for (int i = 7; i >= 0; --i) {
    buf.push_back(static_cast<crypto::Byte>((seq >> (8 * i)) & 0xff));
  }
  const auto dig = crypto::sha256(buf);
  mailbox::ObjectId out{};
  std::copy_n(dig.begin(), 16, out.begin());
  return out;
}

inline mailbox::ObjectId dm_oid(const std::array<crypto::Byte, 32>& recipient,
                                const std::array<crypto::Byte, 32>& sender, std::uint64_t seq) {
  return oid16(kDmTag, recipient, sender, seq);
}

inline mailbox::ObjectId prekey_oid(const std::array<crypto::Byte, 32>& device,
                                    std::uint64_t generation) {
  return oid16(kPrekeyTag, device, {}, generation);
}

inline mailbox::ObjectId vk_oid(const std::array<crypto::Byte, 32>& device) {
  return oid16(kVkTag, device);
}

inline std::uint64_t load_seq(const std::filesystem::path& path) {
  if (!std::filesystem::exists(path)) {
    return 0;
  }
  std::ifstream in(path);
  std::uint64_t v = 0;
  in >> v;
  return v;
}

inline void store_seq(const std::filesystem::path& path, std::uint64_t v) {
  if (path.has_parent_path()) {
    std::filesystem::create_directories(path.parent_path());
  }
  const std::string s = std::to_string(v) + "\n";
  fs_atomic::write_file_atomic(
      path,
      {reinterpret_cast<const crypto::Byte*>(s.data()), s.size()});
}

inline services::ServiceClient make_mailbox_client(const client::NetworkEndpoint& ep) {
  if (ep.role != "mailbox" || ep.h2_port == 0 || ep.ca_cert_path.empty() ||
      ep.spki_pin_hex.size() != 64) {
    throw std::runtime_error("mailbox network endpoint incomplete");
  }
  transport::SpkiDigest spki{};
  auto hex = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    throw std::runtime_error("invalid SPKI hex");
  };
  for (std::size_t i = 0; i < 32; ++i) {
    spki[i] = static_cast<std::uint8_t>((hex(ep.spki_pin_hex[2 * i]) << 4) |
                                        hex(ep.spki_pin_hex[2 * i + 1]));
  }
  return services::ServiceClient(services::Protocol::Http2, ep.h2_port, ep.ca_cert_path, spki);
}

inline void mailbox_put_bytes(services::ServiceClient& cli, const mailbox::ObjectId& oid,
                              crypto::View wire) {
  const auto scopes = static_cast<std::uint8_t>(mailbox::Scope::put) |
                      static_cast<std::uint8_t>(mailbox::Scope::get) |
                      static_cast<std::uint8_t>(mailbox::Scope::receipt);
  auto cap = cli.mailbox_issue(oid, scopes, 3600, wire.size(), 1, 4);
  (void)cli.mailbox_put(cap, oid, wire);
}

enum class FetchStatus { ok, not_found, transport_error };

struct FetchResult {
  FetchStatus status = FetchStatus::not_found;
  crypto::Bytes bytes;
  std::string error;
};

inline FetchResult mailbox_fetch(services::ServiceClient& cli, const mailbox::ObjectId& oid) {
  try {
    const auto scopes = static_cast<std::uint8_t>(mailbox::Scope::get) |
                        static_cast<std::uint8_t>(mailbox::Scope::receipt);
    auto cap = cli.mailbox_issue(oid, scopes, 3600, 1024 * 1024, 0, 1);
    return FetchResult{FetchStatus::ok, cli.mailbox_get(cap, oid), {}};
  } catch (const mailbox::Denied& ex) {
    const std::string msg = ex.what();
    if (msg.find("missing object") != std::string::npos ||
        msg.find("object expired") != std::string::npos ||
        msg.find("404") != std::string::npos) {
      return FetchResult{FetchStatus::not_found, {}, {}};
    }
    return FetchResult{FetchStatus::transport_error, {}, msg};
  } catch (const std::exception& ex) {
    const std::string msg = ex.what();
    if (msg.find("missing object") != std::string::npos ||
        msg.find("404") != std::string::npos) {
      return FetchResult{FetchStatus::not_found, {}, {}};
    }
    return FetchResult{FetchStatus::transport_error, {}, msg};
  }
}

inline std::optional<crypto::Bytes> mailbox_try_get(services::ServiceClient& cli,
                                                    const mailbox::ObjectId& oid) {
  auto res = mailbox_fetch(cli, oid);
  if (res.status == FetchStatus::ok) {
    return std::move(res.bytes);
  }
  return std::nullopt;
}

// Crash-safe, bounded, atomic durable pending outbox for opaque already-encrypted D2b wires
// (SLD2I / SLD2M / SLD2A). Ensures that a transient mailbox outage, restart, or partition
// NEVER silently discards an already-ratcheted outbound message or ACK, and never causes
// head-of-line replay stalls on the receiver side when ACK delivery fails transiently.
// Stores ONLY opaque ciphertext + routing metadata (zero plaintext, zero keys).
struct PendingOutboxEntry {
  std::array<crypto::Byte, 32> peer{};
  std::uint64_t seq = 0;
  crypto::Bytes wire;
};

struct OutboxFlushResult {
  std::size_t flushed = 0;
  std::size_t remaining = 0;
  std::string last_error;
};

class PendingWireOutbox {
 public:
  static constexpr std::size_t kMaxEntries = 256;
  static constexpr std::size_t kMaxWireBytes = 1024 * 1024;
  static constexpr std::size_t kHeaderBytes = 5 + 32 + 8 + 4;
  static constexpr std::size_t kDigestBytes = 32;

  static crypto::Bytes encode_entry(const std::array<crypto::Byte, 32>& peer, std::uint64_t seq,
                                    crypto::View wire) {
    if (wire.empty() || wire.size() > kMaxWireBytes) {
      throw std::runtime_error("pending outbox wire empty or exceeds 1 MiB limit");
    }
    crypto::Bytes out;
    out.reserve(kHeaderBytes + wire.size() + kDigestBytes);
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

  static PendingOutboxEntry decode_entry(crypto::View raw) {
    if (raw.size() < kHeaderBytes + 1 + kDigestBytes ||
        raw.size() > kHeaderBytes + kMaxWireBytes + kDigestBytes) {
      throw std::runtime_error("pending outbox record size invalid");
    }
    static constexpr crypto::Byte kMagic[5] = {'S', 'P', 'W', 'O', '1'};
    if (!crypto::ct_equal(raw.first(5), kMagic)) {
      throw std::runtime_error("pending outbox magic invalid");
    }
    const auto body = raw.first(raw.size() - kDigestBytes);
    const auto expected_dig = crypto::sha256(body);
    if (!crypto::ct_equal(raw.last(kDigestBytes), expected_dig)) {
      throw std::runtime_error("pending outbox integrity digest mismatch");
    }
    PendingOutboxEntry e{};
    std::copy_n(raw.begin() + 5, 32, e.peer.begin());
    std::uint64_t seq = 0;
    for (std::size_t i = 0; i < 8; ++i) {
      seq = (seq << 8) | raw[37 + i];
    }
    std::uint32_t len = 0;
    for (std::size_t i = 0; i < 4; ++i) {
      len = (len << 8) | raw[45 + i];
    }
    if (len == 0 || len > kMaxWireBytes || kHeaderBytes + len + kDigestBytes != raw.size()) {
      throw std::runtime_error("pending outbox length mismatch or trailing bytes");
    }
    e.seq = seq;
    e.wire.assign(raw.begin() + kHeaderBytes, raw.begin() + kHeaderBytes + len);
    return e;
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

  static std::size_t pending_count(const std::filesystem::path& outbox_dir) {
    std::error_code ec;
    if (!std::filesystem::exists(outbox_dir, ec)) return 0;
    std::size_t n = 0;
    for (const auto& ent : std::filesystem::directory_iterator(outbox_dir, ec)) {
      if (ent.is_regular_file() && ent.path().extension() == ".wire") ++n;
    }
    return n;
  }

  static std::uint64_t next_seq_for(const std::filesystem::path& outbox_dir,
                                    const std::array<crypto::Byte, 32>& peer,
                                    std::uint64_t persisted_seq) {
    std::uint64_t next = persisted_seq;
    std::error_code ec;
    if (!std::filesystem::exists(outbox_dir, ec)) return next;
    for (const auto& ent : std::filesystem::directory_iterator(outbox_dir, ec)) {
      if (!ent.is_regular_file() || ent.path().extension() != ".wire") continue;
      try {
        std::ifstream in(ent.path(), std::ios::binary);
        if (!in) continue;
        crypto::Bytes raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        const auto e = decode_entry(raw);
        if (e.peer == peer && e.seq >= next) next = e.seq + 1;
      } catch (...) {
      }
    }
    return next;
  }

  static std::filesystem::path enqueue(const std::filesystem::path& outbox_dir,
                                       const std::array<crypto::Byte, 32>& peer,
                                       std::uint64_t seq, crypto::View wire) {
    std::filesystem::create_directories(outbox_dir);
    const auto dest = outbox_dir / entry_filename(peer, seq);
    if (!std::filesystem::exists(dest) && pending_count(outbox_dir) >= kMaxEntries) {
      throw std::runtime_error("pending outbox full (max 256 queued encrypted wires)");
    }
    const auto encoded = encode_entry(peer, seq, wire);
    fs_atomic::write_file_atomic(dest, encoded);
    return dest;
  }

  template <class PutFn>
  static OutboxFlushResult flush(const std::filesystem::path& outbox_dir,
                                 const std::array<crypto::Byte, 32>& sender_device,
                                 PutFn&& put_fn) {
    OutboxFlushResult res{};
    std::error_code ec;
    if (!std::filesystem::exists(outbox_dir, ec)) return res;
    std::vector<std::filesystem::path> files;
    for (const auto& ent : std::filesystem::directory_iterator(outbox_dir, ec)) {
      if (ent.is_regular_file() && ent.path().extension() == ".wire") {
        files.push_back(ent.path());
      }
    }
    std::sort(files.begin(), files.end());
    std::vector<std::array<crypto::Byte, 32>> blocked_peers;
    auto is_blocked = [&](const std::array<crypto::Byte, 32>& p) {
      return std::find(blocked_peers.begin(), blocked_peers.end(), p) != blocked_peers.end();
    };
    for (const auto& f : files) {
      std::ifstream in(f, std::ios::binary);
      if (!in) {
        ++res.remaining;
        continue;
      }
      crypto::Bytes raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
      PendingOutboxEntry entry{};
      try {
        entry = decode_entry(raw);
      } catch (const std::exception& ex) {
        res.last_error = ex.what();
        ++res.remaining;
        continue;
      }
      if (is_blocked(entry.peer)) {
        ++res.remaining;
        continue;
      }
      try {
        const auto oid = dm_oid(entry.peer, sender_device, entry.seq);
        put_fn(oid, crypto::View{entry.wire});
        std::error_code rm_ec;
        std::filesystem::remove(f, rm_ec);
        ++res.flushed;
      } catch (const std::exception& ex) {
        res.last_error = ex.what();
        blocked_peers.push_back(entry.peer);
        ++res.remaining;
      }
    }
    return res;
  }
};

}  // namespace sealed::preview_transport
