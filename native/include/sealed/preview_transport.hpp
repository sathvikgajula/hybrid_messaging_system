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
#include "sealed/preview_dispatch.hpp"
#include "sealed/services.hpp"
#include "sealed/transport.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace sealed::preview_transport {

inline constexpr std::uint64_t kOperationTtlSeconds = 60;
inline constexpr auto kRequestTimeout = std::chrono::seconds(10);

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
  return services::ServiceClient(services::Protocol::Http2, ep.h2_port, ep.ca_cert_path, spki,
                                 kRequestTimeout);
}

inline void mailbox_put_bytes(services::ServiceClient& cli, const mailbox::ObjectId& oid,
                              crypto::View wire) {
  auto cap = cli.mailbox_issue(oid, static_cast<std::uint8_t>(mailbox::Scope::put),
                               kOperationTtlSeconds, wire.size(), 1, 0);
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
    auto cap = cli.mailbox_issue(oid, static_cast<std::uint8_t>(mailbox::Scope::get),
                                 kOperationTtlSeconds, 1024 * 1024, 0, 1);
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

using outbox::OutboxFlushResult;
using outbox::OutboxLock;
using outbox::OutboxUsage;
using outbox::PendingOutboxEntry;

// A conflict or connection failure for another peer need not delay this submission.
struct DispatchReceipt {
  mailbox::ObjectId oid;
  bool accepted = false;
};

class PendingWireOutbox : public outbox::PendingWireOutbox {
 public:
  // Qt mailbox sends and desktop receipt ACKs share the same lock order as
  // bridge recovery. Publish the sequence before permitting a network PUT.
  static std::uint64_t stage(const std::filesystem::path& dir, const std::filesystem::path& cursor,
                             client::Core& core, const client::DeviceId& peer, crypto::View wire) {
    outbox::OutboxLock dispatch(cursor.parent_path());
    std::uint64_t selected = 0;
    recover_committed(dir, peer, wire, [&](bool) -> std::optional<std::uint64_t> {
      if (direct::inspect_wire_kind(wire) == direct::WireKind::delivery_ack) {
        // Another process may already have queued, delivered or cancelled
        // this receipt. Do not append a file or advance the cursor again.
        if (const auto prior = core.recorded_outbox_seq(peer, wire)) {
          selected = *prior;
          return std::nullopt;
        }
      } else if (!core.pending_handoff_id(peer, wire)) {
        throw std::runtime_error("outbox handoff no longer pending");
      }
      return std::max(load_seq(cursor), core.next_outbox_seq(peer));
    }, [&](std::uint64_t seq, std::uint64_t next) {
      store_seq(cursor, next);
      core.bind_outbox(peer, seq, wire);
      selected = seq;
    }, std::nullopt, check_bindings(core));
    return selected;
  }

  template <class PutFn>
  static OutboxFlushResult flush(const std::filesystem::path& outbox_dir,
                                 client::Core& core,
                                 PutFn&& put_fn,
                                 std::optional<crypto::View> mac_key = std::nullopt,
                                 DispatchReceipt* receipt = nullptr) {
    if (receipt) receipt->accepted = false;
    std::set<client::DeviceId> held;
    return outbox::PendingWireOutbox::flush_with_oid(
        outbox_dir, core.account().device,
        [&](const auto& peer, const auto& sender, std::uint64_t seq) {
          if (held.contains(peer)) throw std::runtime_error("recipient held for outbox review");
          // The outbox retains this peer's sequence and continues with other peers on error.
          if (core.peer_key_changed(peer)) throw std::runtime_error("peer key changed, dispatch held");
          return dm_oid(peer, sender, seq);
        },
        [&](const auto& oid, crypto::View wire) {
          put_fn(oid, wire);
          if (receipt && receipt->oid == oid) receipt->accepted = true;
        }, mac_key,
        [&](const auto& entry) {
          const auto state = core.outbox_state(entry.peer, entry.seq, entry.wire);
          if (state == storage::OutboxState::held) held.insert(entry.peer);
          return state != storage::OutboxState::retired;
        },
        [&](const auto& entry) { core.retire_outbox(entry.peer, entry.wire, false); },
        check_bindings(core));
  }
};

}  // namespace sealed::preview_transport
