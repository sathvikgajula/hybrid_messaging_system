// Synthetic P0 subprocess fixture. Lost-reply cases use pinned loopback.
// The CLI, desktop IPC, outbox, SQLite mailbox and mobile ABI use product code.
#include "sealed/preview_transport.hpp"
#include "sealed/dispatch_capacity.h"
#include "sealed_desktop_bridge.h"
#include "sealed_mobile_abi.h"

#include <algorithm>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {
namespace fs = std::filesystem;
using namespace sealed;
using crypto::Bytes;
using crypto::View;
using Queue = preview_transport::PendingWireOutbox;

void require(bool ok, const char* message) {
  if (!ok) throw std::runtime_error(message);
}

View bytes(const std::string& s) {
  return {reinterpret_cast<const crypto::Byte*>(s.data()), s.size()};
}

std::string invoke(SealedDesktopBridge* bridge, const char* command, const std::string& token,
                   const std::string& args = "{}", bool success = true) {
  char* raw = nullptr;
  const auto rc = sealed_bridge_invoke(bridge, command, token.c_str(), "retry", args.c_str(), &raw);
  std::unique_ptr<char, decltype(&sealed_bridge_free_string)> json(raw, sealed_bridge_free_string);
  require(rc == 0 && raw &&
              std::string_view(raw).starts_with(success ? "{\"ok\":true," : "{\"ok\":false,"), command);
  return raw;
}

// Test only fixed, ASCII fixture fields without escapes.
std::string field(const std::string& json, const std::string& name) {
  const auto key = "\"" + name + "\":\"";
  const auto pos = json.find(key);
  require(pos != std::string::npos, "missing IPC field");
  const auto start = pos + key.size();
  const auto end = json.find('"', start);
  require(end != std::string::npos && end > start, "empty IPC field");
  return json.substr(start, end - start);
}

void dispatch_boundaries() {
  for (std::size_t n = 0; n <= 2048; ++n) {
    if (n < 2048) {
      require(sealed_dispatch_size_after_insert(n, 0) == n + 1 &&
                  sealed_dispatch_size_after_insert(n, n) == n + 1,
              "dispatch pruned below capacity");
    }
    require(sealed_dispatch_size_after_insert(2048, n) == (n ? 2049 - n : 0),
            "dispatch full-table admission");
    require(!sealed_dispatch_size_after_insert(n, n + 1), "too many confirmed IDs");
  }
  require(!sealed_dispatch_size_after_insert(SIZE_MAX, SIZE_MAX) &&
              !sealed_dispatch_size_after_insert(2049, 1), "oversized dispatch table");
  require(sealed_dispatch_acknowledged(0, 1, 0) && !sealed_dispatch_acknowledged(1, 1, 0) &&
              !sealed_dispatch_acknowledged(0, 1, 1) && !sealed_dispatch_acknowledged(0, 0, 0) &&
              !sealed_dispatch_acknowledged(0, 2, 0) && !sealed_dispatch_acknowledged(0, -1, 0),
          "only outgoing verified ACKs with cleared wire may reclaim a slot");
}

void desktop(const fs::path& root, const std::string& pass, const std::string& bob,
             std::string_view phase, const std::string& endpoint = {}) {
  const bool queued = phase == "crash" || phase == "retry" || phase == "cancel";
  const bool confirmed = phase == "confirmed" || phase == "confirmed-cancelled";
  const bool cancelled = phase.ends_with("-cancelled");
  const auto dir = root / "alice";
  std::unique_ptr<SealedDesktopBridge, decltype(&sealed_bridge_destroy)> bridge(
      sealed_bridge_create(dir.c_str(), nullptr, (root / "preview").c_str()), sealed_bridge_destroy);
  require(bridge != nullptr, "create desktop bridge");
  const auto boot = invoke(bridge.get(), "vault_unlock", "", "{\"passphrase\":\"" + pass + "\"}");
  const auto token = field(boot, "profile_token");
  if (phase == "full" || phase == "space") {
    dispatch_boundaries();
    const auto ledger = dir / "preview-seq/dispatched_msg_ids.txt";
    const auto before = fs_atomic::read_file_bounded_no_symlink(ledger);
    require(before.size() == 2048 * 33, "full dispatch fixture");
    if (phase == "space") {
      const auto sent = invoke(bridge.get(), "message_send", token,
                               "{\"peer_hex\":\"" + bob + "\",\"body\":\"after-ack\"}");
      const auto entries = Queue::list_entries(dir / "preview-outbox");
      require(entries.size() == 1 && entries.front().seq == 1, "wrong next desktop sequence");
      const auto after = fs_atomic::read_file_bounded_no_symlink(ledger);
      const auto mid = fs_atomic::read_file_bounded_no_symlink(root / "message-id");
      const std::string old_id(mid.begin(), mid.end());
      const std::string record(after.begin(), after.end());
      require(before.size() == after.size() && record.find(old_id + "\n") == std::string::npos &&
                  record.find(field(sent, "msg_id") + "\n") != std::string::npos,
              "expected only the acknowledged ID to be replaced");
      const std::string previous(before.begin(), before.end());
      for (std::size_t i = 0; i < previous.size(); i += 33) {
        const auto id = previous.substr(i, 32);
        require(id == old_id || record.find(id + "\n") != std::string::npos, "unknown ID lost");
      }
      // Repeating admission cannot reclaim the same confirmed message twice.
      const auto refused = invoke(bridge.get(), "message_send", token,
                                  "{\"peer_hex\":\"" + bob + "\",\"body\":\"blocked-again\"}", false);
      const auto queued_after = Queue::list_entries(dir / "preview-outbox");
      require(refused.find("Dispatch record full") != std::string::npos &&
                  fs_atomic::read_file_bounded_no_symlink(ledger) == after &&
                  queued_after.size() == 1 && queued_after.front().seq == entries.front().seq &&
                  queued_after.front().wire == entries.front().wire, "ACK slot reused twice");
      return;
    }
    const auto args = "{\"peer_hex\":\"" + bob + "\",\"body\":\"must-not-commit\"}";
    const auto error = invoke(bridge.get(), "message_send", token, args, false);
    require(error.find("Dispatch record full") != std::string::npos &&
                fs_atomic::read_file_bounded_no_symlink(ledger) == before &&
                Queue::list_entries(dir / "preview-outbox").empty(), "full dispatch record changed");
    return;
  }
  if (phase == "damaged" || phase == "missing") {
    const auto history = invoke(bridge.get(), "messages_list", token, "{\"peer_hex\":\"" + bob + "\"}");
    require(field(history, "local_status") == "unavailable" && field(history, "status") == "unconfirmed" &&
                field(history, "body") == "offline-retry", "queue failure hid or confirmed history");
    require(boot.find("\"outbox\":{\"available\":false") != std::string::npos,
            "incomplete queue must pause recovery");
    for (auto cmd : {"outbox_list", "message_retry_outbox", "message_cancel_outbox"}) {
      const auto error = invoke(bridge.get(), cmd, token,
                                "{\"peer_hex\":\"" + bob + "\",\"seq\":0}", false);
      require(error.find("Outbox status unavailable") != std::string::npos, "queue action not blocked");
    }
    require(Queue::list_entries(dir / "preview-outbox").size() == (phase == "damaged" ? 1u : 0u),
            "incomplete queue changed during recovery");
    return;
  }
  const auto history = invoke(bridge.get(), "messages_list", token, "{\"peer_hex\":\"" + bob + "\"}");
  require(field(history, "body") == "offline-retry" && field(history, "direction") == "outgoing" &&
              field(history, "status") == (confirmed ? "acked" : "unconfirmed") &&
              field(history, "local_status") == (queued ? "queued" : cancelled ? "cancelled" : "not_queued") &&
              history.find("\"msg_id\"") == history.rfind("\"msg_id\""), "desktop history");
  const auto mid = field(history, "msg_id");
  const auto id_path = root / "message-id";
  if (phase == "crash") fs_atomic::write_file_atomic(id_path, bytes(mid));
  require(crypto::ct_equal(fs_atomic::read_file_bounded_no_symlink(id_path, 128), bytes(mid)),
          "message identifier changed across restart");
  const auto before = invoke(bridge.get(), "outbox_list", token);
  const auto entries = Queue::list_entries(dir / "preview-outbox");
  if (entries.size() != static_cast<size_t>(queued)) {
    throw std::runtime_error("unexpected queue size " + std::to_string(entries.size()));
  }
  const auto retry = invoke(bridge.get(), "message_retry_outbox", token);
  require(retry.find(queued ? "\"flushed\":0,\"remaining\":1," : "\"flushed\":0,\"remaining\":0,")
              != std::string::npos, "offline retry count");
  if (queued) {
    require(before.find("\"peer_hex\":\"" + bob + "\",\"seq\":0,") != std::string::npos &&
                entries.size() == 1 && entries[0].seq == 0 &&
                services::to_hex(entries[0].peer) == bob &&
                entries[0].wire == fs_atomic::read_file_bounded_no_symlink(root / "cli.wire"),
            "expected one original CLI wire at sequence zero");
  } else {
    require(before.find("\"entries\":[]") != std::string::npos && entries.empty(),
            "restart requeued a previously dispatched wire");
  }
  if (!queued) {
    // A PUT, ACK or earlier cancellation won. Simulate a stale file and a
    // Settings action still targeting that slot after the last queue read.
    const auto peer = preview_transport::parse_hex_fixed<32>(bob);
    const auto original = fs_atomic::read_file_bounded_no_symlink(root / "cli.wire");
    const auto queue = dir / "preview-outbox";
    if (confirmed) {
      for (const auto slot : {0u, 1u}) {
        auto wire = original;
        if (slot == 0) wire.back() ^= 1;
        Queue::enqueue(queue, peer, slot, wire);
        const auto conflict = "{\"peer_hex\":\"" + bob + "\",\"seq\":" + std::to_string(slot) + "}";
        (void)invoke(bridge.get(), "message_cancel_outbox", token, conflict, false);
        const auto retained = Queue::list_entries(queue);
        require(retained.size() == 1 && retained[0].wire == wire && retained[0].seq == slot,
                "cancellation removed mismatched evidence");
        require(fs::remove(queue / Queue::entry_filename(peer, slot)), "remove conflict fixture");
      }
    }
    Queue::enqueue(queue, peer, 0, original);
    const auto args = "{\"peer_hex\":\"" + bob + "\",\"seq\":0}";
    const auto result = invoke(bridge.get(), "message_cancel_outbox", token, args);
    const auto after = invoke(bridge.get(), "messages_list", token, args);
    require(Queue::list_entries(dir / "preview-outbox").empty(), "stale file survived cleanup");
    require(field(after, "msg_id") == mid && field(after, "status") == field(history, "status") &&
                field(after, "local_status") == field(history, "local_status"),
            "stale cancellation changed a completed dispatch");
    require(result.find("\"cancelled\":false") != std::string::npos &&
                result.find("\"already_retired\":true") != std::string::npos,
            "stale file cleanup reported a new cancellation");
  }
  if (phase == "cancel") {
    const auto args = "{\"peer_hex\":\"" + bob + "\",\"seq\":0}";
    for (auto expected : {"\"cancelled\":true", "\"cancelled\":false"})
      require(invoke(bridge.get(), "message_cancel_outbox", token, args).find(expected)
                  != std::string::npos, "expected exactly one cancellation");
    require(Queue::list_entries(dir / "preview-outbox").empty(), "cancel left a queue entry");
    const auto removed = invoke(bridge.get(), "messages_list", token, args);
    require(field(removed, "status") == "unconfirmed" && field(removed, "local_status") == "cancelled",
            "cancellation must be visible before restart");
    // Reproduce an interrupted unlink after the vault committed cancellation.
    Queue::enqueue(dir / "preview-outbox", entries[0].peer, 0, entries[0].wire);
  }
  if (!endpoint.empty()) {
    // Configure after unlock and detach before leaving. Keep automatic key
    // publication out of the one-object test and use the real bridge retry.
    invoke(bridge.get(), "network_configure", token, endpoint);
    const auto result = invoke(bridge.get(), "message_retry_outbox", token);
    invoke(bridge.get(), "network_remove", token);
    const auto expected = phase == "crash" ?
        R"("flushed":0,"remaining":1,"corrupted":0,"last_error":"Retry incomplete")" :
        phase == "retry" ? R"("flushed":1,"remaining":0,"corrupted":0,"last_error":"")" :
                           R"("flushed":0,"remaining":0,"corrupted":0,"last_error":"")";
    require(result.find(expected) != std::string::npos, "unexpected desktop network retry result");
  }
}

// This observation client never uploads. It checks the service independently
// of the sender's IPC response and fetches the actual bytes for the mobile ABI.
void lost_reply(const fs::path& root, const std::string& pass, const std::string& alice,
                const std::string& bob, const std::string& phase) {
  using namespace preview_transport;
  const bool first = phase.starts_with("lost-");
  const bool again = phase.starts_with("refetch-");
  const bool cancelled = phase.find("-cancel-") != std::string::npos;
  const bool h3 = phase.ends_with("-h3");
  const auto sender = parse_hex_fixed<32>(alice);
  const auto peer = parse_hex_fixed<32>(bob);
  const auto oid = dm_oid(peer, sender, 0);
  const auto wire = fs_atomic::read_file_bounded_no_symlink(root / "cli.wire");
  const auto ca = root / "ca.crt";
  const auto pin = services::spki_sha256_pem(root / "leaf.crt");
  std::uint16_t tcp = 0, udp = 0;
  require(services::read_port_file(root / (first ? "initial.ports" : "reopened.ports"), &tcp, &udp)
              && (h3 ? udp : tcp), "missing mailbox port");
  const auto protocol = h3 ? services::Protocol::Http3 : services::Protocol::Http2;
  services::ServiceClient observer(protocol, h3 ? udp : tcp, ca, pin, kRequestTimeout);
  transport::Negotiated negotiated;
  require(observer.ensure_connected(&negotiated) && negotiated.peer_spki_sha256 == pin &&
              transport::acceptable(negotiated, h3 ? "h3" : "h2"), "unexpected mailbox connection");
  const auto info = observer.mailbox_info();
  const auto check_relay = [&](unsigned retries, unsigned reads) {
    const auto counts = observer.mailbox_visibility();
    require(counts.objects == 1 && counts.stored_bytes == wire.size() &&
                counts.puts_accepted == 1 && counts.retries == retries && counts.rejects == 0 &&
                counts.gets_served == reads, "unexpected relay counts");
    const auto cap = observer.mailbox_issue(oid, static_cast<std::uint8_t>(mailbox::Scope::receipt),
                                            kOperationTtlSeconds, 0, 0, 0);
    const auto receipt = observer.mailbox_receipt(cap, oid);
    require(receipt && receipt->issuer == info.node_id && receipt->object == oid &&
                receipt->wire_digest == crypto::sha256(wire) && receipt->size == wire.size() &&
                mailbox::verify_receipt(*receipt, info.mailbox_verify_key) &&
                services::encode_receipt_wire(*receipt) ==
                    fs_atomic::read_file_bounded_no_symlink(root / "unsent.bin", 4096),
            "receipt does not match the withheld response");
  };
  const auto id = services::to_hex(info.node_id);
  if (first) {
    fs_atomic::write_file_atomic(root / "relay-id", bytes(id));
    fs_atomic::write_file_atomic(root / "relay-vk", info.mailbox_verify_key);
  } else {
    require(crypto::ct_equal(fs_atomic::read_file_bounded_no_symlink(root / "relay-id"), bytes(id)) &&
                fs_atomic::read_file_bounded_no_symlink(root / "relay-vk") == info.mailbox_verify_key,
            "mailbox identity changed during restart");
    check_relay(again && !cancelled ? 1 : 0, again ? 1 : 0);
  }

  const bool retry = !first && !again && !cancelled;
  const auto stage = first ? "crash" : retry ? "retry" : cancelled ? "unconfirmed-cancelled" : "unconfirmed";
  const auto dir = root / "alice";
  const auto queue = dir / "preview-outbox";
  if (cancelled && !again) {
    const auto stale = Queue::list_entries(queue);
    const auto core = client::Core::open_with_passphrase(dir, bytes(pass));
    require(stale.size() == 1 && stale[0].peer == peer && stale[0].seq == 0 &&
                stale[0].wire == wire && core.outbox_state(peer, 0, wire) == storage::OutboxState::retired,
            "expected a stale queue file and a durable cancellation before recovery");
  }
  if (!h3) {
    std::ostringstream endpoint;
    endpoint << R"({"role":"mailbox","h2_port":)" << tcp << R"(,"ca_cert_path":)"
             << std::quoted(ca.string()) << R"(,"spki_pin_hex":")" << services::to_hex(pin) << "\"}";
    desktop(root, pass, bob, stage, endpoint.str());
  } else {
    // The desktop bridge selects H2. Exercise H3 via the same bound queue.
    desktop(root, pass, bob, stage);
    auto core = client::Core::open_with_passphrase(dir, bytes(pass));
    services::ServiceClient tx(protocol, udp, ca, pin, kRequestTimeout);
    DispatchReceipt result{oid};
    unsigned attempts = 0;
    const auto fr = Queue::flush(queue, core, [&](const auto& target, View body) {
      ++attempts;
      require(target == oid && crypto::ct_equal(body, wire), "dispatch changed object or payload");
      mailbox_put_bytes(tx, target, body);
    }, std::nullopt, &result);
    require(attempts == unsigned(first || retry) && !fr.unavailable && fr.corrupted == 0 &&
                fr.flushed == unsigned(retry) && fr.remaining == unsigned(first) &&
                fr.last_error.empty() == !first && result.accepted == retry,
            "unexpected H3 dispatch outcome");
  }
  auto core = client::Core::open_with_passphrase(dir, bytes(pass));
  const auto entries = Queue::list_entries(queue);
  require(core.account().device == sender && core.next_outbox_seq(peer) == 1 &&
              load_seq(dir / "preview-seq" / (bob + ".out")) == 1 &&
              core.recorded_outbox_seq(peer, wire) == 0 && core.pending_handoffs(peer).empty() &&
              core.outbox_state(peer, 0, wire) ==
                  (first ? storage::OutboxState::queued : storage::OutboxState::retired),
          "unexpected durable dispatch state");
  if (first) {
    require(entries.size() == 1 && entries[0].peer == peer && entries[0].seq == 0 &&
                entries[0].wire == wire && fs::is_regular_file(root / "unsent.bin"),
            "lost reply did not retain the original queue record");
    return;
  }
  require(entries.empty(), "unexpected pending send");
  check_relay(cancelled ? 0 : 1, again ? 1 : 0);
  const auto fetched = mailbox_fetch(observer, oid);
  require(fetched.status == FetchStatus::ok && fetched.bytes == wire, "stored copy unavailable");
  check_relay(cancelled ? 0 : 1, again ? 2 : 1);
  fs_atomic::write_file_atomic(root / "delivery", fetched.bytes);
}

void receipt_retry(const fs::path& root, const std::string& pass, std::string_view phase) {
  const auto dir = root / "bob";
  const auto queue = dir / "preview-outbox";
  if (phase == "receipt-stage") {
    auto core = client::Core::open_with_passphrase(dir, bytes(pass));
    const auto rx = core.d2b_receive_wire(fs_atomic::read_file_bounded_no_symlink(root / "cli.wire"),
                                          0, {}, client::DirectDelivery::preview_mailbox);
    const auto pending = core.pending_handoffs(rx.peer_device);
    require(pending.size() == 1 && pending.front().wire == rx.ack_wire, "missing receipt intent");
    Queue::enqueue(queue, rx.peer_device, 7, rx.ack_wire);
    fs_atomic::write_file_atomic(root / "receipt", rx.ack_wire);
    return;
  }
  {
    std::unique_ptr<SealedDesktopBridge, decltype(&sealed_bridge_destroy)> bridge(
        sealed_bridge_create(dir.c_str(), nullptr, (root / "preview").c_str()), sealed_bridge_destroy);
    require(bridge != nullptr, "open receipt bridge");
    const auto boot = invoke(bridge.get(), "vault_unlock", "", "{\"passphrase\":\"" + pass + "\"}");
    if (phase == "receipt-missing") {
      require(boot.find("\"outbox\":{\"available\":false") != std::string::npos,
              "missing receipt directory reported as empty");
    }
  }
  const auto entries = Queue::list_entries(queue);
  if (phase == "receipt-missing") {
    auto core = client::Core::open_with_passphrase(dir, bytes(pass));
    int puts = 0;
    const auto result = Queue::flush(queue, core, [&](const auto&, View) { ++puts; });
    require(result.unavailable && !puts && entries.empty(), "missing receipt silently lost");
    return;
  }
  if (phase == "receipt-drained") {
    require(entries.empty(), "receipt requeued after restart");
    return;
  }
  auto core = client::Core::open_with_passphrase(dir, bytes(pass));
  require(entries.size() == 1 && entries.front().seq == 7 &&
              core.pending_handoffs(entries.front().peer).empty(), "receipt handoff incomplete");
  if (phase == "receipt-bind") return;
  const auto expected = fs_atomic::read_file_bounded_no_symlink(root / "receipt");
  const auto peer = entries.front().peer;
  const auto cursor = dir / "preview-seq" / (services::to_hex(peer) + ".out");
  // Recovery in another process won the race with the original stage call.
  require(Queue::stage(queue, cursor, core, peer, expected) == 7 &&
              Queue::list_entries(queue).size() == 1, "repeat receipt stage while queued");
  const auto result = Queue::flush(queue, core, [&](const auto& target, View wire) {
    require(target == preview_transport::dm_oid(entries.front().peer, core.account().device, 7) &&
            crypto::ct_equal(wire, expected), "receipt changed");
    fs_atomic::write_file_atomic(root / "ack", wire);
  });
  require(result.flushed == 1 && !result.remaining && !result.unavailable, "receipt flush");
  require(Queue::stage(queue, cursor, core, peer, expected) == 7 &&
              Queue::list_entries(queue).empty() && preview_transport::load_seq(cursor) == 8,
          "late receipt stage consumed another sequence");
}

void ack_during_flush(const fs::path& root, const std::string& pass, const std::string& bob) {
  const auto dir = root / "alice";
  const auto queue = dir / "preview-outbox";
  auto core = client::Core::open_with_passphrase(dir, bytes(pass));
  const auto peer = preview_transport::parse_hex_fixed<32>(bob);
  require(preview_transport::DesktopDispatch(core, dir).recover() == 1, "stage original message");
  // Simulate the real ACK arriving while a different recipient's earlier PUT runs.
  const client::DeviceId first{};
  Queue::stage(queue, dir / "preview-seq/first.out", core, first, bytes("SLD2A-first"));
  const auto ack = fs_atomic::read_file_bounded_no_symlink(root / "ack");
  int puts = 0;
  const auto result = Queue::flush(queue, core, [&](const auto&, View wire) {
    ++puts;
    require(crypto::ct_equal(wire, bytes("SLD2A-first")), "late ACK ignored");
    core.d2b_receive_wire(ack, 0, {}, client::DirectDelivery::preview_mailbox,
                          storage::InboxSlot{peer, 0, 7});
  });
  const auto progress = core.inbox_progress(peer);
  require(puts == 1 && result.flushed == 1 && !result.remaining && !result.unavailable &&
              Queue::list_entries(queue).empty() && progress && progress->next == 8 &&
              progress->gaps == std::vector<std::uint64_t>{0,1,2,3,4,5,6},
          "a later queued message was retried after its acknowledgement");
}

void ack_during_put(const fs::path& root, const std::string& pass, const std::string& bob) {
  const auto dir = root / "alice";
  const auto queue = dir / "preview-outbox";
  auto sender = client::Core::open_with_passphrase(dir, bytes(pass));
  auto recipient = client::Core::open_with_passphrase(root / "bob", bytes(pass));
  const auto peer = preview_transport::parse_hex_fixed<32>(bob);
  const auto sent = sender.d2b_send_message(peer, bytes("ack-during-put"));
  require(preview_transport::DesktopDispatch(sender, dir).recover() == 1, "stage follow-up message");
  // A receipt for this exact entry can retire it before the PUT callback returns.
  int puts = 0;
  const auto result = Queue::flush(queue, sender, [&](const auto& target, View wire) {
    ++puts;
    require(target == preview_transport::dm_oid(peer, sender.account().device, 1) &&
                crypto::ct_equal(wire, sent.wire), "wrong in-flight entry");
    const auto rx = recipient.d2b_receive_wire(wire);
    const auto ack = sender.d2b_receive_wire(rx.ack_wire);
    require(ack.kind == client::DirectWireEvent::received_ack && ack.msg_index == sent.msg_index &&
                sender.outbox_state(peer, 1, wire) == storage::OutboxState::retired,
            "ACK did not retire the in-flight entry");
  });
  require(puts == 1 && result.flushed == 1 && !result.remaining && !result.unavailable &&
              Queue::list_entries(queue).empty() && !preview_transport::DesktopDispatch(sender, dir).recover(),
          "in-flight ACK prevented cleanup or triggered another send");
}

void backlog(const fs::path& root, const std::string& pass, const std::string& bob,
             const std::string& phase) {
  const auto dir = root / "alice";
  const auto queue = dir / "preview-outbox";
  const auto recipient = services::from_hex(bob);
  client::DeviceId peer{};
  require(recipient.size() == peer.size(), "recipient length");
  std::copy_n(recipient.begin(), peer.size(), peer.begin());
  if (phase == "seed") {
    auto core = client::Core::open_with_passphrase(dir, bytes(pass));
    for (int i = 1; i < 252; ++i)
      core.d2b_send_message(peer, bytes("backlog-" + std::to_string(i)));
    return;
  }
  const auto start = phase == "drained" ? 252u : static_cast<unsigned>(std::stoul(phase.substr(6)));
  const auto end = std::min(start + 64, 252u);
  {
    std::unique_ptr<SealedDesktopBridge, decltype(&sealed_bridge_destroy)> bridge(
        sealed_bridge_create(dir.c_str(), nullptr, (root / "preview").c_str()), sealed_bridge_destroy);
    require(bridge != nullptr, "create backlog bridge");
    const auto boot = invoke(bridge.get(), "vault_unlock", "", "{\"passphrase\":\"" + pass + "\"}");
    const auto entries = Queue::list_entries(queue);
    if (entries.size() != end - start)
      throw std::runtime_error("expected " + std::to_string(end - start) +
                               " recovered entries, got " + std::to_string(entries.size()));
    if (start == 252) {
      const auto history = invoke(bridge.get(), "messages_list", field(boot, "profile_token"),
                                  "{\"peer_hex\":\"" + bob + "\"}");
      require(field(boot, "last_preview") == "backlog-251" &&
                  field(history, "body") == "backlog-2" &&
                  history.find("\"body\":\"backlog-251\"") != std::string::npos,
              "desktop preview or default 250-row window is stale");
    }
    if (start == 192) {
      const auto token = field(boot, "profile_token");
      const auto args = "{\"peer_hex\":\"" + bob + "\",\"seq\":250}";
      const auto check_recent = [&](std::string_view local250, std::string_view local251) {
        const auto history = invoke(bridge.get(), "messages_list", token,
                                    "{\"peer_hex\":\"" + bob + "\",\"limit\":2}");
        const auto next = history.rfind("{\"msg_id\"");
        require(next != std::string::npos, "missing final conversation row");
        const auto first = history.substr(0, next);
        const auto last = history.substr(next);
        require(field(first, "body") == "backlog-250" && field(first, "local_status") == local250 &&
                    field(last, "body") == "backlog-251" && field(last, "local_status") == local251 &&
                    field(first, "status") == "unconfirmed" && field(last, "status") == "unconfirmed",
                "adjacent messages lost their individual dispatch states");
      };
      check_recent("queued", "queued");
      // A readable queue with the right number of files can still be incomplete.
      const auto last = queue / Queue::entry_filename(peer, 251);
      fs::rename(last, root / "saved-wire");
      Queue::enqueue(queue, peer, 251, bytes("untracked-replacement"));
      require(invoke(bridge.get(), "bootstrap_state", "").find("\"outbox\":{\"available\":false")
                  != std::string::npos, "replacement hid missing wire");
      check_recent("unavailable", "unavailable");
      for (auto cmd : {"outbox_list", "message_cancel_outbox", "message_retry_outbox"})
        (void)invoke(bridge.get(), cmd, token, args, false);
      (void)invoke(bridge.get(), "message_send", token,
                   "{\"peer_hex\":\"" + bob + "\",\"body\":\"blocked\"}", false);
      require(fs::remove(last), "remove replacement");
      fs::rename(root / "saved-wire", last);
      (void)invoke(bridge.get(), "outbox_list", token);
      for (auto expected : {"\"cancelled\":true", "\"cancelled\":false"})
        require(invoke(bridge.get(), "message_cancel_outbox", token, args).find(expected)
                    != std::string::npos, "cancel outcome");
      // Recreate a file left behind by an interrupted unlink after cancellation.
      Queue::enqueue(queue, peer, 250, entries.at(250 - start).wire);
      check_recent("cancelled", "queued");
      Queue::enqueue(queue, peer, 999, bytes("untracked"));
      check_recent("cancelled", "held");
      require(Queue::cancel(queue, peer, 999), "remove untracked test file");
      check_recent("cancelled", "queued");
    }
  }
  auto core = client::Core::open_with_passphrase(dir, bytes(pass));
  const auto original = core.d2b_pending_outgoing_wires(peer, 300);
  require(original.size() == 252, "all original wires present");
  const auto first = core.d2b_pending_outgoing_wires(peer, 1);
  require(first.size() == 1 && first.front().wire == original.front().wire,
          "display limit changed inspection of retained wires");
  if (start == 252) {
    // Restore stale files under different slots after deleting the ledger.
    Queue::enqueue(queue, peer, 700, original.at(250).wire);
    Queue::enqueue(queue, peer, 701, original.at(251).wire);
    int puts = 0;
    const auto stale = Queue::flush(queue, core, [&](const auto&, View) { ++puts; });
    require(puts == 0 && stale.flushed == 0 && !stale.unavailable &&
            Queue::list_entries(queue).empty(), "terminal record sent again");
    // An untracked file later in the snapshot holds even earlier entries
    // for this peer. An unrelated, bound receipt can still drain.
    client::DeviceId other{9};
    const auto cursor = dir / "preview-seq";
    require(Queue::stage(queue, cursor / "held.out", core, peer, bytes("SLD2A-held")) == 252,
            "missing cursor reused a retired slot");
    Queue::enqueue(queue, peer, 703, bytes("old-file"));
    Queue::stage(queue, cursor / "other.out", core, other, bytes("SLD2A-other"));
    const auto held = queue / Queue::entry_filename(peer, 252);
    fs::rename(held, root / "missing-bound");
    const auto incomplete = Queue::flush(queue, core, [&](const auto&, View) { ++puts; });
    require(incomplete.unavailable && !puts && Queue::list_entries(queue).size() == 2,
            "incomplete queue allowed delivery to another peer");
    fs::rename(root / "missing-bound", held);
    const auto cancelled = Queue::stage(queue, cursor / "other.out", core, other, bytes("SLD2A-cancelled"));
    // Simulate a failed unlink after commit without relying on user permissions.
    const auto target = queue / Queue::entry_filename(other, cancelled);
    const auto saved = root / "cancelled-receipt";
    bool committed = false;
    const bool removed = Queue::cancel(queue, other, cancelled, std::nullopt, [&](View wire) {
      committed = core.retire_outbox(other, wire, true, cancelled);
      fs::rename(target, saved);
      fs::create_directories(target / "busy");
    });
    require(committed && !removed && fs::remove(target / "busy") && fs::remove(target),
            "unlink failure obscured the durable decision");
    fs::rename(saved, target);
    require(Queue::cancel(queue, other, cancelled, std::nullopt, [&](View wire) {
              require(!core.retire_outbox(other, wire, true, cancelled), "duplicate cancellation");
            }) &&
                Queue::stage(queue, cursor / "other.out", core, other, bytes("SLD2A-cancelled")) == cancelled &&
                !fs::exists(queue / Queue::entry_filename(other, cancelled)),
            "late receipt stage recreated a cancelled record");
    for (int attempt = 0; attempt < 2; ++attempt) {
      const auto mixed = Queue::flush(queue, core, [&](const auto& oid, View wire) {
        ++puts;
        require(oid == preview_transport::dm_oid(other, core.account().device, 0) &&
                crypto::ct_equal(wire, bytes("SLD2A-other")), "held recipient dispatched");
      });
      require(puts == 1 && !mixed.unavailable && mixed.remaining == 2 &&
              mixed.flushed == (attempt == 0 ? 1u : 0u), "incorrect recipient hold");
    }
    return;
  }
  if (start == 192) {
    Queue::enqueue(queue, peer, 999, original.at(251).wire);
    int puts = 0;
    const auto conflict = Queue::flush(queue, core, [&](const auto&, View) { ++puts; });
    require(conflict.unavailable && !puts && Queue::list_entries(queue).size() == 61,
            "duplicate sequence did not pause the complete queue");
    require(Queue::cancel(queue, peer, 999), "remove synthetic duplicate");
  }
  auto next = start;
  const auto result = Queue::flush(queue, core, [&](const auto& target, View wire) {
    if (next == 250) ++next;
    require(next < end && target == preview_transport::dm_oid(peer, core.account().device, next)
                && crypto::ct_equal(wire, original.at(next).wire), "unexpected delivery");
    fs_atomic::write_file_atomic(root / ("delivered-" + std::to_string(next)), wire);
    ++next;
  });
  require(next == end && !result.unavailable && result.remaining == 0 &&
              result.flushed == end - start - (start == 192 ? 1 : 0) && Queue::list_entries(queue).empty(),
          "lost, duplicated or cancelled delivery");
}

void receive_backlog(const fs::path& root, const std::string& pass, const std::string& alice,
                     const std::string& phase) {
  auto core = client::Core::open_with_passphrase(root / "bob", bytes(pass));
  client::DeviceId peer{};
  const auto sender = services::from_hex(alice);
  require(sender.size() == peer.size(), "sender length");
  std::copy_n(sender.begin(), peer.size(), peer.begin());
  const auto legacy = root / "bob/preview-seq" / (alice + ".in");
  const bool delayed = phase == "inbox-ahead";
  const auto before = core.inbox_progress(peer);
  if (delayed) {
    require(!before, "unexpected initial inbox state");
  } else {
    require(before && before->next == 252, "forgot progress after restart");
    // A stale file can no longer move a migrated cursor.
    preview_transport::store_seq(legacy, 0);
  }
  unsigned accepted = 0;
  for (unsigned round = 0; round < 40; ++round) {
    auto poll = preview_transport::inbox_poll(core, peer, legacy, round, 8);
    while (const auto slot = poll.take()) {
      const auto seq = *slot;
      const auto file = root / ("delivered-" + std::to_string(seq));
      if (seq == 250 || (delayed && seq == 249) || !fs::exists(file)) {
        poll.missing(seq);
        continue;
      }
      const auto wire = fs_atomic::read_file_bounded_no_symlink(file);
      const auto receive = [&](const auto& from) {
        return core.d2b_receive_wire(wire, 0, {}, client::DirectDelivery::preview_mailbox,
                                     storage::InboxSlot{from, poll.next(), seq});
      };
      if (seq == 0 || seq == 251) {
        auto wrong = peer;
        wrong.front() ^= 1;
        bool refused = false;
        try { (void)receive(wrong); } catch (const std::exception&) { refused = true; }
        require(refused && !core.inbox_progress(wrong), "mailbox peer mismatch changed progress");
      }
      auto rx = receive(peer);
      const auto body = seq == 0 ? std::string("offline-retry") : "backlog-" + std::to_string(seq);
      require(crypto::ct_equal(rx.plaintext.view(), bytes(body)), "received wrong plaintext");
      poll.accepted(seq);
      ++accepted;
    }
  }
  const auto after = core.inbox_progress(peer);
  const std::vector<std::uint64_t> gaps = delayed ? std::vector<std::uint64_t>{249, 250}
                                                  : std::vector<std::uint64_t>{250};
  require(after && after->next == 252 && after->gaps == gaps, "missing or consumed the wrong gap");
  require(accepted == (delayed ? 250u : phase == "inbox-late" ? 1u : 0u), "wrong delivery count");
  const auto all = core.d2b_conversation_messages(peer, 300);
  require(all.size() == (delayed ? 250u : 251u), "duplicate history after restart");
  if (phase == "inbox-reopened") {
    require(crypto::ct_equal(all[249].body.view(), bytes("backlog-251")) &&
                crypto::ct_equal(all[250].body.view(), bytes("backlog-249")),
            "late delivery must appear last in local commit order");
    for (const auto limit : {0u, 1u, 2u, 25u, 200u, 250u, 251u, 500u}) {
      const auto recent = core.d2b_conversation_messages(peer, limit);
      const auto count = std::min<std::size_t>(limit, all.size());
      require(recent.size() == count, "wrong conversation window size");
      for (std::size_t i = 0; i < count; ++i)
        require(recent[i].msg_id == all[all.size() - count + i].msg_id, "wrong conversation window");
    }
  }
}

void dispatch(const fs::path& root, const std::string& pass, const std::string& alice,
              const std::string& bob, bool crash) {
  auto core = client::Core::open_with_passphrase(root / "alice", bytes(pass));
  require(services::to_hex(core.account().device) == alice, "sender mismatch");
  const mailbox::NodeId id{7};
  auto node = crash ? mailbox::Node::provision(root / "relay", id)
                    : mailbox::Node::reopen(root / "relay", id);
  node.set_clock(crash ? 100 : 101);
  const auto original = fs_atomic::read_file_bounded_no_symlink(root / "cli.wire");
  const auto dir = root / "alice/preview-outbox";
  const auto entries = Queue::list_entries(dir);
  require(entries.size() == 1, "one queue record expected");
  const auto oid = preview_transport::dm_oid(entries.front().peer, core.account().device, 0);
  const auto ttl = preview_transport::kOperationTtlSeconds;
  const auto put = node.issue(oid, static_cast<uint8_t>(mailbox::Scope::put), ttl,
                              original.size(), 1, 0);
  const auto result = Queue::flush(dir, core, [&](const auto& target, View wire) {
    require(target == oid && crypto::ct_equal(wire, original), "retry changed object or bytes");
    const auto receipt = node.put(put, target, wire);
    require(receipt.accepted_at == 100 && mailbox::verify_receipt(receipt, node.verify_key()),
            "expected original signed receipt");
    if (crash) std::_Exit(73);
  });
  const auto counts = node.visibility();
  require(!crash && result.flushed == 1 && result.remaining == 0 && !result.unavailable &&
              Queue::list_entries(dir).empty() && counts.puts_accepted == 1 &&
              counts.objects == 1 && counts.retries == 1 && counts.stored_bytes == original.size(),
          "expected one durable put and one exact retry");
  const auto get = node.issue(oid, static_cast<uint8_t>(mailbox::Scope::get), ttl,
                              original.size(), 0, 1);
  const auto fetched = node.get(get, oid);
  require(fetched == original, "relay returned different bytes");
  fs_atomic::write_file_atomic(root / "delivery", fetched);
}

void mobile(const fs::path& root, const std::string& pass, const std::string& alice,
            std::string_view phase) {
  sealed_mobile_vault* raw = nullptr;
  require(sealed_mobile_vault_open((root / "bob").c_str(), bytes(pass).data(), pass.size(), &raw)
              == SEALED_MOBILE_OK && raw, "open mobile");
  std::unique_ptr<sealed_mobile_vault, decltype(&sealed_mobile_vault_destroy)> vault(
      raw, sealed_mobile_vault_destroy);
  if (phase == "bundle") {
    Bytes bundle(32768);
    size_t len = 0;
    require(sealed_mobile_vault_export_prekey_bundle(raw, bundle.data(), bundle.size(), &len)
                == SEALED_MOBILE_OK && len && len <= bundle.size(), "mobile prekey export");
    fs_atomic::write_file_atomic(root / "prekey", View(bundle).first(len));
    return;
  }
  const auto history = [&] {
    char* data = nullptr;
    const auto rc = sealed_mobile_vault_dm_history_json(raw, alice.c_str(), &data);
    std::unique_ptr<char, decltype(&sealed_mobile_free_string)> json(data, sealed_mobile_free_string);
    require(rc == SEALED_MOBILE_OK && data, "mobile history");
    return std::string(data);
  };
  if (phase == "mobile-window") {
    const auto json = history();
    require(field(json, "body") == "backlog-51" &&
                json.ends_with("\"body\":\"backlog-249\"}]") &&
                json.find("\"body\":\"backlog-251\"") != std::string::npos &&
                json.find("\"body\":\"backlog-250\"") == std::string::npos,
            "mobile history omitted recent delivery or included cancelled message");
    return;
  }
  const auto delivered = fs_atomic::read_file_bounded_no_symlink(root / "delivery");
  constexpr auto single = R"([{"dir":"in","status":"received","epoch":0,"index":0,"body":"offline-retry"}])";
  const bool replay = phase == "replay";
  require(history() == (replay ? single : "[]"), "mobile history before delivery");
  Bytes body(64, 0xa5), ack(256, 0xa5);
  size_t n = 1, m = 1;
  const int rc = sealed_mobile_vault_dm_recv(raw, delivered.data(), delivered.size(), body.data(),
                                             body.size(), &n, ack.data(), ack.size(), &m);
  if (replay) {
    require(rc == SEALED_MOBILE_ERR_INTERNAL && n == 0 && m == 0 &&
                body == Bytes(64, 0xa5) && ack == Bytes(256, 0xa5), "duplicate released output");
  } else {
    require(rc == SEALED_MOBILE_OK && n <= body.size() && m && m <= ack.size() &&
                crypto::ct_equal(View(body).first(n), bytes("offline-retry")), "mobile delivery");
    fs_atomic::write_file_atomic(root / "ack", View(ack).first(m));
  }
  require(history() == single, "expected a single incoming message");
  if (replay) {
    // The ABI groups replay and other errors together. Check the typed
    // result independently against the same wire and reopened vault.
    vault.reset();
    auto core = client::Core::open_with_passphrase(root / "bob", bytes(pass));
    try {
      (void)core.d2b_receive_wire(delivered);
    } catch (const direct::ReplayError&) {
      return;
    }
    throw std::runtime_error("expected replay rejection after reopening");
  }
}
}  // namespace

int main(int argc, char** argv) {
  if (argc != 5) return 2;
  const std::string phase = argv[1];
  try {
    std::string pass;
    require(static_cast<bool>(std::getline(std::cin, pass)), "missing fixture passphrase");
    const fs::path root = argv[2];
    if (phase == "relay-setup") {
      services::generate_ca_files(root / "ca.crt", root / "ca.key", "synthetic-retry-ca");
      services::issue_node_cert_files(root / "ca.crt", root / "ca.key", root / "leaf.crt",
                                      root / "leaf.key", "synthetic-retry", 10);
    } else if (phase.starts_with("lost-") || phase.starts_with("resume-") ||
               phase.starts_with("refetch-")) {
      std::signal(SIGPIPE, SIG_IGN);
      lost_reply(root, pass, argv[3], argv[4], phase);
    } else if (phase == "cancel") {
      desktop(root, pass, argv[4], phase);
    } else if (phase.starts_with("inbox-")) {
      receive_backlog(root, pass, argv[3], phase);
    } else if (phase == "ack-during-flush") {
      ack_during_flush(root, pass, argv[4]);
    } else if (phase == "ack-during-put") {
      ack_during_put(root, pass, argv[4]);
    } else if (phase.starts_with("receipt-")) {
      receipt_retry(root, pass, phase);
    } else if (phase == "seed" || phase.starts_with("batch-") || phase == "drained") {
      backlog(root, pass, argv[4], phase);
    } else if (phase == "stage") {
      const auto sender = client::Core::open_with_passphrase(root / "alice", bytes(pass));
      const auto recipient = services::from_hex(argv[4]);
      client::DeviceId peer{};
      require(recipient.size() == peer.size(), "recipient length");
      std::copy_n(recipient.begin(), peer.size(), peer.begin());
      const auto pending = sender.d2b_pending_outgoing_wires(peer);
      require(pending.size() == 1, "one committed outgoing wire");
      Queue::enqueue(root / "alice/preview-outbox", peer, 0, pending.front().wire);
    } else if (phase == "crash" || phase == "retry" || phase == "unconfirmed" || phase == "missing" ||
               phase == "confirmed-cancelled" || phase == "unconfirmed-cancelled" ||
               phase == "confirmed" || phase == "damaged" || phase == "full" || phase == "space") {
      desktop(root, pass, argv[4], phase);
      if (phase == "crash" || phase == "retry")
        dispatch(root, pass, argv[3], argv[4], phase == "crash");
    } else if (phase == "bundle" || phase == "receive" || phase == "replay" || phase == "mobile-window")
      mobile(root, pass, argv[3], phase);
    else return 2;
    std::cout << "ok " << phase << '\n';
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << phase << " failed: " << ex.what() << '\n';
    return 1;
  }
}
