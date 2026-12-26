// Synthetic P0 subprocess fixture. Only the transport callback is local.
// The CLI, desktop IPC, outbox, SQLite mailbox and mobile ABI use product code.
#include "sealed/preview_transport.hpp"
#include "sealed_desktop_bridge.h"
#include "sealed_mobile_abi.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <memory>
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

void desktop(const fs::path& root, const std::string& pass, const std::string& bob,
             std::string_view phase) {
  const bool queued = phase == "crash" || phase == "retry";
  const bool confirmed = phase == "confirmed";
  const auto dir = root / "alice";
  std::unique_ptr<SealedDesktopBridge, decltype(&sealed_bridge_destroy)> bridge(
      sealed_bridge_create(dir.c_str(), nullptr, (root / "preview").c_str()), sealed_bridge_destroy);
  require(bridge != nullptr, "create desktop bridge");
  const auto boot = invoke(bridge.get(), "vault_unlock", "", "{\"passphrase\":\"" + pass + "\"}");
  const auto token = field(boot, "profile_token");
  if (phase == "full" || phase == "space") {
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
      return;
    }
    const auto args = "{\"peer_hex\":\"" + bob + "\",\"body\":\"must-not-commit\"}";
    const auto error = invoke(bridge.get(), "message_send", token, args, false);
    require(error.find("Dispatch record full") != std::string::npos &&
                fs_atomic::read_file_bounded_no_symlink(ledger) == before &&
                Queue::list_entries(dir / "preview-outbox").empty(), "full dispatch record changed");
    return;
  }
  if (phase == "damaged") {
    require(boot.find("\"outbox\":{\"available\":false") != std::string::npos,
            "incomplete dispatch record must pause recovery");
    for (auto cmd : {"message_retry_outbox", "message_cancel_outbox"}) {
      const auto error = invoke(bridge.get(), cmd, token,
                                "{\"peer_hex\":\"" + bob + "\",\"seq\":0}", false);
      require(error.find("Outbox status unavailable") != std::string::npos, "queue action not blocked");
    }
    require(Queue::list_entries(dir / "preview-outbox").size() == 1, "damaged state changed queue");
    return;
  }
  const auto history = invoke(bridge.get(), "messages_list", token, "{\"peer_hex\":\"" + bob + "\"}");
  require(field(history, "body") == "offline-retry" && field(history, "direction") == "outgoing" &&
              field(history, "status") == (confirmed ? "acked" : "unconfirmed") &&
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
  const auto delivered = fs_atomic::read_file_bounded_no_symlink(root / "delivery");
  constexpr auto single = R"([{"dir":"in","status":"received","epoch":0,"index":0,"body":"offline-retry"}])";
  const bool replay = phase == "replay";
  require(history() == (replay ? single : "[]"), "mobile history before delivery");
  Bytes body(64, 0xa5), ack(256, 0xa5);
  size_t n = 1, m = 1;
  const int rc = sealed_mobile_vault_dm_recv(raw, delivered.data(), delivered.size(), body.data(),
                                             body.size(), &n, ack.data(), ack.size(), &m);
  if (replay) {
    require(rc != SEALED_MOBILE_OK && n == 0 && m == 0 &&
                body == Bytes(64, 0xa5) && ack == Bytes(256, 0xa5), "duplicate released output");
  } else {
    require(rc == SEALED_MOBILE_OK && n <= body.size() && m && m <= ack.size() &&
                crypto::ct_equal(View(body).first(n), bytes("offline-retry")), "mobile delivery");
    fs_atomic::write_file_atomic(root / "ack", View(ack).first(m));
  }
  require(history() == single, "expected a single incoming message");
}
}  // namespace

int main(int argc, char** argv) {
  if (argc != 5) return 2;
  const std::string phase = argv[1];
  try {
    std::string pass;
    require(static_cast<bool>(std::getline(std::cin, pass)), "missing fixture passphrase");
    const fs::path root = argv[2];
    if (phase == "stage") {
      const auto sender = client::Core::open_with_passphrase(root / "alice", bytes(pass));
      const auto recipient = services::from_hex(argv[4]);
      client::DeviceId peer{};
      require(recipient.size() == peer.size(), "recipient length");
      std::copy_n(recipient.begin(), peer.size(), peer.begin());
      const auto pending = sender.d2b_pending_outgoing_wires(peer);
      require(pending.size() == 1, "one committed outgoing wire");
      Queue::enqueue(root / "alice/preview-outbox", peer, 0, pending.front().wire);
    } else if (phase == "crash" || phase == "retry" || phase == "unconfirmed" ||
               phase == "confirmed" || phase == "damaged" || phase == "full" || phase == "space") {
      desktop(root, pass, argv[4], phase);
      if (phase == "crash" || phase == "retry")
        dispatch(root, pass, argv[3], argv[4], phase == "crash");
    } else if (phase == "bundle" || phase == "receive" || phase == "replay")
      mobile(root, pass, argv[3], phase);
    else return 2;
    std::cout << "ok " << phase << '\n';
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << phase << " failed: " << ex.what() << '\n';
    return 1;
  }
}
