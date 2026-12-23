#include "sealed/codec.hpp"
#include "sealed/services.hpp"
#include "soak_workspace.hpp"

#include <chrono>
#include <fstream>
#include <iostream>
#include <thread>
#include <stdexcept>

namespace {
using namespace sealed;
using namespace sealed::network;
using namespace sealed::services;

void expect(bool ok, const char* msg) {
  if (!ok) throw std::runtime_error(msg);
  std::cout << "ok " << msg << '\n';
}

std::string binary(View data) {
  return {reinterpret_cast<const char*>(data.data()), data.size()};
}

std::uint64_t wall_seconds() {
  using namespace std::chrono;
  return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

template <class F>
void refuse(F operation, const char* msg) {
  try {
    operation();
  } catch (const std::exception&) {
    expect(true, msg);
    return;
  }
  throw std::runtime_error(msg);
}

// Invoke the daemon handlers directly. Each scenario starts at sequence one so
// an unrelated missing predecessor cannot explain a rejection.
void check_window(const std::filesystem::path& root, std::uint64_t issued_at, bool future) {
  NodeId op{};
  op.fill(0x42);
  auto key = crypto::SigningKey::generate();
  auto pub = key.export_public();
  WitnessQuorum quorum({{crypto::sha256(pub), pub}}, 1);
  auto dir = Directory::create(root / "directory", op, quorum.digest());
  auto witness = WitnessNode::create_with_key(root / "witness", std::move(key), op,
                                              dir.authority_verify_key(), quorum.digest());
  std::mutex mu;
  auto endorse = make_witness_handler(witness, mu);
  dir.set_clock(issued_at);
  const auto cp = dir.sign_checkpoint(300);
  const auto wire = binary(encode_checkpoint_wire(cp));
  Bytes timestamp;
  codec::append_u64(timestamp, issued_at);
  expect(endorse({"POST", "/v2/witness/endorse", binary(timestamp) + wire}).status == "400",
         "request with a client clock is refused");
  expect(endorse({"POST", "/v2/witness/endorse", wire}).status == "403",
         "witness refuses a signed checkpoint outside its local window");
  expect(!WitnessNode::open(root / "witness").latest_checkpoint(),
         "refusal leaves no durable endorsement");
  if (future) {
    dir = Directory::open(root / "directory", op);
    dir.set_clock(wall_seconds());
    refuse([&] { dir.sign_checkpoint(300); }, "offline signer rejects clock regression");
    const auto saved = Directory::open(root / "directory", op).latest_checkpoint();
    expect(saved && binary(encode_checkpoint_wire(*saved)) == wire,
           "reopened authority refuses clock regression and preserves the prior checkpoint");
  }
}

void check_live(const std::filesystem::path& root) {
  NodeId op{};
  op.fill(0x43);
  auto key = crypto::SigningKey::generate();
  auto pub = key.export_public();
  WitnessQuorum quorum({{crypto::sha256(pub), pub}}, 1);
  auto dir = Directory::create(root / "directory", op, quorum.digest());
  auto witness = WitnessNode::create_with_key(root / "witness", std::move(key), op,
                                              dir.authority_verify_key(), quorum.digest());
  std::mutex mu;
  auto node_key = crypto::SigningKey::generate();
  dir.set_clock(wall_seconds());
  const auto desc = dir.provision(node_key, static_cast<std::uint8_t>(Role::mailbox), 900, {});
  refuse([&] { dir.sign_checkpoint(0); }, "zero lifetime is refused");
  refuse([&] { dir.sign_checkpoint(301); }, "overlong lifetime is refused");
  refuse([&] { dir.export_snapshot(root / "unsigned"); }, "unsigned export refused");
  expect(!dir.latest_checkpoint(), "refusals leave the sequence untouched");
  for (std::uint64_t seq : {1, 2}) {
    dir.set_clock(wall_seconds());
    const auto signed_cp = dir.sign_checkpoint(300);
    const auto destination = root / std::to_string(seq);
    const auto pin = dir.export_snapshot(destination);
    const auto view = DirectorySnapshot::open(destination, op, pin, wall_seconds());
    const auto& cp = view.checkpoint();
    expect(cp.sequence == seq && cp.expires_at == cp.issued_at + 300 &&
               pin == checkpoint_digest(signed_cp) && view.current(cp.issued_at) &&
               !view.current(cp.expires_at) && !view.current(cp.issued_at - 1),
           "snapshot bound to the exact signed five-minute interval");
    refuse([&] { DirectorySnapshot::open(destination, op, pin, cp.expires_at); },
           "startup at expiry refused");
    refuse([&] { DirectorySnapshot::open(destination, op, pin, cp.issued_at - 1); },
           "startup before issuance refused");
    refuse([&] { DirectorySnapshot::open(destination, NodeId{}, pin, cp.issued_at); },
           "wrong operator refused");
    refuse([&] { DirectorySnapshot::open(destination, op, Digest{}, cp.issued_at); },
           "untrusted checkpoint refused");
    const auto authority = make_authority_handler(view);
    Bytes ttl;
    codec::append_u64(ttl, 300);
    for (const RpcRequest& r : {
             RpcRequest{"POST", "/v2/directory/checkpoint", binary(ttl)},
             RpcRequest{"POST", "/v2/directory/publish", binary(encode_descriptor_wire(desc))},
             RpcRequest{"POST", "/v2/directory/revoke", binary(desc.id)},
             RpcRequest{"PUT", "/v2/directory/checkpoint", ""},
             RpcRequest{"GET", "/v2/directory/info", "body"}}) {
      auto denied = authority(r);
      expect(denied.status == "403" && denied.body == "read-only", "write or body refused");
    }
    const auto response = authority({"GET", "/v2/directory/checkpoint", ""});
    expect(response.status == "200" && response.body == binary(encode_checkpoint_wire(cp)) &&
               authority({"GET", "/v2/directory/info", ""}).status == "200" &&
               authority({"GET", "/v2/directory/descriptors", ""}).status == "200" &&
               authority({"GET", "/v2/directory/publish", ""}).status == "404" &&
               view.descriptors().size() == (seq == 1 ? 1 : 0),
           "verified public data available, unsupported paths absent");
    const RpcRequest request{"POST", "/v2/witness/endorse", response.body};
    auto result = make_witness_handler(witness, mu)(request);
    expect(result.status == "200", "witness admitted a current checkpoint");
    const auto end = decode_endorsement_wire(
        View{reinterpret_cast<const Byte*>(result.body.data()), result.body.size()});
    expect(quorum.verify_checkpoint(cp, {end}, dir.authority_verify_key(), wall_seconds()),
           "client independently verified the returned endorsement");
    witness = WitnessNode::open(root / "witness");
    auto replay = make_witness_handler(witness, mu)(request);
    expect(replay.status == "200" && replay.body == result.body,
           "restart preserves the exact current endorsement");

    // Change one field at a time. Restore the positive control between checks.
    auto change = [&](const char* file, std::streamoff offset) {
      std::fstream io(destination / file, std::ios::in | std::ios::out | std::ios::binary);
      io.exceptions(std::ios::badbit | std::ios::failbit);
      io.seekg(offset, offset < 0 ? std::ios::end : std::ios::beg);
      const auto position = io.tellg();
      char ch = 0;
      io.get(ch);
      io.seekp(position);
      if (offset == -1) {
        // Change a revoked ID to another canonical hex ID so parsing alone cannot reject it.
        constexpr std::string_view digits = "0123456789abcdef";
        io.put(digits.at(digits.find(ch) ^ 1));
      } else {
        io.put(ch ^ 1);
      }
      io.close();
    };
    auto reject_change = [&](const char* file, std::streamoff offset, const char* msg) {
      change(file, offset);
      refuse([&] { DirectorySnapshot::open(destination, op, pin, wall_seconds()); }, msg);
      change(file, offset);
      (void)DirectorySnapshot::open(destination, op, pin, wall_seconds());
    };
    reject_change("authority.pub", 0, "changed authority key refused");
    // SLDR2 header and the last byte of the checkpoint signature.
    constexpr std::streamoff header = 5 + 32 + 3 * 8 + 32 + 32 + 1;
    reject_change("directory.state", header - 2, "changed witness digest refused");
    reject_change("directory.state", header + encode_checkpoint_wire(cp).size() - 1,
                  "invalid signature refused even with the correct checkpoint body pin");
    if (seq == 1) {
      reject_change("directory.state", -5, "changed descriptor refused");
      dir.revoke(desc.id);
      refuse([&] { dir.export_snapshot(root / "mixed"); }, "unsigned membership change refused");
      expect(authority({"GET", "/v2/directory/checkpoint", ""}).body == response.body,
             "local edits do not hot-reload");
    } else {
      reject_change("directory.state", -1, "changed revocation refused");
    }
  }
  dir.set_clock(wall_seconds());
  const auto short_cp = dir.sign_checkpoint(4);
  const auto pin = dir.export_snapshot(root / "short");
  const auto handler = make_authority_handler(
      DirectorySnapshot::open(root / "short", op, pin, wall_seconds()));
  expect(handler({"GET", "/v2/directory/info", ""}).status == "200", "live before expiry");
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
  while (wall_seconds() < short_cp.expires_at && std::chrono::steady_clock::now() < deadline)
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  for (auto path : {"/v2/directory/info", "/v2/directory/checkpoint", "/v2/directory/descriptors"})
    expect(handler({"GET", path, ""}).status == "503", "no directory data after live expiry");
  expect(handler({"GET", "/v2/health", ""}).status == "200", "health is process liveness only");
  auto recovered = Directory::open(root / "directory", op);
  recovered.set_clock(wall_seconds());
  expect(recovered.authenticated_predecessor() == pin, "expired signed anchor recoverable");
  refuse([&] { recovered.export_snapshot(root / "expired"); }, "expired export refused");
  expect(recovered.sign_checkpoint(300).prev_checkpoint_digest == pin,
         "renewal preserves the authenticated historical predecessor");
}
}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) return 64;
  try {
    sealed::soak::Workspace work(argv[1]);
    const auto now = wall_seconds();
    check_window(work.path() / "expired", now - 3600, false);
    check_window(work.path() / "future", now + 3600, true);
    check_live(work.path() / "current");
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << ex.what() << '\n';
    return 1;
  }
}
