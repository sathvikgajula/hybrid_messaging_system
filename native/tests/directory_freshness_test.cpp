#include "sealed/codec.hpp"
#include "sealed/services.hpp"
#include "soak_workspace.hpp"

#include <chrono>
#include <iostream>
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
    Bytes input;
    codec::append_u64(input, 300);
    const auto result = make_authority_handler(dir, mu)(
        {"POST", "/v2/directory/checkpoint", binary(input)});
    const auto saved = Directory::open(root / "directory", op).latest_checkpoint();
    expect(result.status == "400" && saved && binary(encode_checkpoint_wire(*saved)) == wire,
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
  auto authority = make_authority_handler(dir, mu);
  auto issue = [&](std::uint64_t ttl) {
    Bytes input;
    codec::append_u64(input, ttl);
    return authority({"POST", "/v2/directory/checkpoint", binary(input)});
  };
  expect(issue(0).status == "400" && issue(301).status == "400" && !dir.latest_checkpoint(),
         "out-of-policy lifetimes leave the sequence untouched");
  for (std::uint64_t seq : {1, 2}) {
    dir.set_clock(1);  // service must refresh on every request
    const auto before = wall_seconds();
    auto response = issue(300);
    const auto cp = dir.latest_checkpoint();
    expect(response.status == "200" && cp && cp->sequence == seq && cp->issued_at >= before &&
               cp->issued_at <= wall_seconds() && cp->expires_at == cp->issued_at + 300 &&
               response.body == binary(encode_checkpoint_wire(*cp)),
           "authority timestamps the checkpoint at request time");
    const RpcRequest request{"POST", "/v2/witness/endorse", response.body};
    auto result = make_witness_handler(witness, mu)(request);
    expect(result.status == "200", "witness admitted a current checkpoint");
    const auto end = decode_endorsement_wire(
        View{reinterpret_cast<const Byte*>(result.body.data()), result.body.size()});
    expect(quorum.verify_checkpoint(*cp, {end}, dir.authority_verify_key(), wall_seconds()),
           "client independently verified the returned endorsement");
    witness = WitnessNode::open(root / "witness");
    auto replay = make_witness_handler(witness, mu)(request);
    expect(replay.status == "200" && replay.body == result.body,
           "restart preserves the exact current endorsement");
  }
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
