#include "../apps/mailbox_storage.hpp"
#include "sealed/codec.hpp"
#include "sealed/preview_transport.hpp"
#include "soak_workspace.hpp"

#include <chrono>
#include <iostream>
#include <thread>

namespace {
using namespace sealed;
using namespace sealed::services;
using namespace std::chrono_literals;
namespace fs = std::filesystem;

static_assert(preview_transport::kOperationTtlSeconds == 60);
static_assert(preview_transport::kRequestTimeout == 10s);
static_assert(mailbox::kDefaultRetentionTtlSeconds == 14 * 86400);
static_assert(mailbox::kMaxRetentionTtlSeconds == 30 * 86400);

void expect(bool ok, const char* msg) {
  if (!ok) throw std::runtime_error(msg);
  std::cout << "ok " << msg << '\n';
}

std::string binary(crypto::View bytes) {
  return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

std::uint64_t now() {
  using namespace std::chrono;
  return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

void check_storage(const fs::path& root, const mailbox::NodeId& id) {
  auto refused = [&](const fs::path& path, const mailbox::NodeId& expected) {
    try { (void)preview::open_mailbox_stores(path, expected, 4096); }
    catch (const std::exception&) { return true; }
    return false;
  };
  const auto old = root / "old";
  fs::create_directory(old);
  expect(refused(old, id) && fs::is_empty(old), "existing empty root refused");
  {
    auto legacy = mailbox::Node::provision(old / "mailbox", id);
    legacy.set_clock(1000);
    auto cap = legacy.issue({}, 1, 60, 1, 1, 0);
    legacy.put(cap, {}, Bytes{1});
  }
  // Exclusive recovery would sweep this orphan if the old store were opened.
  const auto probe = old / "mailbox/objects/probe";
  fs_atomic::write_file_atomic(probe, Bytes{1, 2, 3});
  expect(refused(old, id) && fs_atomic::read_file_bounded_no_symlink(probe) == Bytes{1, 2, 3} &&
             !fs::exists(old / "shardstore") && !fs::exists(old / "unix-time-v1"),
         "unmarked legacy data refused before recovery or provisioning");
  const auto clean = root / "clean";
  Bytes key;
  {
    auto stores = preview::open_mailbox_stores(clean, id, 4096);
    key = stores.shards.verify_key();
  }
  auto wrong = id;
  wrong.front() ^= 1;
  expect(refused(clean, wrong), "marker requires the original node id");
  expect(preview::open_mailbox_stores(clean, id, 4096).shards.verify_key() == key,
         "new store reopens with same identity");
  bool rejected = false;
  try {
    (void)mailbox::Node::reopen(clean / "mailbox", id,
                               {.max_ttl_seconds = mailbox::kMaxRetentionTtlSeconds + 1});
  } catch (const std::runtime_error&) {
    rejected = true;
  }
  expect(rejected, "reopen refuses retention longer than 30 days");
  fs::rename(clean / "unix-time-v1", clean / "saved");
  fs::create_symlink("saved", clean / "unix-time-v1");
  expect(refused(clean, id), "marker symlink refused");
  fs::remove(clean / "unix-time-v1");
  fs::rename(clean / "saved", clean / "unix-time-v1");
  fs::remove(clean / "shardstore/shard.key");
  expect(refused(clean, id) && !fs::exists(clean / "shardstore/shard.key"),
         "incomplete store cannot regenerate keys on restart");
}

// Use real service handlers with a two-slot mailbox. No sockets or clock override.
void check_lifetime(const fs::path& root, const mailbox::NodeId& id) {
  const mailbox::ObjectId oid{42};
  auto issue = [&](RpcHandler& rpc, bool shard, std::uint64_t ttl) {
    Bytes request(oid.begin(), oid.end());
    request.push_back(3);  // put and get
    codec::append_u64(request, ttl);
    codec::append_u64(request, 100);
    if (!shard) {
      codec::append_u32(request, 1);
      codec::append_u32(request, 4);
    }
    return rpc({"POST", shard ? "/v2/shards/issue" : "/v2/mailbox/issue", binary(request)});
  };
  const mailbox::Limits limits{.max_capabilities = 2};
  constexpr auto max = mailbox::kMaxRetentionTtlSeconds;
  RpcRequest read{"POST", "/v2/mailbox/get", {}};
  RpcRequest head{"POST", "/v2/shards/head", {}};
  const std::string payload = "opaque test payload";
  std::mutex mu;
  {
    auto mb = mailbox::Node::provision(root / "small", id, limits);
    auto shards = ShardStore::open_or_create(root / "pieces", id, 4096);
    auto rpc = make_mailbox_handler(mb, shards, mu);
    for (bool shard : {true, false}) {
      expect(issue(rpc, shard, 0).status == "400" && issue(rpc, shard, max + 1).status == "400",
             "zero and overlong grants refused");
      expect(issue(rpc, shard, max).status == "200", "30-day boundary accepted");
    }
    const auto start = now();
    auto token = issue(rpc, true, 3);
    auto grant = issue(rpc, false, 3);
    expect(token.status == "200" && grant.status == "200", "short grants issued");
    const auto cap = decode_capability_wire(
        {reinterpret_cast<const crypto::Byte*>(grant.body.data()), grant.body.size()});
    expect(cap.expires_at >= start + 3 && cap.expires_at <= now() + 3, "wall-clock expiration");
    read.body = grant.body + binary(oid);
    head.body = token.body + binary(oid) + char(0);
    auto put = rpc({"POST", "/v2/mailbox/put", read.body + payload});
    expect(put.status == "200" && rpc(read).body == payload && rpc(head).status == "200",
           "mailbox and shard usable before expiry");
    const auto receipt = decode_receipt_wire(
        {reinterpret_cast<const crypto::Byte*>(put.body.data()), put.body.size()});
    expect(receipt.accepted_at >= start && receipt.accepted_at <= now() &&
               receipt.expires_at == receipt.accepted_at + mailbox::kDefaultRetentionTtlSeconds,
           "wall-clock receipt retains the object for 14 days");
    expect(issue(rpc, false, 60).status == "403", "two live grants fill both slots");
    std::this_thread::sleep_for(3s);
    expect(rpc(read).status == "403" && rpc(head).status == "403",
           "same handlers reject both expired grants");
    const auto renewed = issue(rpc, false, 60);
    expect(renewed.status == "200" && issue(rpc, false, 60).status == "403" &&
               mb.visibility().gc_removed == 1, "only the expired slot was reclaimed");
    expect(rpc({"POST", read.path, renewed.body + binary(oid)}).body == payload,
           "short token expiry preserves the retained object");
  }
  auto mb = mailbox::Node::reopen(root / "small", id, limits);
  auto shards = ShardStore::open_or_create(root / "pieces", id, 4096);
  auto rpc = make_mailbox_handler(mb, shards, mu);
  expect(rpc(read).status == "403" && rpc(head).status == "403", "restart does not renew grants");
  const auto size = fs::file_size(root / "pieces/shard_caps.bin");
  expect(issue(rpc, true, 60).status == "200" && fs::file_size(root / "pieces/shard_caps.bin") == size,
         "shard issuance reclaimed the expired commitment");
}
}  // namespace

int main(int argc, char** argv) {
  try {
    if (argc != 2) return 2;
    sealed::soak::Workspace work(argv[1]);
    const sealed::mailbox::NodeId id{1};
    check_storage(work.path(), id);
    check_lifetime(work.path(), id);
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << ex.what() << '\n';
    return 1;
  }
}
