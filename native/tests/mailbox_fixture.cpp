// Synthetic subprocess fixture for mailbox crash-boundary and multi-process concurrency tests.
#include "sealed/mailbox.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace fs = std::filesystem;
using namespace sealed::mailbox;

namespace {

NodeId make_node_id(std::uint8_t tag) {
  NodeId id{};
  id.fill(tag);
  return id;
}

ObjectId make_obj_id(std::uint8_t tag) {
  ObjectId id{};
  id.fill(tag);
  return id;
}

void write_cap_file(const fs::path& p, const Capability& c) {
  std::ofstream out(p, std::ios::binary | std::ios::trunc);
  out.write(reinterpret_cast<const char*>(&c), sizeof(c));
  if (!out) {
    throw std::runtime_error("write cap fixture");
  }
}

Capability read_cap_file(const fs::path& p) {
  Capability c{};
  std::ifstream in(p, std::ios::binary);
  in.read(reinterpret_cast<char*>(&c), sizeof(c));
  if (!in) {
    throw std::runtime_error("read cap fixture");
  }
  return c;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 3) {
    return 2;
  }
  const std::string_view op = argv[1];
  const fs::path root = argv[2];
  const Limits limits{.max_object_bytes = 4096, .max_store_bytes = 16384, .max_objects = 1};
  const NodeId nid = make_node_id(1);
  const ObjectId oid = make_obj_id(7);
  const std::string payload = "synthetic-mailbox-ciphertext-record-0001";
  const sealed::crypto::View wire{reinterpret_cast<const Byte*>(payload.data()), payload.size()};

  try {
    if (op == "provision") {
      auto node = Node::provision(root, nid, limits);
      node.set_clock(1000);
      auto cap = node.issue(
          oid,
          static_cast<std::uint8_t>(Scope::put) | static_cast<std::uint8_t>(Scope::get) |
              static_cast<std::uint8_t>(Scope::remove) | static_cast<std::uint8_t>(Scope::receipt),
          1000, wire.size(), 1, 1);
      write_cap_file(root.parent_path() / "cap.bin", cap);
      return 0;
    }
    if (op == "provision-race-objects") {
      auto node = Node::provision(root, nid, limits);
      node.set_clock(1000);
      for (std::uint8_t i = 1; i <= 4; ++i) {
        auto id_i = make_obj_id(i);
        auto cap = node.issue(id_i, static_cast<std::uint8_t>(Scope::put), 1000, wire.size(), 1, 0);
        write_cap_file(root.parent_path() / ("cap-" + std::to_string(i) + ".bin"), cap);
      }
      return 0;
    }

    auto node = Node::reopen(root, nid, limits);
    // Keep the post-commit writer earlier than all recovery operations.
    node.set_clock(op == "commit-first" ? 1025 : 1050);

    if (op == "recover-put") {
      const auto original = read_cap_file(root.parent_path() / "cap.bin");
      const auto saved = node.receipt(original, oid);
      if (!saved || !verify_receipt(*saved, node.verify_key()) || saved->issuer != nid ||
          saved->object != oid || saved->wire_digest != sealed::crypto::sha256(wire) ||
          saved->size != wire.size() ||
          saved->capability_commitment != sealed::crypto::sha256(original.token)) {
        throw std::runtime_error("invalid committed receipt before retry");
      }
      const auto retry = node.put(original, oid, wire);
      if (retry.issuer != saved->issuer || retry.object != saved->object ||
          retry.capability_commitment != saved->capability_commitment ||
          retry.wire_digest != saved->wire_digest || retry.size != saved->size ||
          retry.accepted_at != saved->accepted_at || retry.expires_at != saved->expires_at ||
          retry.auth_tag != saved->auth_tag || retry.node_signature != saved->node_signature) {
        throw std::runtime_error("retry replaced the committed receipt");
      }
      const auto second = make_obj_id(8);
      const auto grant = node.issue(second, static_cast<std::uint8_t>(Scope::put), 60, wire.size(), 1, 0);
      try {
        (void)node.put(grant, second, wire);
      } catch (const Denied& ex) {
        if (std::string_view(ex.what()) == "object quota") return 0;
        throw;
      }
      throw std::runtime_error("committed object lost its slot");
    }
    if (op == "check-retry-budgets") {
      const auto original = read_cap_file(root.parent_path() / "cap.bin");
      const auto fresh = node.issue(oid, static_cast<std::uint8_t>(Scope::put), 60, wire.size(), 1, 0);
      const auto retry = node.put(fresh, oid, wire);
      if (!verify_receipt(retry, node.verify_key()) ||
          retry.capability_commitment != sealed::crypto::sha256(original.token)) {
        throw std::runtime_error("fresh retry lost original grant binding");
      }
      // Only a vacant slot exercises new-admission checks. Explicitly remove
      // the synthetic object after verifying recovery and try different bytes.
      node.remove(original, oid);
      Bytes next(wire.begin(), wire.end());
      next.back() ^= 1;
      try {
        (void)node.put(original, oid, next);
        throw std::runtime_error("the original admission was refunded");
      } catch (const Denied& ex) {
        if (std::string_view(ex.what()) != "put budget exhausted") throw;
      }
      const auto admitted = node.put(fresh, oid, next);
      if (!verify_receipt(admitted, node.verify_key()) ||
          admitted.capability_commitment != sealed::crypto::sha256(fresh.token) ||
          admitted.wire_digest != sealed::crypto::sha256(next)) {
        throw std::runtime_error("retry consumed the fresh grant");
      }
      return 0;
    }
    if (op == "put" || op == "fresh-put" || op == "commit-first") {
      auto cap = op == "fresh-put"
          ? node.issue(oid, static_cast<std::uint8_t>(Scope::put), 1000, wire.size(), 1, 0)
          : read_cap_file(root.parent_path() / "cap.bin");
      auto r = node.put(cap, oid, wire);
      if (!verify_receipt(r, node.verify_key())) {
        return 3;
      }
      return 0;
    }
    if (op == "put-i" && argc >= 4) {
      const auto idx = static_cast<std::uint8_t>(std::atoi(argv[3]));
      auto cap = read_cap_file(root.parent_path() / ("cap-" + std::to_string(idx) + ".bin"));
      (void)node.put(cap, make_obj_id(idx), wire);
      return 0;
    }
    if (op == "get") {
      auto cap = read_cap_file(root.parent_path() / "cap.bin");
      auto got = node.get(cap, oid);
      if (got.size() != wire.size() || std::memcmp(got.data(), wire.data(), wire.size()) != 0) {
        return 4;
      }
      return 0;
    }
    if (op == "remove") {
      auto cap = read_cap_file(root.parent_path() / "cap.bin");
      node.remove(cap, oid);
      return 0;
    }
    if (op == "revoke") {
      auto cap = read_cap_file(root.parent_path() / "cap.bin");
      node.revoke(sealed::crypto::sha256(cap.token));
      return 0;
    }
    if (op == "status") {
      auto v = node.visibility();
      std::cout << v.objects << ',' << v.stored_bytes << ',' << v.puts_accepted << ','
                << v.gets_served << ',' << v.retries << '\n';
      return 0;
    }
    return 2;
  } catch (const std::exception& ex) {
    std::cerr << ex.what() << '\n';
    return 1;
  }
}
