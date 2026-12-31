// One operation per process. The Rust fixture supervises the disposable test
// vault and owns its random wrapping key. Only this test binary accepts frames.
#include "fixture_identity.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <sys/stat.h>

namespace {
using namespace sealed::research_mls;
using namespace sealed::research_mls::fixture;
using sealed::client::CredentialPurpose;
using sealed::client::DeviceRole;
using sealed::crypto::SigningKey;
constexpr std::size_t limit = 1024 * 1024;
const Bytes gid{'S','e','a','l','e','d','-','R','E','S'};

void require(bool ok, const char* what) {
  if (!ok) throw std::runtime_error(what);
}

void read_exact(std::span<Byte> out) {
  require(static_cast<bool>(std::cin.read(reinterpret_cast<char*>(out.data()), out.size())),
          "truncated frame");
}

Bytes read_frame() {
  std::array<Byte, 4> size{};
  read_exact(size);
  std::size_t n = 0;
  for (auto b : size) n = (n << 8) | b;
  require(n && n <= limit, "invalid frame length");
  Bytes bytes(n);
  read_exact(bytes);
  return bytes;
}

void finish_input() {
  require(std::cin.peek() == std::char_traits<char>::eof() && !std::cin.bad(), "extra input");
}

void emit(View bytes) {
  require(!bytes.empty() && bytes.size() <= limit, "invalid output size");
  for (int shift : {24, 16, 8, 0}) std::cout.put(static_cast<char>((bytes.size() >> shift) & 255));
  std::cout.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
  require(static_cast<bool>(std::cout.flush()), "write error");
}

template<class Operation>
void must_refuse(Operation operation, std::string_view reason) {
  try {
    operation();
  } catch (const std::runtime_error& e) {
    if (reason == e.what()) return;
    throw;
  }
  throw std::runtime_error("unexpected acceptance");
}

void run(std::string_view op) {
  std::array<Byte, 32> key{};
  read_exact(key);
  const std::filesystem::path state = "admin.slgs";
  MlsPolicyContext policy{};
  policy.now_s = 1050;
  if (op == "enroll") {
    auto peer_vk = read_frame();
    finish_input();
    require(!std::filesystem::exists(state), "occupied fixture");
    auto admin_root = SigningKey::generate();
    auto peer_root = SigningKey::generate();
    auto admin = TestDeviceIdentity::make(admin_root, CredentialPurpose::primary_genesis,
                                           DeviceRole::primary_root);
    auto peer = TestDeviceIdentity::make(peer_root, CredentialPurpose::primary_genesis,
                                         DeviceRole::primary_root);
    auto binding = make_mls_credential_binding(peer.slcr1, peer.device_sk, peer_vk,
                                               GroupRole::member, policy.now_s);
    const auto admin_vk = admin_root.export_public();
    const auto peer_root_vk = peer_root.export_public();
    policy.trust_root_vk(admin_vk);
    policy.trust_root_vk(peer_root_vk);
    auto device = DurableMlsDevice::create(state, key, admin.slcr1, admin.device_sk,
                                           GroupRole::admin, policy.now_s);
    auto info = device.create_group(gid, policy);
    require(info.active && info.epoch == 0 && info.members.size() == 1, "group creation");
    emit(admin_vk);
    emit(peer_root_vk);
    emit(device.credential_wire());
    emit(device.leaf_verify_key());
    emit(binding);
    emit(peer_vk);
    return;
  }

  auto admin_root = read_frame();
  auto peer_root = read_frame();
  require(admin_root != peer_root, "distinct roots");
  policy.trust_root_vk(admin_root);
  policy.trust_root_vk(peer_root);
  const auto admin_wire = read_frame();
  const auto admin_key = read_frame();
  const auto peer_wire = read_frame();
  const auto peer_key = read_frame();
  require(!admin_key.empty() && !peer_key.empty() && admin_key != peer_key, "leaf keys");
  policy.enrolled_leaves.emplace();
  policy.enrolled_leaves->emplace(0, admin_wire);
  policy.enrolled_leaves->emplace(1, peer_wire);
  const auto admin_pin = verify_mls_credential_binding(admin_wire, admin_key, policy, 0);
  const auto peer_pin = verify_mls_credential_binding(peer_wire, peer_key, policy, 1);
  require(admin_pin.device_cred.root_vk == admin_root && admin_pin.role == GroupRole::admin &&
          peer_pin.device_cred.root_vk == peer_root && peer_pin.role == GroupRole::member &&
          admin_pin.device_cred.device != peer_pin.device_cred.device, "role and account pins");
  auto device = DurableMlsDevice::reopen(state, key);
  require(!device.is_forked() && device.role() == GroupRole::admin &&
          device.credential_wire() == admin_wire && device.leaf_verify_key() == admin_key &&
          !std::filesystem::exists("admin.slgs.pending"), "reopen");
  const auto info = device.group_info(gid, policy);
  require(info.active && !info.forked, "inactive");
  auto verify_peer = [&](const VerifiedMlsMember& m) {
    require(m.leaf_index == 1 && m.role == GroupRole::member && m.device_cred.root_vk == peer_root &&
            m.device_cred.device == peer_pin.device_cred.device &&
            m.device_cred.root_signature == peer_pin.device_cred.root_signature &&
            m.mls_leaf_vk == peer_key, "peer binding");
  };
  require(info.members.size() == 1 || info.members.size() == 2, "roster size");
  const auto& self = info.members.front();
  require(self.leaf_index == 0 && self.role == GroupRole::admin &&
          self.device_cred.root_signature == admin_pin.device_cred.root_signature &&
          self.mls_leaf_vk == admin_key, "admin roster pin");
  if (info.members.size() == 2) {
    require(info.members[1].leaf_index == 1, "peer index");
    verify_peer(info.members[1]);
  }
  if (op == "add") {
    auto package = read_frame();
    finish_input();
    verify_peer(DurableMlsDevice::inspect_and_verify_key_package(package, policy));
    auto result = device.add_members(gid, {package}, policy);
    require(result.epoch == 1, "add epoch");
    emit(result.welcome_wire);
  } else if (op == "rotate") {
    finish_input();
    auto update = device.self_update(gid);
    require(update.epoch == info.epoch + 1, "rotation");
    emit(update.commit_wire);
  } else if (op == "send") {
    finish_input();
    emit(device.protect_app(gid, Bytes{4, 5, 6}));
  } else if (op == "remove") {
    finish_input();
    require(info.members.size() == 2, "roster before removal");
    verify_peer(info.members.at(1));
    emit(device.remove_member(gid, 1).commit_wire);
  } else if (op == "epoch") {
    finish_input();
    require(info.epoch <= 5, "unexpected epoch");
    emit(Bytes{static_cast<Byte>(info.epoch), static_cast<Byte>(info.members.size())});
  } else {
    auto wire = read_frame();
    finish_input();
    if (op == "receive") {
      auto message = device.unprotect_app(gid, wire, policy);
      verify_peer(message.sender);
      require(message.plaintext == Bytes({1, 2, 3}), "unexpected plaintext");
    } else if (op == "refuse-unpinned") {
      policy.enrolled_leaves->erase(1);
      must_refuse([&] { device.unprotect_app(gid, wire, policy); }, "unenrolled MLS identity");
    } else if (op == "refuse-position") {
      std::swap(policy.enrolled_leaves->at(0), policy.enrolled_leaves->at(1));
      must_refuse([&] { device.process_commit(gid, wire, policy); }, "unapproved MLS roster position");
    } else if (op == "refuse") {
      must_refuse([&] { device.unprotect_app(gid, wire, policy); }, "sealed_mls_unprotect_app failed");
    } else if (op == "refuse-membership") {
      must_refuse([&] { device.process_commit(gid, wire, policy); },
                  "non-admin membership commit rejected transactionally");
    } else if (op == "refuse-replay") {
      must_refuse([&] { device.process_commit(gid, wire, policy); }, "sealed_mls_process_commit failed");
    } else if (op == "before-rename" || op == "after-sync") {
      require(::setenv("SEALED_MLS_TEST_EXIT", op == "before-rename" ? "before-rename" : "after-sync",
                       1) == 0, "fault selection");
      device.process_commit(gid, wire, policy);
      throw std::runtime_error("fault boundary missed");
    } else {
      throw std::runtime_error("unknown operation");
    }
  }
}
}  // namespace

int main(int argc, char** argv) {
  try {
    ::umask(0077);
    require(argc == 2, "expected one operation");
    run(argv[1]);
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "MLS isolated adapter test failed: " << e.what() << '\n';
    return 1;
  }
}
