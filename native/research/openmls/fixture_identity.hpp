#pragma once
// Synthetic identities shared only by the isolated MLS test executables.
#include "durable_adapter.hpp"
#include <algorithm>
#include <array>
#include <cstring>
#include <string_view>
#include <utility>

namespace sealed::research_mls::fixture {
inline std::array<Byte, 32> tagged_sha256(std::string_view tag, View data) {
  Bytes buf;
  buf.insert(buf.end(), reinterpret_cast<const Byte*>(tag.data()),
             reinterpret_cast<const Byte*>(tag.data()) + tag.size());
  buf.insert(buf.end(), data.begin(), data.end());
  return sealed::crypto::sha256(buf);
}

inline void put_be64(Bytes& out, std::int64_t v) {
  const auto u = static_cast<std::uint64_t>(v);
  for (int i = 7; i >= 0; --i) out.push_back(static_cast<Byte>((u >> (i * 8)) & 0xffU));
}

// Builds a canonical SLCR1 credential verified by sealed::client::verify_device_credential().
inline Bytes issue_test_slcr1(sealed::crypto::SigningKey& root_sk, View device_vk,
                       sealed::client::CredentialPurpose purpose,
                       sealed::client::DeviceRole role, std::int64_t issued_at,
                       std::int64_t expires_at) {
  const auto root_vk = root_sk.export_public();
  const auto acct = tagged_sha256("sealed.v2.account-root-id.v1:", root_vk);
  const auto dev = tagged_sha256("sealed.v2.device-id.v1:", device_vk);
  std::array<Byte, 32> req_id{};
  auto rs = sealed::crypto::random_secret(32);
  std::copy_n(rs.view().begin(), 32, req_id.begin());
  sealed::client::DeviceId zero_dev{};

  Bytes wire;
  const char magic[] = "SLCR1";
  wire.insert(wire.end(), reinterpret_cast<const Byte*>(magic),
              reinterpret_cast<const Byte*>(magic) + 5);
  wire.push_back(1);
  wire.insert(wire.end(), acct.begin(), acct.end());
  wire.insert(wire.end(), dev.begin(), dev.end());  // approver_device
  wire.insert(wire.end(), req_id.begin(), req_id.end());
  wire.insert(wire.end(), dev.begin(), dev.end());
  wire.push_back(static_cast<Byte>(purpose));
  wire.push_back(static_cast<Byte>(role));
  put_be64(wire, issued_at);
  put_be64(wire, expires_at);
  wire.insert(wire.end(), zero_dev.begin(), zero_dev.end());
  wire.insert(wire.end(), root_vk.begin(), root_vk.end());
  wire.insert(wire.end(), device_vk.begin(), device_vk.end());

  const char ctx_s[] = "sealed.v2.client.device-credential.v1";
  const View ctx{reinterpret_cast<const Byte*>(ctx_s), std::strlen(ctx_s)};
  const auto sig = root_sk.sign(wire, ctx);
  wire.insert(wire.end(), sig.begin(), sig.end());
  // Sanity verify via production sealed::client verifier!
  (void)sealed::client::verify_device_credential(wire, issued_at + 10);
  return wire;
}

struct TestDeviceIdentity {
  sealed::crypto::SigningKey device_sk;
  Bytes slcr1;
  sealed::client::DeviceId device_id{};
  std::array<Byte, 32> storage_key{};

  static TestDeviceIdentity make(sealed::crypto::SigningKey& root_sk,
                                 sealed::client::CredentialPurpose purpose,
                                 sealed::client::DeviceRole role) {
    auto dsk = sealed::crypto::SigningKey::generate();
    auto dvk = dsk.export_public();
    auto cred = issue_test_slcr1(root_sk, dvk, purpose, role, 1000, 1000 + 86400);
    auto did = tagged_sha256("sealed.v2.device-id.v1:", dvk);
    std::array<Byte, 32> skey{};
    auto rs = sealed::crypto::random_secret(32);
    std::copy_n(rs.view().begin(), 32, skey.begin());
    return TestDeviceIdentity{std::move(dsk), std::move(cred), did, skey};
  }
};

}  // namespace sealed::research_mls::fixture
