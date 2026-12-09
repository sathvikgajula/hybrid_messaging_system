#pragma once

// Private V3 preview helpers: deterministic mailbox object IDs + HTTP/2 put/get of
// opaque D2b wires. Production Gate D remains closed; this is development-candidate only.
//
// Prekey objects are generation-scoped: each Publish Identity increments the generation and
// puts a fresh SLPK1. Mailbox GET consumes that object (one-time transport). Cryptographic
// one-time prekey use remains inside D2b (OPK consumed on session init). Identity VK uses a
// stable object id; after a successful GET the local vault pin is authoritative.

#include "sealed/client.hpp"
#include "sealed/crypto.hpp"
#include "sealed/mailbox.hpp"
#include "sealed/services.hpp"
#include "sealed/transport.hpp"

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
  std::filesystem::create_directories(path.parent_path());
  std::ofstream out(path, std::ios::trunc);
  out << v << '\n';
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
  // put_budget=1 with exact-ciphertext retry on the issuer capability. Objects remain readable
  // via fresh GET capabilities until GC/expiry; one-time prekey semantics use generation oids.
  auto cap = cli.mailbox_issue(oid, scopes, 3600, wire.size(), 1, 4);
  (void)cli.mailbox_put(cap, oid, wire);
}

inline std::optional<crypto::Bytes> mailbox_try_get(services::ServiceClient& cli,
                                                    const mailbox::ObjectId& oid) {
  try {
    const auto scopes = static_cast<std::uint8_t>(mailbox::Scope::get) |
                        static_cast<std::uint8_t>(mailbox::Scope::receipt);
    auto cap = cli.mailbox_issue(oid, scopes, 3600, 1024 * 1024, 0, 1);
    return cli.mailbox_get(cap, oid);
  } catch (const mailbox::Denied&) {
    return std::nullopt;
  } catch (const std::exception&) {
    return std::nullopt;
  }
}

}  // namespace sealed::preview_transport
