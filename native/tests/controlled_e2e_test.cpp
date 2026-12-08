// Controlled end-to-end integration test (development-only, synthetic data):
// Independent Directory Authority + 2-of-3 witness quorum -> authorized Mailbox node
// -> pure-PQ QUIC + HTTP/3 (nghttp3) and TLS + HTTP/2 (nghttp2) over real 127.0.0.1 sockets
// -> transactional SQLite mailbox put + final-budget exact retry + offline ML-DSA receipt verify
// -> get exact opaque bytes. No E2EE messaging sessions activated (gates D/G remain closed).

#include "sealed/mailbox.hpp"
#include "sealed/network.hpp"
#include "sealed/transport.hpp"
#if defined(SEALED_HAVE_NGHTTP2)
#include "sealed/http2.hpp"
#endif
#if defined(SEALED_HAVE_NGHTTP3)
#include "sealed/http3.hpp"
#endif

#include <openssl/evp.h>
#include <openssl/x509v3.h>

#include <cstring>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

using sealed::profile::owned;

void expect(bool ok, const char* name) {
  if (!ok) {
    throw std::runtime_error(std::string("controlled-e2e failed: ") + name);
  }
  std::cout << "ok " << name << '\n';
}

void add_ext(X509* cert, X509* issuer, int nid, const char* value) {
  X509V3_CTX ctx{};
  X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
  auto ext = owned<X509_EXTENSION_free>(X509V3_EXT_conf_nid(nullptr, &ctx, nid, value), "ext");
  expect(X509_add_ext(cert, ext.get(), -1) == 1, "add ext");
}

auto generate_mldsa_evp() {
  auto ctx =
      owned<EVP_PKEY_CTX_free>(EVP_PKEY_CTX_new_from_name(nullptr, "ML-DSA-65", nullptr), "ML-DSA");
  expect(EVP_PKEY_keygen_init(ctx.get()) == 1, "keygen init");
  EVP_PKEY* key = nullptr;
  expect(EVP_PKEY_generate(ctx.get(), &key) == 1, "keygen");
  return owned<EVP_PKEY_free>(key, "key");
}

auto issue_cert(EVP_PKEY* subject_key, EVP_PKEY* signer, X509* issuer, const char* cn, long serial,
                bool ca) {
  auto cert = owned<X509_free>(X509_new(), "cert");
  expect(X509_set_version(cert.get(), 2) == 1, "ver");
  expect(ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), serial) == 1, "serial");
  auto name = owned<X509_NAME_free>(X509_NAME_new(), "name");
  expect(X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC,
                                    reinterpret_cast<const unsigned char*>(cn), -1, -1, 0) == 1,
         "cn");
  expect(X509_set_subject_name(cert.get(), name.get()) == 1, "subj");
  expect(X509_set_issuer_name(cert.get(), issuer ? X509_get_subject_name(issuer) : name.get()) == 1,
         "iss");
  expect(X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60) != nullptr, "nb");
  expect(X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600) != nullptr, "na");
  expect(X509_set_pubkey(cert.get(), subject_key) == 1, "pk");
  X509* iss_cert = issuer ? issuer : cert.get();
  add_ext(cert.get(), iss_cert, NID_basic_constraints,
          ca ? "critical,CA:TRUE,pathlen:0" : "critical,CA:FALSE");
  add_ext(cert.get(), iss_cert, NID_key_usage,
          ca ? "critical,keyCertSign,cRLSign" : "critical,digitalSignature");
  if (!ca) {
    add_ext(cert.get(), iss_cert, NID_ext_key_usage, "serverAuth,clientAuth");
  }
  expect(X509_sign(cert.get(), signer, nullptr) > 0, "sign cert");
  return cert;
}

std::string serialize_receipt(const sealed::mailbox::Receipt& r) {
  std::string out;
  out.resize(sizeof(r));
  std::memcpy(out.data(), &r, sizeof(r));
  return out;
}

sealed::mailbox::Receipt deserialize_receipt(std::string_view s) {
  expect(s.size() == sizeof(sealed::mailbox::Receipt), "receipt wire size");
  sealed::mailbox::Receipt r{};
  std::memcpy(&r, s.data(), sizeof(r));
  return r;
}

}  // namespace

int main(int argc, char** argv) {
  OPENSSL_init_ssl(0, nullptr);
  const fs::path root =
      argc > 1 ? fs::path{argv[1]} : fs::temp_directory_path() / "sealed-v2-controlled-e2e";
  fs::remove_all(root);
  fs::create_directories(root);

  // 1. Independent Directory Authority + 3-of-4 Byzantine witness quorum authorizes Mailbox node.
  sealed::network::NodeId operator_id{};
  operator_id.fill(0x31);
  auto w1 = sealed::crypto::SigningKey::generate();
  auto w2 = sealed::crypto::SigningKey::generate();
  auto w3 = sealed::crypto::SigningKey::generate();
  auto w4 = sealed::crypto::SigningKey::generate();
  auto mk_w = [](sealed::crypto::SigningKey& k) {
    auto p = k.export_public();
    return sealed::network::WitnessKey{sealed::crypto::sha256(p), std::move(p)};
  };
  auto quorum = sealed::network::WitnessQuorum::for_byzantine_tolerance(
      {mk_w(w1), mk_w(w2), mk_w(w3), mk_w(w4)}, 1);

  auto dir = sealed::network::Directory::create(root / "directory", operator_id, quorum.digest());
  dir.set_clock(5000);

  auto wn1 = sealed::network::WitnessNode::create_with_key(
      root / "w1", std::move(w1), operator_id, dir.authority_verify_key(), quorum.digest());
  auto wn2 = sealed::network::WitnessNode::create_with_key(
      root / "w2", std::move(w2), operator_id, dir.authority_verify_key(), quorum.digest());
  auto wn3 = sealed::network::WitnessNode::create_with_key(
      root / "w3", std::move(w3), operator_id, dir.authority_verify_key(), quorum.digest());

  auto mb_dir_key = sealed::crypto::SigningKey::generate();
  auto desc = dir.provision(mb_dir_key, static_cast<std::uint8_t>(sealed::network::Role::mailbox),
                            7200, {});
  auto cp = dir.sign_checkpoint(600);

  auto tracker = sealed::network::CheckpointTracker::open_or_create(
      root / "client_tracker.state", operator_id, dir.authority_verify_key(), quorum);
  expect(tracker.accept(cp,
                        {wn1.endorse_checkpoint(cp, 5050), wn2.endorse_checkpoint(cp, 5050),
                         wn3.endorse_checkpoint(cp, 5050)},
                        5050),
         "client verifies durable 3-of-4 Byzantine witness checkpoint");
  expect(sealed::network::verify_descriptor_offline(desc, dir.authority_verify_key(), operator_id),
         "client verifies independent authority node descriptor");

  // 2. Provision transactional SQLite mailbox bound to the authorized node ID.
  auto mb_node = sealed::mailbox::Node::provision(root / "mailbox", desc.id);
  mb_node.set_clock(5050);
  const std::string opaque_payload = "SYNTHETIC-OPAQUE-CIPHERTEXT-V2-E2E-0001";
  const sealed::mailbox::ObjectId oid = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                                         0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10};
  // Final-budget capability: put_budget=1, byte_budget=opaque_payload.size(), get_budget=2.
  auto cap = mb_node.issue(
      oid,
      static_cast<std::uint8_t>(sealed::mailbox::Scope::put) |
          static_cast<std::uint8_t>(sealed::mailbox::Scope::get) |
          static_cast<std::uint8_t>(sealed::mailbox::Scope::receipt),
      600, opaque_payload.size(), 1, 2);

  // 3. Provision pure-PQ TLS/QUIC ML-DSA-65 certificates with mandatory SPKI pin.
  auto ca_key = generate_mldsa_evp();
  auto node_tls_key = generate_mldsa_evp();
  auto ca_cert = issue_cert(ca_key.get(), ca_key.get(), nullptr, "sealed-e2e-ca", 1, true);
  auto node_cert = issue_cert(node_tls_key.get(), ca_key.get(), ca_cert.get(), "sealed-e2e-mb", 2,
                              false);
  const auto node_spki = sealed::transport::spki_sha256(node_cert.get());

#if defined(SEALED_HAVE_NGHTTP3) && !defined(_WIN32)
  // 4. Execute transactional mailbox PUT + final-budget retry + GET over REAL UDP pure-PQ HTTP/3!
  {
    auto h3_srv = sealed::transport::make_context(
        {.role = sealed::transport::Role::server,
         .certificate = node_cert.get(),
         .private_key = node_tls_key.get(),
         .alpn = sealed::transport::http3_alpn,
         .quic = true});
    auto h3_cli = sealed::transport::make_context(
        {.role = sealed::transport::Role::client,
         .trust_anchor = ca_cert.get(),
         .expected_peer_spki_sha256 = node_spki,
         .alpn = sealed::transport::http3_alpn,
         .quic = true});

    auto mb_handler = [&](const sealed::http3::Request& req) -> sealed::http3::Response {
      try {
        if (req.method == "POST" && req.path == "/v2/mailbox/put") {
          auto r = mb_node.put(
              cap, oid,
              sealed::crypto::View{reinterpret_cast<const sealed::crypto::Byte*>(req.body.data()),
                                   req.body.size()});
          return {.status = "200", .body = serialize_receipt(r)};
        }
        if (req.method == "GET" && req.path == "/v2/mailbox/get") {
          auto got = mb_node.get(cap, oid);
          return {.status = "200",
                  .body = std::string(reinterpret_cast<const char*>(got.data()), got.size())};
        }
        return {.status = "404", .body = "not-found"};
      } catch (const std::exception& ex) {
        return {.status = "403", .body = ex.what()};
      }
    };

    // Request 1: initial PUT (consumes final budget 1/1).
    sealed::http3::BatchResult r1;
    sealed::transport::Negotiated neg;
    expect(sealed::http3::udp_loopback_exchange(
               h3_cli.get(), h3_srv.get(),
               {{.method = "POST", .path = "/v2/mailbox/put", .body = opaque_payload}}, mb_handler,
               &r1, &neg),
           "h3 udp mailbox initial put");
    expect(sealed::transport::acceptable(neg, "h3"), "h3 udp pure-pq policy verified");
    expect(r1.responses[0].status == "200", "mailbox put 200");
    auto rec1 = deserialize_receipt(r1.responses[0].body);
    expect(sealed::mailbox::verify_receipt(rec1, mb_node.verify_key()),
           "client verifies ML-DSA-65 mailbox receipt offline");

    // Request 2 + 3 concurrently over HTTP/3: final-budget exact retry PUT + GET!
    sealed::http3::BatchResult r2;
    expect(sealed::http3::udp_loopback_exchange(
               h3_cli.get(), h3_srv.get(),
               {{.method = "POST", .path = "/v2/mailbox/put", .body = opaque_payload},
                {.method = "GET", .path = "/v2/mailbox/get", .body = ""}},
               mb_handler, &r2),
           "h3 udp mailbox final-budget retry + get");
    expect(r2.responses[0].status == "200" && r2.responses[1].status == "200",
           "h3 retry and get both 200");
    auto rec2 = deserialize_receipt(r2.responses[0].body);
    expect(rec2.wire_digest == rec1.wire_digest &&
               sealed::mailbox::verify_receipt(rec2, mb_node.verify_key()),
           "h3 retried receipt matches and verifies offline");
    expect(r2.responses[1].body == opaque_payload, "h3 get returns exact opaque ciphertext");
    expect(mb_node.visibility().puts_accepted == 1 && mb_node.visibility().retries == 1 &&
               mb_node.visibility().gets_served == 1,
           "transactional SQLite counters exact after H3 RPC");
  }
#endif

#if defined(SEALED_HAVE_NGHTTP2) && !defined(_WIN32)
  // 5. Verify equivalent TCP pure-PQ HTTP/2 fallback against the same mailbox node!
  {
    auto h2_srv = sealed::transport::make_context({.role = sealed::transport::Role::server,
                                                   .certificate = node_cert.get(),
                                                   .private_key = node_tls_key.get(),
                                                   .alpn = sealed::transport::http2_alpn});
    auto h2_cli = sealed::transport::make_context({.role = sealed::transport::Role::client,
                                                   .trust_anchor = ca_cert.get(),
                                                   .expected_peer_spki_sha256 = node_spki,
                                                   .alpn = sealed::transport::http2_alpn});
    auto h2_handler = [&](const sealed::http2::Request& req) -> sealed::http2::Response {
      if (req.method == "GET" && req.path == "/v2/mailbox/get") {
        auto got = mb_node.get(cap, oid);
        return {.status = "200",
                .body = std::string(reinterpret_cast<const char*>(got.data()), got.size())};
      }
      return {.status = "404", .body = ""};
    };
    sealed::http2::BatchResult h2_res;
    sealed::transport::Negotiated h2_neg;
    expect(sealed::http2::tcp_loopback_exchange(
               h2_cli.get(), h2_srv.get(),
               {{.method = "GET", .path = "/v2/mailbox/get", .body = ""}}, h2_handler, &h2_res,
               &h2_neg),
           "h2 tcp fallback mailbox get");
    expect(sealed::transport::acceptable(h2_neg, "h2") &&
               h2_res.responses[0].body == opaque_payload,
           "h2 fallback returns exact opaque ciphertext");
  }
#endif

  std::cout << "controlled-e2e-ok\n";
  return 0;
}
