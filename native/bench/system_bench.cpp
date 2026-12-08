// Reproducible system-level benchmark for integrated Sealed V2 components.
// Emits raw per-sample CSV latencies (ns) to stdout and summary metadata/percentiles to stderr.
#include "sealed/crypto.hpp"
#include "sealed/mailbox.hpp"
#include "sealed/streaming_files.hpp"
#include "sealed/transport.hpp"
#include "sealed/vault.hpp"

#ifdef SEALED_HAVE_NGHTTP2
#include "sealed/http2.hpp"
#endif
#ifdef SEALED_HAVE_NGHTTP3
#include "sealed/http3.hpp"
#endif

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

using Clock = std::chrono::steady_clock;
using sealed::profile::owned;

struct Summary {
  std::string name;
  std::size_t count = 0;
  double p50_us = 0.0;
  double p95_us = 0.0;
  double p99_us = 0.0;
};

Summary summarize_and_emit(const std::string& bench, std::uint64_t payload_bytes,
                           const std::vector<std::int64_t>& samples_ns) {
  for (std::size_t i = 0; i < samples_ns.size(); ++i) {
    std::cout << bench << ',' << payload_bytes << ',' << i << ',' << samples_ns[i] << '\n';
  }
  auto sorted = samples_ns;
  std::sort(sorted.begin(), sorted.end());
  auto pct = [&](double p) -> double {
    if (sorted.empty()) return 0.0;
    const std::size_t idx =
        std::min<std::size_t>(sorted.size() - 1,
                              static_cast<std::size_t>(p * static_cast<double>(sorted.size() - 1)));
    return static_cast<double>(sorted[idx]) / 1000.0;
  };
  return Summary{bench, sorted.size(), pct(0.50), pct(0.95), pct(0.99)};
}

sealed::storage::Id make_id16(std::uint64_t tag, std::uint64_t seq) {
  sealed::storage::Id id{};
  for (int i = 0; i < 8; ++i) {
    id[static_cast<std::size_t>(i)] = static_cast<sealed::crypto::Byte>((tag >> (i * 8)) & 0xff);
    id[static_cast<std::size_t>(8 + i)] =
        static_cast<sealed::crypto::Byte>((seq >> (i * 8)) & 0xff);
  }
  return id;
}

void add_ext(X509* cert, X509* issuer, int nid, const char* value) {
  X509V3_CTX ctx{};
  X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
  auto ext = owned<X509_EXTENSION_free>(X509V3_EXT_conf_nid(nullptr, &ctx, nid, value), "ext");
  if (X509_add_ext(cert, ext.get(), -1) != 1) throw std::runtime_error("add_ext");
}

auto generate_mldsa_evp() {
  auto ctx =
      owned<EVP_PKEY_CTX_free>(EVP_PKEY_CTX_new_from_name(nullptr, "ML-DSA-65", nullptr), "ML-DSA");
  if (EVP_PKEY_keygen_init(ctx.get()) != 1) throw std::runtime_error("keygen init");
  EVP_PKEY* key = nullptr;
  if (EVP_PKEY_generate(ctx.get(), &key) != 1) throw std::runtime_error("keygen");
  return owned<EVP_PKEY_free>(key, "key");
}

auto issue_cert(EVP_PKEY* subject_key, EVP_PKEY* signer, X509* issuer, const char* cn, long serial,
                bool ca) {
  auto cert = owned<X509_free>(X509_new(), "cert");
  X509_set_version(cert.get(), 2);
  ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), serial);
  auto name = owned<X509_NAME_free>(X509_NAME_new(), "name");
  X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>(cn), -1, -1, 0);
  X509_set_subject_name(cert.get(), name.get());
  X509_set_issuer_name(cert.get(), issuer ? X509_get_subject_name(issuer) : name.get());
  X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60);
  X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600);
  X509_set_pubkey(cert.get(), subject_key);
  add_ext(cert.get(), issuer ? issuer : cert.get(), NID_basic_constraints,
          ca ? "critical,CA:TRUE" : "critical,CA:FALSE");
  add_ext(cert.get(), issuer ? issuer : cert.get(), NID_key_usage,
          ca ? "critical,keyCertSign,cRLSign" : "critical,digitalSignature");
  if (!ca) {
    add_ext(cert.get(), issuer, NID_ext_key_usage, "serverAuth");
    add_ext(cert.get(), issuer, NID_subject_alt_name, "DNS:bench.sealed.local");
  }
  if (X509_sign(cert.get(), signer, nullptr) <= 0) throw std::runtime_error("X509_sign");
  return cert;
}

}  // namespace

int main(int argc, char** argv) {
  const fs::path root =
      (argc > 1) ? fs::path(argv[1]) : fs::temp_directory_path() / "sealed-system-bench-run";
  std::error_code ec;
  fs::remove_all(root, ec);
  fs::create_directories(root);

  std::cerr << "openssl=" << OpenSSL_version(OPENSSL_VERSION) << '\n';
  std::cout << "benchmark,payload_bytes,sample,ns\n";

  std::vector<Summary> summaries;

  // 1. SQLCipher encrypted vault incremental append at 1,000 and 10,000 existing rows.
  {
    auto ak = sealed::crypto::random_secret(32);
    auto hk = sealed::crypto::random_secret(32);
    sealed::storage::Limits lim{4096, 64 * 1024 * 1024};
    auto v = sealed::storage::Vault::create(root / "vault-bench", ak.view(), hk.view(), lim);
    const auto stream = make_id16(1, 0);
    const sealed::crypto::Bytes state(64, 0x11);
    const sealed::crypto::Bytes wire(2048, 0x22);
    const sealed::crypto::Bytes hist(512, 0x33);

    std::int64_t rev = 0;
    auto insert_n = [&](int n) {
      for (int i = 0; i < n; ++i) {
        const auto op = make_id16(2, static_cast<std::uint64_t>(rev));
        v.stage_verified(op, stream, rev, state, wire, hist);
        v.complete_received(op);
        ++rev;
      }
    };

    insert_n(1000);
    std::vector<std::int64_t> s1k;
    s1k.reserve(100);
    for (int i = 0; i < 100; ++i) {
      const auto op = make_id16(2, static_cast<std::uint64_t>(rev));
      const auto t0 = Clock::now();
      v.stage_verified(op, stream, rev, state, wire, hist);
      v.complete_received(op);
      const auto dt = std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - t0).count();
      s1k.push_back(dt);
      ++rev;
    }
    summaries.push_back(summarize_and_emit("vault_stage_complete_at_1k", 2048, s1k));

    insert_n(8900);  // now at 10,000 rows
    std::vector<std::int64_t> s10k;
    s10k.reserve(100);
    for (int i = 0; i < 100; ++i) {
      const auto op = make_id16(2, static_cast<std::uint64_t>(rev));
      const auto t0 = Clock::now();
      v.stage_verified(op, stream, rev, state, wire, hist);
      v.complete_received(op);
      const auto dt = std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - t0).count();
      s10k.push_back(dt);
      ++rev;
    }
    summaries.push_back(summarize_and_emit("vault_stage_complete_at_10k", 2048, s10k));
  }

  // 2. Transactional SQLite WAL mailbox PUT + ML-DSA-65 receipt + offline verify + GET.
  {
    sealed::mailbox::NodeId nid{};
    nid.fill(0x5a);
    auto mb = sealed::mailbox::Node::provision(root / "mailbox-bench", nid);
    mb.set_clock(1000);
    const auto node_vk = mb.verify_key();
    const sealed::crypto::Bytes body(4096, 0x44);

    std::vector<std::int64_t> put_ns, ver_ns, get_ns;
    put_ns.reserve(100);
    ver_ns.reserve(100);
    get_ns.reserve(100);
    for (int i = 0; i < 100; ++i) {
      const auto oid = make_id16(9, static_cast<std::uint64_t>(i));
      const auto cap = mb.issue(oid,
                                static_cast<std::uint8_t>(sealed::mailbox::Scope::put) |
                                    static_cast<std::uint8_t>(sealed::mailbox::Scope::get) |
                                    static_cast<std::uint8_t>(sealed::mailbox::Scope::receipt),
                                600, body.size(), 1, 2);
      const auto t0 = Clock::now();
      auto receipt = mb.put(cap, oid, body);
      const auto t1 = Clock::now();
      if (!sealed::mailbox::verify_receipt(receipt, node_vk)) {
        throw std::runtime_error("receipt verify failed");
      }
      const auto t2 = Clock::now();
      auto fetched = mb.get(cap, oid);
      const auto t3 = Clock::now();
      if (fetched.size() != body.size()) throw std::runtime_error("get mismatch");
      put_ns.push_back(std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count());
      ver_ns.push_back(std::chrono::duration_cast<std::chrono::nanoseconds>(t2 - t1).count());
      get_ns.push_back(std::chrono::duration_cast<std::chrono::nanoseconds>(t3 - t2).count());
    }
    summaries.push_back(summarize_and_emit("mailbox_wal_put_mldsa_receipt", 4096, put_ns));
    summaries.push_back(summarize_and_emit("mailbox_offline_verify_receipt", 4096, ver_ns));
    summaries.push_back(summarize_and_emit("mailbox_wal_get", 4096, get_ns));
  }

  // 3. Pure-PQ Transport Loopback: TCP HTTP/2 (nghttp2) & UDP HTTP/3 (nghttp3/QUIC).
#if !defined(_WIN32)
  {
    auto ca_key = generate_mldsa_evp();
    auto ca_cert = issue_cert(ca_key.get(), ca_key.get(), nullptr, "Bench CA", 1, true);
    auto srv_key = generate_mldsa_evp();
    auto srv_cert = issue_cert(srv_key.get(), ca_key.get(), ca_cert.get(), "bench.sealed.local", 2, false);
    const auto srv_spki = sealed::transport::spki_sha256(srv_cert.get());
    const std::string payload(4096, 'Z');

#ifdef SEALED_HAVE_NGHTTP2
    {
      auto srv_ctx = sealed::transport::make_context({.role = sealed::transport::Role::server,
                                                      .certificate = srv_cert.get(),
                                                      .private_key = srv_key.get(),
                                                      .alpn = sealed::transport::http2_alpn});
      auto cli_ctx = sealed::transport::make_context({.role = sealed::transport::Role::client,
                                                      .trust_anchor = ca_cert.get(),
                                                      .expected_peer_spki_sha256 = srv_spki,
                                                      .alpn = sealed::transport::http2_alpn});
      auto handler = [](const sealed::http2::Request& r) -> sealed::http2::Response {
        return {.status = "200", .body = r.body};
      };
      std::vector<std::int64_t> h2_ns;
      h2_ns.reserve(20);
      for (int i = 0; i < 20; ++i) {
        sealed::http2::BatchResult res;
        sealed::transport::Negotiated neg;
        const auto t0 = Clock::now();
        const bool ok = sealed::http2::tcp_loopback_exchange(
            cli_ctx.get(), srv_ctx.get(),
            {{.method = "POST", .path = "/v2/bench", .body = payload}}, handler, &res, &neg);
        const auto dt =
            std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - t0).count();
        if (!ok || !sealed::transport::acceptable(neg, "h2") || res.responses[0].status != "200") {
          throw std::runtime_error("h2 bench failed");
        }
        h2_ns.push_back(dt);
      }
      summaries.push_back(summarize_and_emit("transport_tcp_h2_pure_pq_rpc", 4096, h2_ns));
    }
#endif

#ifdef SEALED_HAVE_NGHTTP3
    {
      auto srv_ctx = sealed::transport::make_context({.role = sealed::transport::Role::server,
                                                      .certificate = srv_cert.get(),
                                                      .private_key = srv_key.get(),
                                                      .alpn = sealed::transport::http3_alpn,
                                                      .quic = true});
      auto cli_ctx = sealed::transport::make_context({.role = sealed::transport::Role::client,
                                                      .trust_anchor = ca_cert.get(),
                                                      .expected_peer_spki_sha256 = srv_spki,
                                                      .alpn = sealed::transport::http3_alpn,
                                                      .quic = true});
      auto handler = [](const sealed::http3::Request& r) -> sealed::http3::Response {
        return {.status = "200", .body = r.body};
      };
      std::vector<std::int64_t> h3_ns;
      h3_ns.reserve(20);
      for (int i = 0; i < 20; ++i) {
        sealed::http3::BatchResult res;
        sealed::transport::Negotiated neg;
        const auto t0 = Clock::now();
        const bool ok = sealed::http3::udp_loopback_exchange(
            cli_ctx.get(), srv_ctx.get(),
            {{.method = "POST", .path = "/v2/bench", .body = payload}}, handler, &res, &neg);
        const auto dt =
            std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - t0).count();
        if (!ok || !sealed::transport::acceptable(neg, "h3") || res.responses[0].status != "200") {
          throw std::runtime_error("h3 bench failed");
        }
        h3_ns.push_back(dt);
      }
      summaries.push_back(summarize_and_emit("transport_udp_h3_pure_pq_rpc", 4096, h3_ns));
    }
#endif
  }
#endif

  // 4. Streaming files (Tink AES256_GCM_HKDF_1MB wire + striped 3-of-5 RS) on 16 MiB.
  {
    constexpr std::size_t kBytes = 16U * 1024U * 1024U;
    auto src = root / "file-16mib.bin";
    {
      std::ofstream out(src, std::ios::binary | std::ios::trunc);
      std::vector<char> chunk(1024 * 1024, 'A');
      for (int i = 0; i < 16; ++i) out.write(chunk.data(), static_cast<std::streamsize>(chunk.size()));
    }
    std::vector<std::int64_t> seal_ns, rec_ns;
    for (int i = 0; i < 5; ++i) {
      auto key = sealed::streaming_files::fresh_object_key();
      auto oid = sealed::streaming_files::fresh_object_id();
      auto dir = root / ("stream-obj-" + std::to_string(i));
      const auto t0 = Clock::now();
      (void)sealed::streaming_files::seal_and_shard(dir, oid, key, src);
      const auto t1 = Clock::now();
      const std::array<int, 3> avail = {1, 3, 4};
      auto out_p = root / ("stream-out-" + std::to_string(i) + ".bin");
      (void)sealed::streaming_files::reconstruct_and_open(dir / "shards", dir / "manifest.bin", key,
                                                          avail, out_p);
      const auto t2 = Clock::now();
      seal_ns.push_back(std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count());
      rec_ns.push_back(std::chrono::duration_cast<std::chrono::nanoseconds>(t2 - t1).count());
    }
    summaries.push_back(summarize_and_emit("streaming_files_16mib_seal_shard", kBytes, seal_ns));
    summaries.push_back(summarize_and_emit("streaming_files_16mib_reconstruct_open", kBytes, rec_ns));
  }

  std::cerr << std::fixed << std::setprecision(1);
  for (const auto& s : summaries) {
    std::cerr << "summary " << s.name << " n=" << s.count << " p50_us=" << s.p50_us
              << " p95_us=" << s.p95_us << " p99_us=" << s.p99_us << '\n';
  }

  fs::remove_all(root, ec);
  return 0;
}
