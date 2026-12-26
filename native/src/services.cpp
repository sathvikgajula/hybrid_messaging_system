#include "sealed/services.hpp"

#include "sealed/codec.hpp"
#include "sealed/http2.hpp"
#if defined(SEALED_HAVE_NGHTTP3)
#include "sealed/http3.hpp"
#endif

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

namespace sealed::services {
namespace {

using sealed::profile::owned;

[[noreturn]] void fail(const std::string& msg) { throw std::runtime_error(msg); }
void need(bool ok, const std::string& msg) {
  if (!ok) fail(msg);
}

std::uint64_t service_time_seconds() {
  using namespace std::chrono;
  const auto now = duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
  need(now > 0, "service clock unavailable");
  return static_cast<std::uint64_t>(now);
}

constexpr std::size_t kVerifyKeyLen = 1952;
constexpr std::size_t kSigLen = 3309;
constexpr std::size_t kCapWireLen = 5 + 32 + 32 + 16 + 1 + 8 + 8 + 4 + 4;      // 110
constexpr std::size_t kReceiptWireLen = 5 + 32 + 16 + 32 + 32 + 8 + 8 + 8 + 32 + kSigLen;  // 3482
constexpr std::size_t kShardReceiptWireLen = 5 + 32 + 16 + 1 + 8 + 32 + kSigLen;           // 3403
constexpr std::size_t kOperatorViewWireLen = 5 + 32 + 4 + 8 + 4 + 4 + 4 + 4 + 4;           // 69

const View kShardReceiptContext{
    reinterpret_cast<const Byte*>("sealed.v2.shards.receipt.v1"), 27};

void put_u32(Bytes& out, std::uint32_t v) { codec::append_u32(out, v); }
void put_u64(Bytes& out, std::uint64_t v) { codec::append_u64(out, v); }

void put_bytes(Bytes& out, const char* p, std::size_t n) {
  out.insert(out.end(), reinterpret_cast<const Byte*>(p), reinterpret_cast<const Byte*>(p) + n);
}

std::uint32_t get_u32(View in, std::size_t& off) {
  need(off + 4 <= in.size(), "u32 bounds");
  return codec::read_u32(in, off);
}

std::uint64_t get_u64(View in, std::size_t& off) {
  need(off + 8 <= in.size(), "u64 bounds");
  return codec::read_u64(in, off);
}

Byte get_u8(View in, std::size_t& off) {
  need(off + 1 <= in.size(), "u8 bounds");
  return in[off++];
}

template <std::size_t N>
void get_array(View in, std::size_t& off, std::array<Byte, N>& out) {
  need(off + N <= in.size(), "array bounds");
  std::copy_n(in.begin() + static_cast<std::ptrdiff_t>(off), N, out.begin());
  off += N;
}

void expect_magic(View in, std::size_t& off, const char* m, std::size_t n) {
  need(off + n <= in.size() && std::memcmp(in.data() + off, m, n) == 0, "invalid wire magic");
  off += n;
}

std::string bytes_to_str(View v) {
  return std::string(reinterpret_cast<const char*>(v.data()), v.size());
}

View str_to_view(const std::string& s) {
  return View{reinterpret_cast<const Byte*>(s.data()), s.size()};
}

void write_atomic(const std::filesystem::path& path, View data, bool secret_mode = false) {
  auto parent = path.parent_path();
  if (!parent.empty()) std::filesystem::create_directories(parent);
  auto tmp = path;
  tmp += ".tmp";
  int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, secret_mode ? 0600 : 0644);
  need(fd >= 0, "open tmp failed: " + tmp.string());
  std::size_t sent = 0;
  while (sent < data.size()) {
    ssize_t n = ::write(fd, data.data() + sent, data.size() - sent);
    if (n < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      fail("write tmp failed");
    }
    sent += static_cast<std::size_t>(n);
  }
  if (secret_mode) ::fchmod(fd, 0600);
  if (::fsync(fd) != 0) {
    ::close(fd);
    fail("fsync tmp failed");
  }
  ::close(fd);
  std::filesystem::rename(tmp, path);
  if (!parent.empty()) {
    int dfd = ::open(parent.c_str(), O_RDONLY);
    if (dfd >= 0) {
      (void)::fsync(dfd);
      ::close(dfd);
    }
  }
}

Bytes read_bounded(const std::filesystem::path& path, std::size_t max_bytes) {
  std::error_code ec;
  auto st = std::filesystem::symlink_status(path, ec);
  need(!ec && !std::filesystem::is_symlink(st) && std::filesystem::is_regular_file(st),
       "regular file required: " + path.string());
  std::ifstream in(path, std::ios::binary);
  need(static_cast<bool>(in), "open failed: " + path.string());
  in.seekg(0, std::ios::end);
  const auto n = in.tellg();
  need(n >= 0 && static_cast<std::uint64_t>(n) <= max_bytes, "file exceeds bound");
  in.seekg(0, std::ios::beg);
  Bytes out(static_cast<std::size_t>(n));
  if (!out.empty()) {
    in.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size()));
    need(static_cast<bool>(in), "read failed");
  }
  return out;
}

mailbox::Digest sha256_file_stream(const std::filesystem::path& path, std::uint64_t* size_out) {
  int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW);
  need(fd >= 0, "open shard file failed");
  struct stat st {};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    ::close(fd);
    fail("shard is not regular file");
  }
  const auto fsz = static_cast<std::uint64_t>(st.st_size);
  EVP_MD_CTX* md = EVP_MD_CTX_new();
  if (!md || EVP_DigestInit_ex(md, EVP_sha256(), nullptr) != 1) {
    if (md) EVP_MD_CTX_free(md);
    ::close(fd);
    fail("sha256 init failed");
  }
  Bytes buf(262144);
  std::uint64_t total = 0;
  while (true) {
    ssize_t n = ::read(fd, buf.data(), buf.size());
    if (n < 0) {
      if (errno == EINTR) continue;
      EVP_MD_CTX_free(md);
      ::close(fd);
      fail("read shard failed");
    }
    if (n == 0) break;
    EVP_DigestUpdate(md, buf.data(), static_cast<std::size_t>(n));
    total += static_cast<std::uint64_t>(n);
  }
  ::close(fd);
  mailbox::Digest dig{};
  unsigned int dlen = 0;
  const int ok = EVP_DigestFinal_ex(md, dig.data(), &dlen);
  EVP_MD_CTX_free(md);
  need(ok == 1 && dlen == 32 && total == fsz, "sha256 final failed");
  if (size_out) *size_out = fsz;
  return dig;
}

void add_x509_ext(X509* cert, X509* issuer, int nid, const char* value) {
  X509V3_CTX ctx{};
  X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
  auto ext = owned<X509_EXTENSION_free>(X509V3_EXT_conf_nid(nullptr, &ctx, nid, value), "ext");
  need(X509_add_ext(cert, ext.get(), -1) == 1, "X509_add_ext failed");
}

PkeyPtr generate_mldsa65_evp() {
  auto ctx =
      owned<EVP_PKEY_CTX_free>(EVP_PKEY_CTX_new_from_name(nullptr, "ML-DSA-65", nullptr), "ML-DSA");
  need(EVP_PKEY_keygen_init(ctx.get()) == 1, "ML-DSA keygen init failed");
  EVP_PKEY* raw = nullptr;
  need(EVP_PKEY_generate(ctx.get(), &raw) == 1 && raw != nullptr, "ML-DSA keygen failed");
  return PkeyPtr(raw);
}

X509Ptr build_x509(EVP_PKEY* subj_key, EVP_PKEY* signer_key, X509* issuer, const std::string& cn,
                   long serial, bool is_ca) {
  X509Ptr cert(X509_new());
  need(cert != nullptr, "X509_new failed");
  need(X509_set_version(cert.get(), 2) == 1, "X509_set_version failed");
  need(ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), serial) == 1, "serial failed");
  auto name = owned<X509_NAME_free>(X509_NAME_new(), "name");
  need(X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC,
                                  reinterpret_cast<const unsigned char*>(cn.c_str()), -1, -1,
                                  0) == 1,
       "CN failed");
  need(X509_set_subject_name(cert.get(), name.get()) == 1, "subject failed");
  need(X509_set_issuer_name(cert.get(), issuer ? X509_get_subject_name(issuer) : name.get()) == 1,
       "issuer failed");
  need(X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60) != nullptr, "notBefore failed");
  need(X509_gmtime_adj(X509_getm_notAfter(cert.get()), 86400L * 30L) != nullptr, "notAfter failed");
  need(X509_set_pubkey(cert.get(), subj_key) == 1, "set_pubkey failed");
  X509* iss = issuer ? issuer : cert.get();
  add_x509_ext(cert.get(), iss, NID_basic_constraints,
               is_ca ? "critical,CA:TRUE,pathlen:0" : "critical,CA:FALSE");
  add_x509_ext(cert.get(), iss, NID_key_usage,
               is_ca ? "critical,keyCertSign,cRLSign" : "critical,digitalSignature");
  if (!is_ca) {
    add_x509_ext(cert.get(), iss, NID_ext_key_usage, "serverAuth,clientAuth");
  }
  need(X509_sign(cert.get(), signer_key, nullptr) > 0, "X509_sign failed");
  return cert;
}

void write_x509_pem(const std::filesystem::path& path, X509* cert) {
  auto bio = owned<BIO_free>(BIO_new(BIO_s_mem()), "mem bio");
  need(PEM_write_bio_X509(bio.get(), cert) == 1, "PEM_write_bio_X509 failed");
  char* p = nullptr;
  long len = BIO_get_mem_data(bio.get(), &p);
  need(len > 0 && p != nullptr, "x509 pem data");
  write_atomic(path, View{reinterpret_cast<const Byte*>(p), static_cast<std::size_t>(len)}, false);
}

void write_pkey_pem(const std::filesystem::path& path, EVP_PKEY* key) {
  auto bio = owned<BIO_free>(BIO_new(BIO_s_mem()), "mem bio");
  need(PEM_write_bio_PrivateKey(bio.get(), key, nullptr, nullptr, 0, nullptr, nullptr) == 1,
       "PEM_write_bio_PrivateKey failed");
  char* p = nullptr;
  long len = BIO_get_mem_data(bio.get(), &p);
  need(len > 0 && p != nullptr, "pkey pem data");
  write_atomic(path, View{reinterpret_cast<const Byte*>(p), static_cast<std::size_t>(len)}, true);
}

Bytes shard_receipt_signing_body(const ShardReceipt& r) {
  Bytes out;
  out.reserve(5 + 32 + 16 + 1 + 8 + 32);
  put_bytes(out, "SLSR1", 5);
  out.insert(out.end(), r.node_id.begin(), r.node_id.end());
  out.insert(out.end(), r.object_id.begin(), r.object_id.end());
  out.push_back(r.shard_index);
  put_u64(out, r.total_size);
  out.insert(out.end(), r.shard_sha256.begin(), r.shard_sha256.end());
  return out;
}

}  // namespace

// ---------------------------------------------------------------------------
// PKI & utility helpers
// ---------------------------------------------------------------------------

void generate_ca_files(const std::filesystem::path& cert_pem, const std::filesystem::path& key_pem,
                       const std::string& cn) {
  auto ca_key = generate_mldsa65_evp();
  auto ca_cert = build_x509(ca_key.get(), ca_key.get(), nullptr, cn, 1, true);
  write_x509_pem(cert_pem, ca_cert.get());
  write_pkey_pem(key_pem, ca_key.get());
}

void issue_node_cert_files(const std::filesystem::path& ca_cert_pem,
                           const std::filesystem::path& ca_key_pem,
                           const std::filesystem::path& cert_pem,
                           const std::filesystem::path& key_pem, const std::string& cn,
                           long serial) {
  auto ca_cert = load_x509_pem(ca_cert_pem);
  auto ca_key = load_pkey_pem(ca_key_pem);
  auto node_key = generate_mldsa65_evp();
  auto node_cert = build_x509(node_key.get(), ca_key.get(), ca_cert.get(), cn, serial, false);
  write_x509_pem(cert_pem, node_cert.get());
  write_pkey_pem(key_pem, node_key.get());
}

X509Ptr load_x509_pem(const std::filesystem::path& cert_pem) {
  auto raw = read_bounded(cert_pem, 65536);
  auto bio = owned<BIO_free>(BIO_new_mem_buf(raw.data(), static_cast<int>(raw.size())), "bio");
  X509* c = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr);
  need(c != nullptr, "PEM_read_bio_X509 failed: " + cert_pem.string());
  return X509Ptr(c);
}

PkeyPtr load_pkey_pem(const std::filesystem::path& key_pem) {
  auto raw = read_bounded(key_pem, 65536);
  auto bio = owned<BIO_free>(BIO_new_mem_buf(raw.data(), static_cast<int>(raw.size())), "bio");
  EVP_PKEY* k = PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr);
  OPENSSL_cleanse(raw.data(), raw.size());
  need(k != nullptr, "PEM_read_bio_PrivateKey failed: " + key_pem.string());
  return PkeyPtr(k);
}

transport::SpkiDigest spki_sha256_pem(const std::filesystem::path& cert_pem) {
  auto cert = load_x509_pem(cert_pem);
  return transport::spki_sha256(cert.get());
}

std::string to_hex(View v) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out(v.size() * 2, '\0');
  for (std::size_t i = 0; i < v.size(); ++i) {
    out[2 * i] = kHex[v[i] >> 4];
    out[2 * i + 1] = kHex[v[i] & 0x0f];
  }
  return out;
}

Bytes from_hex(std::string_view hex) {
  need(hex.size() % 2 == 0, "hex must have even length");
  auto nib = [](char c) -> Byte {
    if (c >= '0' && c <= '9') return static_cast<Byte>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<Byte>(10 + c - 'a');
    if (c >= 'A' && c <= 'F') return static_cast<Byte>(10 + c - 'A');
    fail("invalid hex char");
  };
  Bytes out(hex.size() / 2);
  for (std::size_t i = 0; i < out.size(); ++i) {
    out[i] = static_cast<Byte>((nib(hex[2 * i]) << 4) | nib(hex[2 * i + 1]));
  }
  return out;
}

void write_port_file(const std::filesystem::path& path, std::uint16_t h2_port,
                     std::uint16_t h3_port) {
  std::string s = "h2=" + std::to_string(h2_port) + "\nh3=" + std::to_string(h3_port) + "\n";
  write_atomic(path, str_to_view(s), false);
}

bool read_port_file(const std::filesystem::path& path, std::uint16_t* h2_port,
                    std::uint16_t* h3_port) {
  try {
    if (!std::filesystem::exists(path)) return false;
    auto raw = read_bounded(path, 256);
    std::istringstream iss(bytes_to_str(raw));
    std::string line;
    std::uint16_t p2 = 0;
    std::uint16_t p3 = 0;
    bool got2 = false;
    bool got3 = false;
    while (std::getline(iss, line)) {
      if (line.rfind("h2=", 0) == 0) {
        p2 = static_cast<std::uint16_t>(std::stoul(line.substr(3)));
        got2 = true;
      } else if (line.rfind("h3=", 0) == 0) {
        p3 = static_cast<std::uint16_t>(std::stoul(line.substr(3)));
        got3 = true;
      }
    }
    if (!got2 || !got3) return false;
    if (h2_port) *h2_port = p2;
    if (h3_port) *h3_port = p3;
    return true;
  } catch (...) {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Wire codecs
// ---------------------------------------------------------------------------

Bytes encode_capability_wire(const mailbox::Capability& cap) {
  Bytes out;
  out.reserve(kCapWireLen);
  put_bytes(out, "SLMC1", 5);
  out.insert(out.end(), cap.token.begin(), cap.token.end());
  out.insert(out.end(), cap.issuer.begin(), cap.issuer.end());
  out.insert(out.end(), cap.resource.begin(), cap.resource.end());
  out.push_back(cap.scopes);
  put_u64(out, cap.expires_at);
  put_u64(out, cap.byte_budget);
  put_u32(out, cap.put_budget);
  put_u32(out, cap.get_budget);
  return out;
}

mailbox::Capability decode_capability_wire(View wire) {
  need(wire.size() == kCapWireLen, "capability wire size invalid");
  std::size_t off = 0;
  expect_magic(wire, off, "SLMC1", 5);
  mailbox::Capability cap{};
  get_array(wire, off, cap.token);
  get_array(wire, off, cap.issuer);
  get_array(wire, off, cap.resource);
  cap.scopes = get_u8(wire, off);
  cap.expires_at = get_u64(wire, off);
  cap.byte_budget = get_u64(wire, off);
  cap.put_budget = get_u32(wire, off);
  cap.get_budget = get_u32(wire, off);
  return cap;
}

Bytes encode_receipt_wire(const mailbox::Receipt& r) {
  Bytes out;
  out.reserve(kReceiptWireLen);
  put_bytes(out, "SLMR1", 5);
  out.insert(out.end(), r.issuer.begin(), r.issuer.end());
  out.insert(out.end(), r.object.begin(), r.object.end());
  out.insert(out.end(), r.capability_commitment.begin(), r.capability_commitment.end());
  out.insert(out.end(), r.wire_digest.begin(), r.wire_digest.end());
  put_u64(out, r.size);
  put_u64(out, r.accepted_at);
  put_u64(out, r.expires_at);
  out.insert(out.end(), r.auth_tag.begin(), r.auth_tag.end());
  out.insert(out.end(), r.node_signature.begin(), r.node_signature.end());
  return out;
}

mailbox::Receipt decode_receipt_wire(View wire) {
  need(wire.size() == kReceiptWireLen, "receipt wire size invalid");
  std::size_t off = 0;
  expect_magic(wire, off, "SLMR1", 5);
  mailbox::Receipt r{};
  get_array(wire, off, r.issuer);
  get_array(wire, off, r.object);
  get_array(wire, off, r.capability_commitment);
  get_array(wire, off, r.wire_digest);
  r.size = get_u64(wire, off);
  r.accepted_at = get_u64(wire, off);
  r.expires_at = get_u64(wire, off);
  get_array(wire, off, r.auth_tag);
  get_array(wire, off, r.node_signature);
  return r;
}

Bytes encode_operator_view_wire(const mailbox::OperatorView& v) {
  Bytes out;
  out.reserve(kOperatorViewWireLen);
  put_bytes(out, "SLOV1", 5);
  out.insert(out.end(), v.node.begin(), v.node.end());
  put_u32(out, v.objects);
  put_u64(out, v.stored_bytes);
  put_u32(out, v.puts_accepted);
  put_u32(out, v.gets_served);
  put_u32(out, v.rejects);
  put_u32(out, v.retries);
  put_u32(out, v.gc_removed);
  return out;
}

mailbox::OperatorView decode_operator_view_wire(View wire) {
  need(wire.size() == kOperatorViewWireLen, "operator view wire size invalid");
  std::size_t off = 0;
  expect_magic(wire, off, "SLOV1", 5);
  mailbox::OperatorView v{};
  get_array(wire, off, v.node);
  v.objects = get_u32(wire, off);
  v.stored_bytes = get_u64(wire, off);
  v.puts_accepted = get_u32(wire, off);
  v.gets_served = get_u32(wire, off);
  v.rejects = get_u32(wire, off);
  v.retries = get_u32(wire, off);
  v.gc_removed = get_u32(wire, off);
  return v;
}

Bytes encode_shard_receipt_wire(const ShardReceipt& r) {
  Bytes out = shard_receipt_signing_body(r);
  out.insert(out.end(), r.node_signature.begin(), r.node_signature.end());
  return out;
}

ShardReceipt decode_shard_receipt_wire(View wire) {
  need(wire.size() == kShardReceiptWireLen, "shard receipt wire size invalid");
  std::size_t off = 0;
  expect_magic(wire, off, "SLSR1", 5);
  ShardReceipt r{};
  get_array(wire, off, r.node_id);
  get_array(wire, off, r.object_id);
  r.shard_index = get_u8(wire, off);
  r.total_size = get_u64(wire, off);
  get_array(wire, off, r.shard_sha256);
  get_array(wire, off, r.node_signature);
  return r;
}

bool verify_shard_receipt(const ShardReceipt& r, View shard_verify_key) {
  try {
    if (r.shard_index >= 5 || shard_verify_key.size() != kVerifyKeyLen) return false;
    auto vk = crypto::VerificationKey::import_raw(shard_verify_key);
    auto body = shard_receipt_signing_body(r);
    return vk.verify(body, kShardReceiptContext, r.node_signature);
  } catch (...) {
    return false;
  }
}

// ---------------------------------------------------------------------------
// ShardStore (commitment-only capabilities, <= 1 MiB chunks, ML-DSA receipts)
// ---------------------------------------------------------------------------

struct ShardStore::Impl {
  struct CapRecord {
    mailbox::Digest commitment{};
    mailbox::ObjectId object_id{};
    std::uint8_t scopes = 0;
    std::uint64_t expires_at = 0;
    std::uint64_t byte_budget = 0;
    bool revoked = false;
  };

  std::filesystem::path root;
  mailbox::NodeId node_id{};
  crypto::SigningKey sign_key;
  Bytes verify_key;
  std::uint64_t max_store_bytes = 0;
  std::uint64_t stored_bytes = 0;
  std::uint64_t now = 0;
  std::map<std::string, CapRecord> caps;  // keyed by hex(commitment)

  explicit Impl(crypto::SigningKey sk) : sign_key(std::move(sk)) {}

  std::filesystem::path shards_dir() const { return root / "shards"; }
  std::filesystem::path caps_path() const { return root / "shard_caps.bin"; }

  std::filesystem::path shard_final_path(const mailbox::ObjectId& oid, std::uint8_t idx) const {
    return shards_dir() / (to_hex(oid) + "-" + std::to_string(idx) + ".bin");
  }
  std::filesystem::path shard_part_path(const mailbox::ObjectId& oid, std::uint8_t idx) const {
    return shards_dir() / (to_hex(oid) + "-" + std::to_string(idx) + ".bin.part");
  }
  std::filesystem::path shard_receipt_path(const mailbox::ObjectId& oid, std::uint8_t idx) const {
    return shards_dir() / (to_hex(oid) + "-" + std::to_string(idx) + ".rcpt");
  }

  void persist_caps() const {
    Bytes out;
    put_bytes(out, "SLSC1", 5);
    put_u32(out, static_cast<std::uint32_t>(caps.size()));
    for (const auto& [k, rec] : caps) {
      (void)k;
      out.insert(out.end(), rec.commitment.begin(), rec.commitment.end());
      out.insert(out.end(), rec.object_id.begin(), rec.object_id.end());
      out.push_back(rec.scopes);
      put_u64(out, rec.expires_at);
      put_u64(out, rec.byte_budget);
      out.push_back(rec.revoked ? 1 : 0);
    }
    write_atomic(caps_path(), out, false);
  }

  const CapRecord& authorize(const mailbox::CapToken& token, const mailbox::ObjectId& oid,
                             mailbox::Scope required_scope) const {
    const auto comm = crypto::sha256(token);
    const auto it = caps.find(to_hex(comm));
    if (it == caps.end()) throw mailbox::Denied("unknown shard capability");
    const auto& rec = it->second;
    if (rec.revoked) throw mailbox::Denied("revoked shard capability");
    if (now >= rec.expires_at) throw mailbox::Denied("expired shard capability");
    if (CRYPTO_memcmp(rec.object_id.data(), oid.data(), oid.size()) != 0) {
      throw mailbox::Denied("shard capability object_id mismatch");
    }
    if ((rec.scopes & static_cast<std::uint8_t>(required_scope)) == 0) {
      throw mailbox::Denied("shard capability missing required scope");
    }
    return rec;
  }
};

ShardStore::ShardStore(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
ShardStore::~ShardStore() = default;
ShardStore::ShardStore(ShardStore&&) noexcept = default;
ShardStore& ShardStore::operator=(ShardStore&&) noexcept = default;

ShardStore ShardStore::open_or_create(const std::filesystem::path& root, mailbox::NodeId node_id,
                                      std::uint64_t max_store_bytes) {
  std::filesystem::create_directories(root / "shards");
  const auto key_p = root / "shard.key";
  const auto pub_p = root / "shard.pub";
  crypto::SigningKey sk = [&] {
    if (std::filesystem::exists(key_p)) {
      auto seed = read_bounded(key_p, 64);
      auto k = crypto::SigningKey::import_seed(seed);
      OPENSSL_cleanse(seed.data(), seed.size());
      auto vk = k.export_public();
      auto stored_vk = read_bounded(pub_p, 4096);
      need(stored_vk.size() == vk.size() &&
               CRYPTO_memcmp(stored_vk.data(), vk.data(), vk.size()) == 0,
           "shard verify key mismatch");
      return k;
    }
    auto k = crypto::SigningKey::generate();
    auto seed = k.export_seed();
    write_atomic(key_p, seed.view(), true);
    write_atomic(pub_p, k.export_public(), false);
    return k;
  }();

  auto vk = sk.export_public();
  auto impl = std::make_unique<Impl>(std::move(sk));
  impl->root = root;
  impl->node_id = node_id;
  impl->verify_key = std::move(vk);
  impl->max_store_bytes = max_store_bytes;

  if (std::filesystem::exists(impl->caps_path())) {
    auto raw = read_bounded(impl->caps_path(), 16 * 1024 * 1024);
    View in = raw;
    std::size_t off = 0;
    expect_magic(in, off, "SLSC1", 5);
    const auto n = get_u32(in, off);
    for (std::uint32_t i = 0; i < n; ++i) {
      Impl::CapRecord rec{};
      get_array(in, off, rec.commitment);
      get_array(in, off, rec.object_id);
      rec.scopes = get_u8(in, off);
      rec.expires_at = get_u64(in, off);
      rec.byte_budget = get_u64(in, off);
      rec.revoked = get_u8(in, off) != 0;
      impl->caps[to_hex(rec.commitment)] = rec;
    }
    need(off == in.size(), "trailing shard_caps bytes");
  } else {
    impl->persist_caps();
  }

  for (const auto& entry : std::filesystem::directory_iterator(impl->shards_dir())) {
    if (entry.is_regular_file() && entry.path().extension() == ".bin") {
      impl->stored_bytes += entry.file_size();
    }
  }
  return ShardStore{std::move(impl)};
}

const mailbox::NodeId& ShardStore::node_id() const noexcept { return impl_->node_id; }
Bytes ShardStore::verify_key() const { return impl_->verify_key; }
void ShardStore::set_clock(std::uint64_t now) noexcept { impl_->now = now; }
std::uint64_t ShardStore::stored_bytes() const noexcept { return impl_->stored_bytes; }

mailbox::CapToken ShardStore::issue_capability(const mailbox::ObjectId& object_id,
                                               std::uint8_t scopes, std::uint64_t ttl,
                                               std::uint64_t byte_budget) {
  need(scopes != 0 && ttl > 0 && ttl <= mailbox::kMaxRetentionTtlSeconds &&
           byte_budget > 0 && byte_budget <= kMaxShardTotalBytes,
       "invalid shard capability parameters");
  need(impl_->now <= UINT64_MAX - ttl, "shard capability ttl overflow");
  // Persist the remaining live records together with the new commitment.
  std::erase_if(impl_->caps, [&](const auto& entry) {
    return entry.second.expires_at <= impl_->now;
  });
  // Keep the encoded table within the bound used on reopen (9-byte header).
  constexpr std::size_t record_bytes = 32 + 16 + 1 + 8 + 8 + 1;
  need(impl_->caps.size() < (16 * 1024 * 1024 - 9) / record_bytes, "shard capability quota");
  auto sec = crypto::random_secret(32);
  mailbox::CapToken tok{};
  std::copy_n(sec.view().begin(), 32, tok.begin());

  Impl::CapRecord rec{};
  rec.commitment = crypto::sha256(tok);
  rec.object_id = object_id;
  rec.scopes = scopes;
  rec.expires_at = impl_->now + ttl;
  rec.byte_budget = byte_budget;
  rec.revoked = false;
  impl_->caps[to_hex(rec.commitment)] = rec;
  impl_->persist_caps();
  return tok;
}

bool ShardStore::revoke_capability(const mailbox::Digest& commitment) {
  auto it = impl_->caps.find(to_hex(commitment));
  if (it == impl_->caps.end()) return false;
  it->second.revoked = true;
  impl_->persist_caps();
  return true;
}

ShardHeadInfo ShardStore::head(const mailbox::CapToken& token, const mailbox::ObjectId& object_id,
                               std::uint8_t shard_index) const {
  need(shard_index < 5, "shard_index out of range");
  // Allow either put or get scoped capability to query HEAD.
  const auto comm = crypto::sha256(token);
  const auto it = impl_->caps.find(to_hex(comm));
  if (it == impl_->caps.end() || it->second.revoked || impl_->now >= it->second.expires_at ||
      CRYPTO_memcmp(it->second.object_id.data(), object_id.data(), object_id.size()) != 0) {
    throw mailbox::Denied("unauthorized shard head");
  }

  ShardHeadInfo info{};
  auto fin = impl_->shard_final_path(object_id, shard_index);
  auto rcpt = impl_->shard_receipt_path(object_id, shard_index);
  if (std::filesystem::exists(fin) && std::filesystem::exists(rcpt)) {
    auto r = decode_shard_receipt_wire(read_bounded(rcpt, kShardReceiptWireLen + 1));
    info.exists = true;
    info.committed_size = r.total_size;
    info.partial_offset = r.total_size;
    info.shard_sha256 = r.shard_sha256;
    return info;
  }
  auto part = impl_->shard_part_path(object_id, shard_index);
  if (std::filesystem::exists(part)) {
    info.partial_offset = std::filesystem::file_size(part);
  }
  return info;
}

std::optional<ShardReceipt> ShardStore::put_chunk(const mailbox::CapToken& token,
                                                  const mailbox::ObjectId& object_id,
                                                  std::uint8_t shard_index, std::uint64_t offset,
                                                  std::uint64_t total_size, View chunk) {
  need(shard_index < 5, "shard_index out of range");
  need(chunk.size() <= kMaxShardChunkBytes, "shard chunk exceeds 1 MiB RPC cap");
  need(total_size > 0 && total_size <= kMaxShardTotalBytes, "shard total_size out of bounds");
  need(offset <= total_size && chunk.size() <= total_size - offset,
       "shard chunk offset/size out of bounds");
  const auto& cap = impl_->authorize(token, object_id, mailbox::Scope::put);
  if (total_size > cap.byte_budget) {
    throw mailbox::Denied("shard total_size exceeds capability byte_budget");
  }

  auto fin = impl_->shard_final_path(object_id, shard_index);
  auto rcpt_p = impl_->shard_receipt_path(object_id, shard_index);
  if (std::filesystem::exists(fin) && std::filesystem::exists(rcpt_p)) {
    auto existing = decode_shard_receipt_wire(read_bounded(rcpt_p, kShardReceiptWireLen + 1));
    if (existing.total_size != total_size) {
      throw mailbox::Denied("conflicting shard total_size for already-committed shard");
    }
    if (!chunk.empty()) {
      int fd = ::open(fin.c_str(), O_RDONLY | O_NOFOLLOW);
      need(fd >= 0, "open committed shard for retry verification");
      if (::lseek(fd, static_cast<off_t>(offset), SEEK_SET) != static_cast<off_t>(offset)) {
        ::close(fd);
        fail("lseek committed shard failed");
      }
      Bytes stored(chunk.size());
      std::size_t got = 0;
      while (got < stored.size()) {
        ssize_t n = ::read(fd, stored.data() + got, stored.size() - got);
        if (n < 0) {
          if (errno == EINTR) continue;
          ::close(fd);
          fail("read committed shard failed");
        }
        if (n == 0) {
          ::close(fd);
          throw mailbox::Denied("committed shard truncated");
        }
        got += static_cast<std::size_t>(n);
      }
      ::close(fd);
      if (CRYPTO_memcmp(stored.data(), chunk.data(), chunk.size()) != 0) {
        throw mailbox::Denied("conflicting shard chunk bytes on already-committed shard");
      }
    }
    if (offset + chunk.size() == total_size) {
      return existing;
    }
    return std::nullopt;
  }

  if (impl_->stored_bytes + total_size > impl_->max_store_bytes) {
    throw mailbox::Denied("shard store byte capacity exceeded");
  }

  auto part = impl_->shard_part_path(object_id, shard_index);
  int flags = O_WRONLY | O_CREAT | O_NOFOLLOW;
  if (offset == 0) {
    flags |= O_TRUNC;
  }
  int fd = ::open(part.c_str(), flags, 0600);
  need(fd >= 0, "cannot open shard .part file");
  struct stat st {};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    ::close(fd);
    fail("shard .part is not regular file");
  }
  const auto cur = static_cast<std::uint64_t>(st.st_size);
  if (offset != cur) {
    ::close(fd);
    throw mailbox::Denied("non-contiguous shard chunk upload offset");
  }
  if (::lseek(fd, static_cast<off_t>(offset), SEEK_SET) != static_cast<off_t>(offset)) {
    ::close(fd);
    fail("lseek shard .part failed");
  }
  std::size_t sent = 0;
  while (sent < chunk.size()) {
    ssize_t n = ::write(fd, chunk.data() + sent, chunk.size() - sent);
    if (n < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      fail("write shard .part failed");
    }
    sent += static_cast<std::size_t>(n);
  }

  const std::uint64_t new_off = offset + chunk.size();
  if (new_off < total_size) {
    ::close(fd);
    return std::nullopt;
  }

  // Final chunk arrived: fsync, rename atomically, compute SHA-256, sign & persist ML-DSA receipt.
  if (::fsync(fd) != 0) {
    ::close(fd);
    fail("fsync final shard failed");
  }
  ::close(fd);

  std::uint64_t got_sz = 0;
  const auto dig = sha256_file_stream(part, &got_sz);
  need(got_sz == total_size, "final shard size mismatch");
  std::filesystem::rename(part, fin);
  int dfd = ::open(impl_->shards_dir().c_str(), O_RDONLY);
  if (dfd >= 0) {
    (void)::fsync(dfd);
    ::close(dfd);
  }
  impl_->stored_bytes += total_size;

  ShardReceipt r{};
  r.node_id = impl_->node_id;
  r.object_id = object_id;
  r.shard_index = shard_index;
  r.total_size = total_size;
  r.shard_sha256 = dig;
  auto body = shard_receipt_signing_body(r);
  r.node_signature = impl_->sign_key.sign(body, kShardReceiptContext);
  write_atomic(rcpt_p, encode_shard_receipt_wire(r), false);
  return r;
}

Bytes ShardStore::get_chunk(const mailbox::CapToken& token, const mailbox::ObjectId& object_id,
                            std::uint8_t shard_index, std::uint64_t offset, std::uint32_t max_len,
                            std::uint64_t* total_size_out) const {
  need(shard_index < 5, "shard_index out of range");
  need(max_len > 0 && max_len <= kMaxShardChunkBytes, "get_chunk max_len out of bounds");
  (void)impl_->authorize(token, object_id, mailbox::Scope::get);

  auto fin = impl_->shard_final_path(object_id, shard_index);
  int fd = ::open(fin.c_str(), O_RDONLY | O_NOFOLLOW);
  if (fd < 0) throw mailbox::Denied("shard not found");
  struct stat st {};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    ::close(fd);
    fail("shard is not regular file");
  }
  const auto total_sz = static_cast<std::uint64_t>(st.st_size);
  if (total_size_out) *total_size_out = total_sz;
  if (offset > total_sz) {
    ::close(fd);
    throw mailbox::Denied("get_chunk offset past end");
  }
  const std::size_t want =
      static_cast<std::size_t>(std::min<std::uint64_t>(max_len, total_sz - offset));
  Bytes out(want);
  if (want > 0) {
    if (::lseek(fd, static_cast<off_t>(offset), SEEK_SET) != static_cast<off_t>(offset)) {
      ::close(fd);
      fail("lseek shard get_chunk failed");
    }
    std::size_t got = 0;
    while (got < want) {
      ssize_t n = ::read(fd, out.data() + got, want - got);
      if (n < 0) {
        if (errno == EINTR) continue;
        ::close(fd);
        fail("read shard get_chunk failed");
      }
      if (n == 0) break;
      got += static_cast<std::size_t>(n);
    }
    out.resize(got);
  }
  ::close(fd);
  return out;
}

// ---------------------------------------------------------------------------
// Service Handlers
// ---------------------------------------------------------------------------

RpcHandler make_authority_handler(const network::DirectorySnapshot& snapshot) {
  const auto& cp = snapshot.checkpoint();
  const auto& vk = snapshot.authority_verify_key();
  Bytes info(cp.operator_id.begin(), cp.operator_id.end());
  put_u64(info, cp.epoch);
  info.insert(info.end(), vk.begin(), vk.end());
  info.insert(info.end(), cp.witness_set_digest.begin(), cp.witness_set_digest.end());

  Bytes list;
  put_u32(list, static_cast<std::uint32_t>(snapshot.descriptors().size()));
  for (const auto& d : snapshot.descriptors()) {
    auto wire = network::encode_descriptor_wire(d);
    put_u32(list, static_cast<std::uint32_t>(wire.size()));
    list.insert(list.end(), wire.begin(), wire.end());
  }
  need(list.size() <= LoopbackServiceConfig{}.max_body, "directory exceeds service response limit");
  need(snapshot.current(service_time_seconds()), "stale directory snapshot");
  return [info = bytes_to_str(info), checkpoint = bytes_to_str(network::encode_checkpoint_wire(cp)),
          descriptors = bytes_to_str(list), start = cp.issued_at, end = cp.expires_at](
             const RpcRequest& req) -> RpcResponse {
    if (req.method != "GET" || !req.body.empty()) return {"403", "read-only"};
    if (req.path == "/v2/health") return {"200", "ok"};
    // The server can stay up past expiry. A restart with new pinned state is required.
    try {
      const auto now = service_time_seconds();
      if (now < start || now >= end) return {"503", "snapshot-unavailable"};
    } catch (const std::exception&) {
      return {"503", "snapshot-unavailable"};
    }
    if (req.path == "/v2/directory/info") return {"200", info};
    if (req.path == "/v2/directory/checkpoint") return {"200", checkpoint};
    if (req.path == "/v2/directory/descriptors") return {"200", descriptors};
    return {"404", "not-found"};
  };
}

RpcHandler make_witness_handler(network::WitnessNode& witness, std::mutex& mu) {
  return [&witness, &mu](const RpcRequest& req) -> RpcResponse {
    try {
      std::lock_guard<std::mutex> lk(mu);
      if (req.method == "GET" && req.path == "/v2/health") {
        return {"200", "ok"};
      }
      if (req.method == "GET" && req.path == "/v2/witness/info") {
        Bytes out;
        auto wk = witness.witness_key();
        out.insert(out.end(), wk.id.begin(), wk.id.end());
        put_u64(out, witness.epoch());
        out.insert(out.end(), wk.verify_key.begin(), wk.verify_key.end());
        auto latest = witness.latest_checkpoint();
        out.push_back(latest.has_value() ? 1 : 0);
        put_u64(out, latest.has_value() ? latest->sequence : 0);
        out.push_back(witness.equivocation_detected() ? 1 : 0);
        return {"200", bytes_to_str(out)};
      }
      if (req.method == "POST" && req.path == "/v2/witness/endorse") {
        const auto cp = network::decode_checkpoint_wire(str_to_view(req.body));
        auto end = witness.endorse_checkpoint(cp, service_time_seconds());
        return {"200", bytes_to_str(network::encode_endorsement_wire(end))};
      }
      return {"404", "not-found"};
    } catch (const network::Denied& ex) {
      return {"403", ex.what()};
    } catch (const std::exception& ex) {
      return {"400", ex.what()};
    }
  };
}

RpcHandler make_mailbox_handler(mailbox::Node& mb, ShardStore& shards, std::mutex& mu) {
  // H2 and H3 can copy the handler. Serialize the time sample, sweep and
  // operation under the same lock, including on long-lived connections.
  struct ClockState {
    std::uint64_t last_seen = 0;
    std::uint64_t last_sweep = 0;
  };
  return [&mb, &shards, &mu, clock = std::make_shared<ClockState>()](
             const RpcRequest& req) -> RpcResponse {
    try {
      std::lock_guard<std::mutex> lk(mu);
      const auto now = service_time_seconds();
      if (now < clock->last_seen) return {"503", "clock-unavailable"};
      clock->last_seen = now;
      mb.set_clock(now);
      shards.set_clock(now);
      if (req.method == "GET" && req.path == "/v2/health") {
        return {"200", "ok"};
      }
      if (req.method == "GET" && req.path == "/v2/mailbox/info") {
        Bytes out;
        const auto& nid = mb.id();
        auto mb_vk = mb.verify_key();
        auto sh_vk = shards.verify_key();
        out.insert(out.end(), nid.begin(), nid.end());
        out.insert(out.end(), mb_vk.begin(), mb_vk.end());
        out.insert(out.end(), sh_vk.begin(), sh_vk.end());
        return {"200", bytes_to_str(out)};
      }
      if (req.method == "GET" && req.path == "/v2/mailbox/visibility") {
        return {"200", bytes_to_str(encode_operator_view_wire(mb.visibility()))};
      }
      if (req.method == "POST" && req.path == "/v2/mailbox/issue") {
        View in = str_to_view(req.body);
        std::size_t off = 0;
        mailbox::ObjectId oid{};
        get_array(in, off, oid);
        const auto scopes = get_u8(in, off);
        const auto ttl = get_u64(in, off);
        const auto byte_budget = get_u64(in, off);
        const auto put_budget = get_u32(in, off);
        const auto get_budget = get_u32(in, off);
        need(off == in.size(), "trailing issue bytes");
        // Expired access tokens must not permanently consume the polling quota.
        // File cleanup also retries previously interrupted deletions.
        if (clock->last_sweep != now) {
          mb.gc_expired();
          clock->last_sweep = now;
        }
        auto cap = mb.issue(oid, scopes, ttl, byte_budget, put_budget, get_budget);
        return {"200", bytes_to_str(encode_capability_wire(cap))};
      }
      if (req.method == "POST" && req.path == "/v2/mailbox/put") {
        View in = str_to_view(req.body);
        need(in.size() >= kCapWireLen + 16, "put body too short");
        auto cap = decode_capability_wire(in.subspan(0, kCapWireLen));
        std::size_t off = kCapWireLen;
        mailbox::ObjectId oid{};
        get_array(in, off, oid);
        auto r = mb.put(cap, oid, in.subspan(off));
        return {"200", bytes_to_str(encode_receipt_wire(r))};
      }
      if (req.method == "POST" && req.path == "/v2/mailbox/get") {
        View in = str_to_view(req.body);
        need(in.size() == kCapWireLen + 16, "get body size");
        auto cap = decode_capability_wire(in.subspan(0, kCapWireLen));
        std::size_t off = kCapWireLen;
        mailbox::ObjectId oid{};
        get_array(in, off, oid);
        auto data = mb.get(cap, oid);
        return {"200", bytes_to_str(data)};
      }
      if (req.method == "POST" && req.path == "/v2/mailbox/receipt") {
        View in = str_to_view(req.body);
        need(in.size() == kCapWireLen + 16, "receipt body size");
        auto cap = decode_capability_wire(in.subspan(0, kCapWireLen));
        std::size_t off = kCapWireLen;
        mailbox::ObjectId oid{};
        get_array(in, off, oid);
        auto r = mb.receipt(cap, oid);
        if (!r) return {"404", "not-found"};
        return {"200", bytes_to_str(encode_receipt_wire(*r))};
      }
      if (req.method == "POST" && req.path == "/v2/mailbox/revoke") {
        View in = str_to_view(req.body);
        need(in.size() == 32, "commitment size");
        mailbox::Digest comm{};
        std::copy_n(in.begin(), 32, comm.begin());
        (void)mb.revoke(comm);
        return {"200", "ok"};
      }
      if (req.method == "POST" && req.path == "/v2/shards/issue") {
        View in = str_to_view(req.body);
        std::size_t off = 0;
        mailbox::ObjectId oid{};
        get_array(in, off, oid);
        const auto scopes = get_u8(in, off);
        const auto ttl = get_u64(in, off);
        const auto byte_budget = get_u64(in, off);
        need(off == in.size(), "trailing shard issue bytes");
        auto tok = shards.issue_capability(oid, scopes, ttl, byte_budget);
        return {"200", bytes_to_str(tok)};
      }
      if (req.method == "POST" && req.path == "/v2/shards/head") {
        View in = str_to_view(req.body);
        std::size_t off = 0;
        mailbox::CapToken tok{};
        mailbox::ObjectId oid{};
        get_array(in, off, tok);
        get_array(in, off, oid);
        const auto idx = get_u8(in, off);
        need(off == in.size(), "trailing head bytes");
        auto hi = shards.head(tok, oid, idx);
        Bytes out;
        out.push_back(hi.exists ? 1 : 0);
        put_u64(out, hi.committed_size);
        put_u64(out, hi.partial_offset);
        out.insert(out.end(), hi.shard_sha256.begin(), hi.shard_sha256.end());
        return {"200", bytes_to_str(out)};
      }
      if (req.method == "POST" && req.path == "/v2/shards/put-chunk") {
        View in = str_to_view(req.body);
        std::size_t off = 0;
        mailbox::CapToken tok{};
        mailbox::ObjectId oid{};
        get_array(in, off, tok);
        get_array(in, off, oid);
        const auto idx = get_u8(in, off);
        const auto chunk_off = get_u64(in, off);
        const auto total_sz = get_u64(in, off);
        auto rcpt = shards.put_chunk(tok, oid, idx, chunk_off, total_sz, in.subspan(off));
        if (rcpt.has_value()) {
          return {"200", bytes_to_str(encode_shard_receipt_wire(*rcpt))};
        }
        return {"202", "accepted"};
      }
      if (req.method == "POST" && req.path == "/v2/shards/get-chunk") {
        View in = str_to_view(req.body);
        std::size_t off = 0;
        mailbox::CapToken tok{};
        mailbox::ObjectId oid{};
        get_array(in, off, tok);
        get_array(in, off, oid);
        const auto idx = get_u8(in, off);
        const auto chunk_off = get_u64(in, off);
        const auto max_len = get_u32(in, off);
        need(off == in.size(), "trailing get-chunk bytes");
        std::uint64_t total_sz = 0;
        auto data = shards.get_chunk(tok, oid, idx, chunk_off, max_len, &total_sz);
        Bytes out;
        out.reserve(8 + data.size());
        put_u64(out, total_sz);
        out.insert(out.end(), data.begin(), data.end());
        return {"200", bytes_to_str(out)};
      }
      return {"404", "not-found"};
    } catch (const mailbox::Denied& ex) {
      return {"403", ex.what()};
    } catch (const std::exception& ex) {
      return {"400", ex.what()};
    }
  };
}

// ---------------------------------------------------------------------------
// ServiceClient (persistent keep-alive H2 / H3 with auto-reconnect)
// ---------------------------------------------------------------------------

struct ServiceClient::Impl {
  Protocol proto = Protocol::Http2;
  std::string host = "127.0.0.1";
  std::uint16_t port = 0;
  std::chrono::milliseconds timeout{10000};
  X509Ptr ca_cert;
  transport::SslContext ctx{nullptr, &SSL_CTX_free};
  std::optional<http2::Client> h2;
#if defined(SEALED_HAVE_NGHTTP3)
  std::optional<http3::Client> h3;
#endif
  std::uint64_t bytes_sent = 0;
};

ServiceClient::ServiceClient(Protocol proto, std::uint16_t port,
                             const std::filesystem::path& ca_cert_pem,
                             const transport::SpkiDigest& expected_spki,
                             std::chrono::milliseconds timeout, std::string host)
    : impl_(std::make_unique<Impl>()) {
  impl_->proto = proto;
  impl_->host = host.empty() ? std::string("127.0.0.1") : std::move(host);
  impl_->port = port;
  impl_->timeout = timeout;
  impl_->ca_cert = load_x509_pem(ca_cert_pem);
  const bool use_quic = (proto == Protocol::Http3);
  impl_->ctx = transport::make_context({
      .role = transport::Role::client,
      .trust_anchor = impl_->ca_cert.get(),
      .expected_peer_spki_sha256 = expected_spki,
      .alpn = use_quic ? transport::http3_alpn : transport::http2_alpn,
      .quic = use_quic,
  });
}

ServiceClient::~ServiceClient() = default;
ServiceClient::ServiceClient(ServiceClient&&) noexcept = default;
ServiceClient& ServiceClient::operator=(ServiceClient&&) noexcept = default;

bool ServiceClient::ensure_connected(transport::Negotiated* negotiated_out) {
  return connect_with_budget(impl_->timeout, negotiated_out);
}

bool ServiceClient::connect_with_budget(std::chrono::milliseconds budget,
                                        transport::Negotiated* negotiated_out) {
  if (impl_->proto == Protocol::Http2) {
    if (impl_->h2 && impl_->h2->is_open()) return true;
    impl_->h2 = http2::Client::connect_loopback(
        impl_->ctx.get(), impl_->port,
        {.max_body = kMaxShardChunkBytes + 4096U,
         .connect_timeout = budget,
         .connect_host = impl_->host},
        negotiated_out);
    return impl_->h2.has_value();
  }
#if defined(SEALED_HAVE_NGHTTP3)
  if (impl_->host != "127.0.0.1") {
    return false;
  }
  if (impl_->h3 && impl_->h3->is_open()) return true;
  impl_->h3 = http3::Client::connect_loopback(
      impl_->ctx.get(), impl_->port,
      {.max_body = kMaxShardChunkBytes + 4096U, .connect_timeout = budget}, negotiated_out);
  return impl_->h3.has_value();
#else
  (void)negotiated_out;
  return false;
#endif
}

void ServiceClient::disconnect() {
  impl_->h2.reset();
#if defined(SEALED_HAVE_NGHTTP3)
  impl_->h3.reset();
#endif
}

std::uint64_t ServiceClient::total_client_bytes_sent() const noexcept { return impl_->bytes_sent; }

RpcResponse ServiceClient::call(const std::string& method, const std::string& path,
                                const std::string& body) {
  // Connection, exchange and at most one reconnect share a single RPC budget.
  using Clock = std::chrono::steady_clock;
  const auto start = Clock::now();
  const auto remaining = [&] {
    auto budget = impl_->timeout -
                  std::chrono::ceil<std::chrono::milliseconds>(Clock::now() - start);
    if (budget.count() <= 0) {
      disconnect();
      fail("RPC deadline exceeded on path " + path);
    }
    return budget;
  };
  for (int attempt = 0; attempt < 2; ++attempt) {
#if defined(SEALED_HAVE_NGHTTP3)
    // A silent, previously established QUIC connection can consume the whole
    // deadline. Reserve one reconnect for read-only GETs on a reused connection.
    const bool reserve_reconnect = attempt == 0 && method == "GET" &&
                                   impl_->proto == Protocol::Http3 &&
                                   impl_->h3 && impl_->h3->is_open();
#endif
    if (!connect_with_budget(remaining(), nullptr)) {
      fail("failed connecting to pure-PQ controlled service on 127.0.0.1:" +
           std::to_string(impl_->port));
    }
    if (impl_->proto == Protocol::Http2) {
      http2::BatchResult br;
      const auto budget = remaining();
      if (impl_->h2->exchange({{.method = method, .path = path, .body = body}}, &br, budget) &&
          br.responses.size() == 1 && Clock::now() - start <= impl_->timeout) {
        impl_->bytes_sent += br.client_bytes_written;
        return {std::move(br.responses[0].status), std::move(br.responses[0].body)};
      }
      impl_->h2.reset();
    } else {
#if defined(SEALED_HAVE_NGHTTP3)
      http3::BatchResult br;
      auto budget = remaining();
      if (reserve_reconnect && budget.count() > 1) budget /= 2;
      if (impl_->h3->exchange({{.method = method, .path = path, .body = body}}, &br, budget) &&
          br.responses.size() == 1 && Clock::now() - start <= impl_->timeout) {
        impl_->bytes_sent += br.client_bytes_written;
        return {std::move(br.responses[0].status), std::move(br.responses[0].body)};
      }
      impl_->h3.reset();
#else
      fail("HTTP/3 not built");
#endif
    }
  }
  fail("RPC failed after reconnect on path " + path);
}

bool ServiceClient::health() {
  try {
    auto r = call("GET", "/v2/health", "");
    return r.status == "200" && r.body == "ok";
  } catch (...) {
    return false;
  }
}

AuthorityInfo ServiceClient::authority_info() {
  auto r = call("GET", "/v2/directory/info", "");
  need(r.status == "200", "authority_info failed: " + r.status + " " + r.body);
  View in = str_to_view(r.body);
  std::size_t off = 0;
  AuthorityInfo info{};
  get_array(in, off, info.operator_id);
  info.epoch = get_u64(in, off);
  need(off + kVerifyKeyLen + 32 == in.size(), "authority_info size");
  info.authority_vk.assign(in.begin() + static_cast<std::ptrdiff_t>(off),
                           in.begin() + static_cast<std::ptrdiff_t>(off + kVerifyKeyLen));
  off += kVerifyKeyLen;
  get_array(in, off, info.witness_set_digest);
  return info;
}

std::optional<network::DirectoryCheckpoint> ServiceClient::authority_latest_checkpoint() {
  auto r = call("GET", "/v2/directory/checkpoint", "");
  if (r.status == "404") return std::nullopt;
  need(r.status == "200", "authority_latest_checkpoint failed: " + r.status);
  return network::decode_checkpoint_wire(str_to_view(r.body));
}

std::vector<network::NodeDescriptor> ServiceClient::authority_list_descriptors() {
  auto r = call("GET", "/v2/directory/descriptors", "");
  need(r.status == "200", "authority_list_descriptors failed: " + r.status);
  View in = str_to_view(r.body);
  std::size_t off = 0;
  const auto n = get_u32(in, off);
  need(n <= (in.size() - off) / 4, "descriptor count exceeds response");
  std::vector<network::NodeDescriptor> out;
  for (std::uint32_t i = 0; i < n; ++i) {
    const auto dlen = get_u32(in, off);
    need(off + dlen <= in.size(), "descriptor list bounds");
    out.push_back(network::decode_descriptor_wire(in.subspan(off, dlen)));
    off += dlen;
  }
  need(off == in.size(), "trailing descriptors");
  return out;
}

WitnessInfo ServiceClient::witness_info() {
  auto r = call("GET", "/v2/witness/info", "");
  need(r.status == "200", "witness_info failed: " + r.status);
  View in = str_to_view(r.body);
  std::size_t off = 0;
  WitnessInfo info{};
  get_array(in, off, info.witness_id);
  info.epoch = get_u64(in, off);
  need(off + kVerifyKeyLen + 1 + 8 + 1 == in.size(), "witness_info size");
  info.witness_vk.assign(in.begin() + static_cast<std::ptrdiff_t>(off),
                         in.begin() + static_cast<std::ptrdiff_t>(off + kVerifyKeyLen));
  off += kVerifyKeyLen;
  info.has_latest = get_u8(in, off) != 0;
  info.latest_seq = get_u64(in, off);
  info.equivocated = get_u8(in, off) != 0;
  return info;
}

network::WitnessEndorsement ServiceClient::witness_endorse(const network::DirectoryCheckpoint& cp) {
  auto r = call("POST", "/v2/witness/endorse", bytes_to_str(network::encode_checkpoint_wire(cp)));
  if (r.status == "403") throw network::Denied(r.body);
  need(r.status == "200", "witness_endorse failed: " + r.status + " " + r.body);
  return network::decode_endorsement_wire(str_to_view(r.body));
}

MailboxInfo ServiceClient::mailbox_info() {
  auto r = call("GET", "/v2/mailbox/info", "");
  need(r.status == "200", "mailbox_info failed: " + r.status);
  View in = str_to_view(r.body);
  need(in.size() == 32 + kVerifyKeyLen * 2, "mailbox_info size");
  MailboxInfo info{};
  std::copy_n(in.begin(), 32, info.node_id.begin());
  info.mailbox_verify_key.assign(in.begin() + 32, in.begin() + 32 + kVerifyKeyLen);
  info.shard_verify_key.assign(in.begin() + 32 + kVerifyKeyLen, in.end());
  return info;
}

mailbox::OperatorView ServiceClient::mailbox_visibility() {
  auto r = call("GET", "/v2/mailbox/visibility", "");
  need(r.status == "200", "mailbox_visibility failed: " + r.status);
  return decode_operator_view_wire(str_to_view(r.body));
}

mailbox::Capability ServiceClient::mailbox_issue(const mailbox::ObjectId& oid, std::uint8_t scopes,
                                                 std::uint64_t ttl, std::uint64_t byte_budget,
                                                 std::uint32_t put_budget,
                                                 std::uint32_t get_budget) {
  Bytes req;
  req.insert(req.end(), oid.begin(), oid.end());
  req.push_back(scopes);
  put_u64(req, ttl);
  put_u64(req, byte_budget);
  put_u32(req, put_budget);
  put_u32(req, get_budget);
  auto r = call("POST", "/v2/mailbox/issue", bytes_to_str(req));
  if (r.status == "403") throw mailbox::Denied(r.body);
  need(r.status == "200", "mailbox_issue failed: " + r.status + " " + r.body);
  return decode_capability_wire(str_to_view(r.body));
}

mailbox::Receipt ServiceClient::mailbox_put(const mailbox::Capability& cap,
                                            const mailbox::ObjectId& oid, View wire) {
  auto cw = encode_capability_wire(cap);
  Bytes req;
  req.reserve(cw.size() + 16 + wire.size());
  req.insert(req.end(), cw.begin(), cw.end());
  req.insert(req.end(), oid.begin(), oid.end());
  req.insert(req.end(), wire.begin(), wire.end());
  auto r = call("POST", "/v2/mailbox/put", bytes_to_str(req));
  if (r.status == "403") throw mailbox::Denied(r.body);
  need(r.status == "200", "mailbox_put failed: " + r.status + " " + r.body);
  return decode_receipt_wire(str_to_view(r.body));
}

Bytes ServiceClient::mailbox_get(const mailbox::Capability& cap, const mailbox::ObjectId& oid) {
  auto cw = encode_capability_wire(cap);
  Bytes req;
  req.insert(req.end(), cw.begin(), cw.end());
  req.insert(req.end(), oid.begin(), oid.end());
  auto r = call("POST", "/v2/mailbox/get", bytes_to_str(req));
  if (r.status == "403") throw mailbox::Denied(r.body);
  need(r.status == "200", "mailbox_get failed: " + r.status + " " + r.body);
  View v = str_to_view(r.body);
  return Bytes(v.begin(), v.end());
}

std::optional<mailbox::Receipt> ServiceClient::mailbox_receipt(const mailbox::Capability& cap,
                                                               const mailbox::ObjectId& oid) {
  auto cw = encode_capability_wire(cap);
  Bytes req;
  req.insert(req.end(), cw.begin(), cw.end());
  req.insert(req.end(), oid.begin(), oid.end());
  auto r = call("POST", "/v2/mailbox/receipt", bytes_to_str(req));
  if (r.status == "404") return std::nullopt;
  if (r.status == "403") throw mailbox::Denied(r.body);
  need(r.status == "200", "mailbox_receipt failed: " + r.status + " " + r.body);
  return decode_receipt_wire(str_to_view(r.body));
}

void ServiceClient::mailbox_revoke(const mailbox::Digest& commitment) {
  auto r = call("POST", "/v2/mailbox/revoke", bytes_to_str(commitment));
  need(r.status == "200", "mailbox_revoke failed: " + r.status);
}

mailbox::CapToken ServiceClient::shard_issue(const mailbox::ObjectId& oid, std::uint8_t scopes,
                                             std::uint64_t ttl, std::uint64_t byte_budget) {
  Bytes req;
  req.insert(req.end(), oid.begin(), oid.end());
  req.push_back(scopes);
  put_u64(req, ttl);
  put_u64(req, byte_budget);
  auto r = call("POST", "/v2/shards/issue", bytes_to_str(req));
  if (r.status == "403") throw mailbox::Denied(r.body);
  need(r.status == "200" && r.body.size() == 32, "shard_issue failed: " + r.status);
  mailbox::CapToken tok{};
  std::memcpy(tok.data(), r.body.data(), 32);
  return tok;
}

ShardHeadInfo ServiceClient::shard_head(const mailbox::CapToken& token,
                                        const mailbox::ObjectId& oid, std::uint8_t shard_index) {
  Bytes req;
  req.insert(req.end(), token.begin(), token.end());
  req.insert(req.end(), oid.begin(), oid.end());
  req.push_back(shard_index);
  auto r = call("POST", "/v2/shards/head", bytes_to_str(req));
  if (r.status == "403") throw mailbox::Denied(r.body);
  need(r.status == "200", "shard_head failed: " + r.status + " " + r.body);
  View in = str_to_view(r.body);
  std::size_t off = 0;
  ShardHeadInfo hi{};
  hi.exists = get_u8(in, off) != 0;
  hi.committed_size = get_u64(in, off);
  hi.partial_offset = get_u64(in, off);
  get_array(in, off, hi.shard_sha256);
  need(off == in.size(), "trailing shard_head bytes");
  return hi;
}

std::optional<ShardReceipt> ServiceClient::shard_put_chunk(const mailbox::CapToken& token,
                                                           const mailbox::ObjectId& oid,
                                                           std::uint8_t shard_index,
                                                           std::uint64_t offset,
                                                           std::uint64_t total_size, View chunk) {
  Bytes req;
  req.reserve(32 + 16 + 1 + 8 + 8 + chunk.size());
  req.insert(req.end(), token.begin(), token.end());
  req.insert(req.end(), oid.begin(), oid.end());
  req.push_back(shard_index);
  put_u64(req, offset);
  put_u64(req, total_size);
  req.insert(req.end(), chunk.begin(), chunk.end());
  auto r = call("POST", "/v2/shards/put-chunk", bytes_to_str(req));
  if (r.status == "403") throw mailbox::Denied(r.body);
  if (r.status == "202") return std::nullopt;
  need(r.status == "200", "shard_put_chunk failed: " + r.status + " " + r.body);
  return decode_shard_receipt_wire(str_to_view(r.body));
}

Bytes ServiceClient::shard_get_chunk(const mailbox::CapToken& token, const mailbox::ObjectId& oid,
                                     std::uint8_t shard_index, std::uint64_t offset,
                                     std::uint32_t max_len, std::uint64_t* total_size_out) {
  Bytes req;
  req.insert(req.end(), token.begin(), token.end());
  req.insert(req.end(), oid.begin(), oid.end());
  req.push_back(shard_index);
  put_u64(req, offset);
  put_u32(req, max_len);
  auto r = call("POST", "/v2/shards/get-chunk", bytes_to_str(req));
  if (r.status == "403") throw mailbox::Denied(r.body);
  need(r.status == "200", "shard_get_chunk failed: " + r.status + " " + r.body);
  View in = str_to_view(r.body);
  std::size_t off = 0;
  const auto total_sz = get_u64(in, off);
  if (total_size_out) *total_size_out = total_sz;
  return Bytes(in.begin() + static_cast<std::ptrdiff_t>(off), in.end());
}

void serve_loopback_rpc(const LoopbackServiceConfig& cfg, RpcHandler rpc, std::atomic<bool>& stop) {
  auto cert = load_x509_pem(cfg.cert_pem);
  auto key = load_pkey_pem(cfg.key_pem);

  auto h2_ctx = transport::make_context({
      .role = transport::Role::server,
      .certificate = cert.get(),
      .private_key = key.get(),
      .alpn = transport::http2_alpn,
      .quic = false,
  });

  auto h2_srv = http2::Server::bind_loopback(
      h2_ctx.get(), cfg.h2_port,
      [&rpc](const http2::Request& r) {
        auto resp = rpc({r.method, r.path, r.body});
        return http2::Response{std::move(resp.status), std::move(resp.body)};
      },
      {.max_body = cfg.max_body, .bind_host = cfg.bind_host});

  std::uint16_t bound_h3 = 0;
#if defined(SEALED_HAVE_NGHTTP3)
  std::optional<http3::Server> h3_srv;
  transport::SslContext h3_ctx{nullptr, &SSL_CTX_free};
  if (cfg.bind_host.empty() || cfg.bind_host == "127.0.0.1") {
    h3_ctx = transport::make_context({
        .role = transport::Role::server,
        .certificate = cert.get(),
        .private_key = key.get(),
        .alpn = transport::http3_alpn,
        .quic = true,
    });
    h3_srv = http3::Server::bind_loopback(
        h3_ctx.get(), cfg.h3_port,
        [&rpc](const http3::Request& r) {
          auto resp = rpc({r.method, r.path, r.body});
          return http3::Response{std::move(resp.status), std::move(resp.body)};
        },
        {.max_body = cfg.max_body});
    bound_h3 = h3_srv->port();
  }
#endif

  if (!cfg.port_file.empty()) {
    write_port_file(cfg.port_file, h2_srv.port(), bound_h3);
  }
  std::cerr << cfg.service_name << " listening host="
            << (cfg.bind_host.empty() ? "127.0.0.1" : cfg.bind_host) << " h2=" << h2_srv.port()
            << " h3=" << bound_h3 << '\n';

#if defined(SEALED_HAVE_NGHTTP3)
  if (h3_srv) {
    std::thread h3_thread([&] { h3_srv->serve_until(stop); });
    h2_srv.serve_until(stop);
    h3_thread.join();
  } else {
    h2_srv.serve_until(stop);
  }
#else
  h2_srv.serve_until(stop);
#endif
}

}  // namespace sealed::services
