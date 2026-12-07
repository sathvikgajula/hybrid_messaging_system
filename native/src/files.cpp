#include "sealed/files.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <fstream>
#include <string>

namespace sealed::files {
namespace {

[[noreturn]] void fail(const char* why) { throw Error(why); }
void need(bool ok, const char* why) {
  if (!ok) {
    fail(why);
  }
}

void write_atomic(const std::filesystem::path& path, View bytes) {
  auto tmp = path;
  tmp += ".tmp";
  {
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    need(static_cast<bool>(out), "tmp open");
    if (!bytes.empty()) {
      out.write(reinterpret_cast<const char*>(bytes.data()),
                static_cast<std::streamsize>(bytes.size()));
    }
    need(static_cast<bool>(out), "tmp write");
    out.close();
    need(static_cast<bool>(out), "tmp close");
  }
  std::filesystem::rename(tmp, path);
}

Bytes read_all(const std::filesystem::path& path) {
  std::ifstream in(path, std::ios::binary);
  need(static_cast<bool>(in), "read open");
  in.seekg(0, std::ios::end);
  auto n = in.tellg();
  need(n >= 0, "read size");
  in.seekg(0, std::ios::beg);
  Bytes out(static_cast<std::size_t>(n));
  if (!out.empty()) {
    in.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size()));
    need(static_cast<bool>(in), "read body");
  }
  return out;
}

void put_u32(Bytes& out, std::uint32_t v) {
  for (int i = 24; i >= 0; i -= 8) {
    out.push_back(static_cast<Byte>((v >> i) & 0xff));
  }
}
void put_u64(Bytes& out, std::uint64_t v) {
  for (int i = 56; i >= 0; i -= 8) {
    out.push_back(static_cast<Byte>((v >> i) & 0xff));
  }
}
std::uint32_t get_u32(View in, std::size_t at) {
  need(in.size() >= at + 4, "u32");
  return (std::uint32_t(in[at]) << 24) | (std::uint32_t(in[at + 1]) << 16) |
         (std::uint32_t(in[at + 2]) << 8) | std::uint32_t(in[at + 3]);
}
std::uint64_t get_u64(View in, std::size_t at) {
  need(in.size() >= at + 8, "u64");
  std::uint64_t v = 0;
  for (int i = 0; i < 8; ++i) {
    v = (v << 8) | in[at + i];
  }
  return v;
}

Bytes derive(View key, View info, std::size_t n) {
  auto out = crypto::hkdf_sha384(key, {}, info, n);
  return Bytes(out.view().begin(), out.view().end());
}

// --- GF(2^8) Reed-Solomon (n=5,k=3), AES field poly 0x11b ---
struct Gf {
  std::array<Byte, 256> exp{};
  std::array<Byte, 256> log{};
  Gf() {
    // Powers of primitive element 0x03 in AES GF(2^8) (poly 0x11b).
    Byte x = 1;
    for (int i = 0; i < 255; ++i) {
      exp[i] = x;
      log[x] = static_cast<Byte>(i);
      const Byte hi = static_cast<Byte>(x & 0x80);
      Byte xt = static_cast<Byte>(x << 1);
      if (hi) {
        xt ^= 0x1b;
      }
      x = static_cast<Byte>(xt ^ x);  // x * 3
    }
    exp[255] = exp[0];
    log[0] = 0;
  }
  Byte mul(Byte a, Byte b) const {
    if (!a || !b) {
      return 0;
    }
    return exp[(log[a] + log[b]) % 255];
  }
  Byte div(Byte a, Byte b) const {
    need(b != 0, "gf div");
    if (!a) {
      return 0;
    }
    return exp[(log[a] + 255 - log[b]) % 255];
  }
  Byte inv(Byte a) const {
    need(a != 0, "gf inv");
    return exp[(255 - log[a]) % 255];
  }
};

const Gf& gf() {
  static const Gf table;
  return table;
}

// Systematic 3-of-5: data shards 0..2, p3 = d0⊕d1⊕d2, p4 = d0⊕2·d1⊕4·d2.
void rs_encode_block(const std::array<Byte, 3>& data, std::array<Byte, 5>& out) {
  const auto& g = gf();
  out[0] = data[0];
  out[1] = data[1];
  out[2] = data[2];
  out[3] = static_cast<Byte>(data[0] ^ data[1] ^ data[2]);
  out[4] = static_cast<Byte>(data[0] ^ g.mul(2, data[1]) ^ g.mul(4, data[2]));
}

void rs_decode_block(const std::array<std::optional<Byte>, 5>& present, std::array<Byte, 3>& data) {
  const auto& g = gf();
  const bool h0 = present[0].has_value();
  const bool h1 = present[1].has_value();
  const bool h2 = present[2].has_value();
  const bool h3 = present[3].has_value();
  const bool h4 = present[4].has_value();
  const int have = int(h0) + int(h1) + int(h2) + int(h3) + int(h4);
  need(have >= 3, "need 3 shards");

  auto D = [&](int i) -> Byte { return *present[i]; };

  if (h0 && h1 && h2) {
    data = {D(0), D(1), D(2)};
    return;
  }
  // Solve using available parity equations.
  // p3 = d0⊕d1⊕d2, p4 = d0⊕2 d1⊕4 d2.
  if (h0 && h1 && h3) {
    data[0] = D(0);
    data[1] = D(1);
    data[2] = static_cast<Byte>(D(3) ^ D(0) ^ D(1));
    return;
  }
  if (h0 && h2 && h3) {
    data[0] = D(0);
    data[2] = D(2);
    data[1] = static_cast<Byte>(D(3) ^ D(0) ^ D(2));
    return;
  }
  if (h1 && h2 && h3) {
    data[1] = D(1);
    data[2] = D(2);
    data[0] = static_cast<Byte>(D(3) ^ D(1) ^ D(2));
    return;
  }
  if (h0 && h1 && h4) {
    data[0] = D(0);
    data[1] = D(1);
    // p4 ⊕ d0 ⊕ 2 d1 = 4 d2
    data[2] = g.div(static_cast<Byte>(D(4) ^ D(0) ^ g.mul(2, D(1))), 4);
    return;
  }
  if (h0 && h2 && h4) {
    data[0] = D(0);
    data[2] = D(2);
    data[1] = g.div(static_cast<Byte>(D(4) ^ D(0) ^ g.mul(4, D(2))), 2);
    return;
  }
  if (h1 && h2 && h4) {
    data[1] = D(1);
    data[2] = D(2);
    data[0] = static_cast<Byte>(D(4) ^ g.mul(2, D(1)) ^ g.mul(4, D(2)));
    return;
  }
  if (h0 && h3 && h4) {
    data[0] = D(0);
    // d1⊕d2 = p3⊕d0 ; 2 d1⊕4 d2 = p4⊕d0
    const Byte s = static_cast<Byte>(D(3) ^ D(0));
    const Byte t = static_cast<Byte>(D(4) ^ D(0));
    // 2 d1 ⊕ 4 (s⊕d1) = t  =>  2 d1 ⊕ 4 s ⊕ 4 d1 = t => (2⊕4)d1 = t⊕4s
    data[1] = g.div(static_cast<Byte>(t ^ g.mul(4, s)), static_cast<Byte>(2 xor 4));
    data[2] = static_cast<Byte>(s ^ data[1]);
    return;
  }
  if (h1 && h3 && h4) {
    data[1] = D(1);
    const Byte s = static_cast<Byte>(D(3) ^ D(1));  // d0⊕d2
    const Byte t = static_cast<Byte>(D(4) ^ g.mul(2, D(1)));  // d0⊕4 d2
    // d0 ⊕ 4 d2 = t; d0 ⊕ d2 = s => 4 d2 ⊕ d2 = t⊕s => 5 d2 = t⊕s
    data[2] = g.div(static_cast<Byte>(t ^ s), 5);
    data[0] = static_cast<Byte>(s ^ data[2]);
    return;
  }
  if (h2 && h3 && h4) {
    data[2] = D(2);
    const Byte s = static_cast<Byte>(D(3) ^ D(2));  // d0⊕d1
    const Byte t = static_cast<Byte>(D(4) ^ g.mul(4, D(2)));  // d0⊕2 d1
    // d0 ⊕ 2 d1 = t; d0 ⊕ d1 = s => 2 d1 ⊕ d1 = t⊕s => 3 d1 = t⊕s
    data[1] = g.div(static_cast<Byte>(t ^ s), 3);
    data[0] = static_cast<Byte>(s ^ data[1]);
    return;
  }
  fail("unsupported shard combination");
}

Bytes seal_segment(View object_key, const ObjectId& id, std::uint32_t index, bool final_seg, View plain) {
  Bytes info;
  info.insert(info.end(), reinterpret_cast<const Byte*>("sealed-file-seg-v1"),
              reinterpret_cast<const Byte*>("sealed-file-seg-v1") + 18);
  info.insert(info.end(), id.begin(), id.end());
  put_u32(info, index);
  info.push_back(final_seg ? 1 : 0);
  auto material = derive(object_key, info, 32 + 12);
  View key{material.data(), 32};
  View nonce{material.data() + 32, 12};
  Bytes aad = info;
  auto sealed = crypto::seal(key, nonce, aad, plain);
  Bytes out;
  put_u32(out, static_cast<std::uint32_t>(plain.size()));
  out.push_back(final_seg ? 1 : 0);
  out.insert(out.end(), sealed.ciphertext.begin(), sealed.ciphertext.end());
  out.insert(out.end(), sealed.tag.begin(), sealed.tag.end());
  return out;
}

Bytes open_segment(View object_key, const ObjectId& id, std::uint32_t index, View wire) {
  need(wire.size() >= 4 + 1 + 16, "segment short");
  auto plain_len = get_u32(wire, 0);
  bool final_seg = wire[4] != 0;
  need(wire.size() == 5 + plain_len + 16, "segment length");
  View ct{wire.data() + 5, plain_len};
  View tag{wire.data() + 5 + plain_len, 16};
  Bytes info;
  info.insert(info.end(), reinterpret_cast<const Byte*>("sealed-file-seg-v1"),
              reinterpret_cast<const Byte*>("sealed-file-seg-v1") + 18);
  info.insert(info.end(), id.begin(), id.end());
  put_u32(info, index);
  info.push_back(final_seg ? 1 : 0);
  auto material = derive(object_key, info, 32 + 12);
  auto plain = crypto::open(View{material.data(), 32}, View{material.data() + 32, 12}, info, ct, tag);
  return Bytes(plain.view().begin(), plain.view().end());
}

Bytes seal_shard(View object_key, const ObjectId& id, int index, View shard_plain) {
  Bytes info;
  info.insert(info.end(), reinterpret_cast<const Byte*>("sealed-file-shard-v1"),
              reinterpret_cast<const Byte*>("sealed-file-shard-v1") + 20);
  info.insert(info.end(), id.begin(), id.end());
  info.push_back(static_cast<Byte>(index));
  put_u64(info, shard_plain.size());
  auto material = derive(object_key, info, 32 + 12);
  auto sealed = crypto::seal(View{material.data(), 32}, View{material.data() + 32, 12}, info, shard_plain);
  Bytes out;
  put_u64(out, shard_plain.size());
  out.insert(out.end(), sealed.ciphertext.begin(), sealed.ciphertext.end());
  out.insert(out.end(), sealed.tag.begin(), sealed.tag.end());
  return out;
}

Bytes open_shard(View object_key, const ObjectId& id, int index, View wire) {
  need(wire.size() >= 8 + 16, "shard short");
  auto len = get_u64(wire, 0);
  need(wire.size() == 8 + len + 16, "shard length");
  View ct{wire.data() + 8, static_cast<std::size_t>(len)};
  View tag{wire.data() + 8 + static_cast<std::size_t>(len), 16};
  Bytes info;
  info.insert(info.end(), reinterpret_cast<const Byte*>("sealed-file-shard-v1"),
              reinterpret_cast<const Byte*>("sealed-file-shard-v1") + 20);
  info.insert(info.end(), id.begin(), id.end());
  info.push_back(static_cast<Byte>(index));
  put_u64(info, len);
  auto material = derive(object_key, info, 32 + 12);
  auto plain = crypto::open(View{material.data(), 32}, View{material.data() + 32, 12}, info, ct, tag);
  return Bytes(plain.view().begin(), plain.view().end());
}

void write_manifest(const std::filesystem::path& path, const Manifest& m) {
  Bytes out;
  out.insert(out.end(), m.id.begin(), m.id.end());
  put_u64(out, m.plaintext_size);
  put_u32(out, m.segment_count);
  out.insert(out.end(), m.plaintext_digest.begin(), m.plaintext_digest.end());
  out.insert(out.end(), m.ciphertext_digest.begin(), m.ciphertext_digest.end());
  put_u64(out, m.ciphertext_size);
  write_atomic(path, out);
}

Manifest read_manifest(const std::filesystem::path& path) {
  auto blob = read_all(path);
  need(blob.size() == 16 + 8 + 4 + 32 + 32 + 8, "manifest size");
  Manifest m{};
  std::copy_n(blob.begin(), 16, m.id.begin());
  m.plaintext_size = get_u64(blob, 16);
  m.segment_count = get_u32(blob, 24);
  std::copy_n(blob.begin() + 28, 32, m.plaintext_digest.begin());
  std::copy_n(blob.begin() + 60, 32, m.ciphertext_digest.begin());
  m.ciphertext_size = get_u64(blob, 92);
  return m;
}

}  // namespace

ObjectKey fresh_object_key() {
  auto s = crypto::random_secret(32);
  ObjectKey k{};
  std::copy_n(s.view().begin(), 32, k.begin());
  return k;
}

ObjectId fresh_object_id() {
  auto s = crypto::random_secret(16);
  ObjectId id{};
  std::copy_n(s.view().begin(), 16, id.begin());
  return id;
}

Manifest seal_object(const std::filesystem::path& object_dir, ObjectId id, View key,
                     const std::filesystem::path& source) {
  need(key.size() == 32, "object key");
  std::filesystem::create_directories(object_dir);
  need(!std::filesystem::exists(object_dir / "ready"), "already sealed");
  std::ifstream in(source, std::ios::binary);
  need(static_cast<bool>(in), "source");
  in.seekg(0, std::ios::end);
  auto plain_size = static_cast<std::uint64_t>(in.tellg());
  in.seekg(0, std::ios::beg);

  EVP_MD_CTX* pctx = EVP_MD_CTX_new();
  need(pctx && EVP_DigestInit_ex(pctx, EVP_sha256(), nullptr) == 1, "plain hash");
  EVP_MD_CTX* cctx = EVP_MD_CTX_new();
  need(cctx && EVP_DigestInit_ex(cctx, EVP_sha256(), nullptr) == 1, "cipher hash");

  std::uint32_t index = 0;
  std::uint64_t remaining = plain_size;
  std::ofstream ct_out(object_dir / "object.ct", std::ios::binary | std::ios::trunc);
  need(static_cast<bool>(ct_out), "ct out");
  while (remaining > 0 || (plain_size == 0 && index == 0)) {
    const auto take = static_cast<std::uint32_t>(std::min<std::uint64_t>(segment_plaintext, remaining));
    Bytes plain(take);
    if (take) {
      in.read(reinterpret_cast<char*>(plain.data()), take);
      need(static_cast<bool>(in), "source read");
      need(EVP_DigestUpdate(pctx, plain.data(), plain.size()) == 1, "plain update");
    }
    const bool final_seg = (remaining <= segment_plaintext);
    auto wire = seal_segment(key, id, index, final_seg, plain);
    need(EVP_DigestUpdate(cctx, wire.data(), wire.size()) == 1, "ct update");
    ct_out.write(reinterpret_cast<const char*>(wire.data()),
                 static_cast<std::streamsize>(wire.size()));
    need(static_cast<bool>(ct_out), "ct write");
    remaining -= take;
    ++index;
    if (plain_size == 0) {
      break;
    }
  }
  ct_out.close();
  need(static_cast<bool>(ct_out), "ct close");

  Manifest m{};
  m.id = id;
  m.plaintext_size = plain_size;
  m.segment_count = index;
  need(EVP_DigestFinal_ex(pctx, m.plaintext_digest.data(), nullptr) == 1, "plain final");
  need(EVP_DigestFinal_ex(cctx, m.ciphertext_digest.data(), nullptr) == 1, "ct final");
  EVP_MD_CTX_free(pctx);
  EVP_MD_CTX_free(cctx);
  m.ciphertext_size = std::filesystem::file_size(object_dir / "object.ct");
  write_manifest(object_dir / "manifest", m);
  write_atomic(object_dir / "ready", View{});
  return m;
}

Manifest open_object(const std::filesystem::path& object_dir, View key,
                     const std::filesystem::path& dest) {
  need(std::filesystem::exists(object_dir / "ready"), "not ready");
  auto m = read_manifest(object_dir / "manifest");
  auto ct = read_all(object_dir / "object.ct");
  need(ct.size() == m.ciphertext_size, "ct size");
  need(crypto::sha256(ct) == m.ciphertext_digest, "ct digest");

  std::ofstream out(dest, std::ios::binary | std::ios::trunc);
  need(static_cast<bool>(out), "dest");
  EVP_MD_CTX* pctx = EVP_MD_CTX_new();
  need(pctx && EVP_DigestInit_ex(pctx, EVP_sha256(), nullptr) == 1, "hash");
  std::size_t at = 0;
  for (std::uint32_t i = 0; i < m.segment_count; ++i) {
    need(at + 5 <= ct.size(), "truncated segment header");
    auto plain_len = get_u32(ct, at);
    need(at + 5 + plain_len + 16 <= ct.size(), "truncated segment");
    View wire{ct.data() + at, 5 + plain_len + 16};
    auto plain = open_segment(key, m.id, i, wire);
    need(plain.size() == plain_len, "plain len");
    const bool final_seg = ct[at + 4] != 0;
    need(final_seg == (i + 1 == m.segment_count), "final flag");
    if (!plain.empty()) {
      out.write(reinterpret_cast<const char*>(plain.data()),
                static_cast<std::streamsize>(plain.size()));
      need(EVP_DigestUpdate(pctx, plain.data(), plain.size()) == 1, "update");
    }
    at += wire.size();
  }
  need(at == ct.size(), "trailing ciphertext");
  out.close();
  need(static_cast<bool>(out), "dest close");
  Digest got{};
  need(EVP_DigestFinal_ex(pctx, got.data(), nullptr) == 1, "final");
  EVP_MD_CTX_free(pctx);
  need(got == m.plaintext_digest, "plaintext digest");
  need(std::filesystem::file_size(dest) == m.plaintext_size, "plaintext size");
  return m;
}

Amplification shard_object(const std::filesystem::path& object_dir, View key,
                           const std::filesystem::path& shard_dir) {
  need(std::filesystem::exists(object_dir / "ready"), "not ready");
  auto m = read_manifest(object_dir / "manifest");
  auto ct = read_all(object_dir / "object.ct");
  need(crypto::sha256(ct) == m.ciphertext_digest, "ct digest");
  std::filesystem::create_directories(shard_dir);

  // Pad ciphertext to multiple of 3 for systematic data shards.
  Bytes padded = ct;
  const auto pad = (3 - (padded.size() % 3)) % 3;
  padded.insert(padded.end(), pad, 0);
  const auto shard_len = padded.size() / 3;
  std::array<Bytes, 5> shards;
  for (auto& s : shards) {
    s.assign(shard_len, 0);
  }
  for (std::size_t i = 0; i < shard_len; ++i) {
    std::array<Byte, 3> data{padded[i], padded[shard_len + i], padded[2 * shard_len + i]};
    std::array<Byte, 5> coded{};
    rs_encode_block(data, coded);
    for (int s = 0; s < 5; ++s) {
      shards[s][i] = coded[s];
    }
  }

  Amplification amp{};
  amp.plaintext_bytes = m.plaintext_size;
  amp.ciphertext_bytes = m.ciphertext_size;
  for (int s = 0; s < 5; ++s) {
    // Prefix pad length so repair can trim.
    Bytes body;
    put_u64(body, ct.size());
    body.push_back(static_cast<Byte>(pad));
    body.insert(body.end(), shards[s].begin(), shards[s].end());
    auto sealed = seal_shard(key, m.id, s, body);
    write_atomic(shard_dir / ("shard." + std::to_string(s)), sealed);
    amp.shard_bytes += sealed.size();
  }
  write_manifest(shard_dir / "manifest", m);
  write_atomic(shard_dir / "ready", View{});
  return amp;
}

Manifest repair_and_open(const std::filesystem::path& shard_dir, View key, ObjectId id,
                         std::span<const int, shard_need> which,
                         const std::filesystem::path& dest) {
  need(std::filesystem::exists(shard_dir / "ready"), "shards not ready");
  auto m = read_manifest(shard_dir / "manifest");
  need(m.id == id, "object id");
  std::array<Bytes, 5> opened{};
  std::array<bool, 5> have{};
  std::uint64_t ct_size = 0;
  Byte pad = 0;
  for (int idx : which) {
    need(idx >= 0 && idx < 5 && !have[idx], "shard index");
    auto wire = read_all(shard_dir / ("shard." + std::to_string(idx)));
    auto body = open_shard(key, id, idx, wire);
    need(body.size() >= 9, "shard body");
    ct_size = get_u64(body, 0);
    pad = body[8];
    opened[idx].assign(body.begin() + 9, body.end());
    have[idx] = true;
  }
  const auto shard_len = opened[*which.begin()].size();
  for (int idx : which) {
    need(opened[idx].size() == shard_len, "shard len mismatch");
  }
  Bytes padded(shard_len * 3);
  for (std::size_t i = 0; i < shard_len; ++i) {
    std::array<std::optional<Byte>, 5> present{};
    for (int idx : which) {
      present[idx] = opened[idx][i];
    }
    std::array<Byte, 3> data{};
    rs_decode_block(present, data);
    padded[i] = data[0];
    padded[shard_len + i] = data[1];
    padded[2 * shard_len + i] = data[2];
  }
  need(padded.size() >= ct_size + pad && pad < 3, "pad");
  Bytes ct(padded.begin(), padded.begin() + static_cast<std::ptrdiff_t>(ct_size));
  need(crypto::sha256(ct) == m.ciphertext_digest, "repaired ct digest");

  auto tmp = dest;
  tmp += ".object-tmp";
  std::filesystem::create_directories(tmp);
  write_atomic(tmp / "object.ct", ct);
  write_manifest(tmp / "manifest", m);
  write_atomic(tmp / "ready", View{});
  auto opened_m = open_object(tmp, key, dest);
  std::filesystem::remove_all(tmp);
  return opened_m;
}

}  // namespace sealed::files
