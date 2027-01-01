#include "sealed/streaming_files.hpp"
#include "sealed/codec.hpp"
#include "sealed/shard_layout.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <memory>
#include <string>
#include <vector>

#if defined(__APPLE__)
#include <TargetConditionals.h>
#if TARGET_OS_OSX
#include "macos_helper_spawn.hpp"
#endif
#endif

#if defined(__unix__) || defined(__APPLE__)
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#elif defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace sealed::streaming_files {
namespace {

static_assert(kShardNeed == 3 && kShardTotal == 5 && kMaxPlaintextBytes == SEALED_RS_MAX_PLAINTEXT);
static_assert(kTinkHeaderBytes == 40 && kTinkTagBytes == 16 && kTinkCiphertextSegmentBytes == 1048576U);
constexpr std::uint32_t kMinStripeChunkBytes = SEALED_RS_MIN_CHUNK;
constexpr std::uint32_t kMaxStripeChunkBytes = SEALED_RS_MAX_CHUNK;
constexpr std::size_t kHashIoBufferBytes = 256U * 1024U;
constexpr std::uint8_t kManifestMagic[4] = {'S', 'L', 'F', 'M'};
constexpr std::uint8_t kManifestVersion = 1;
constexpr std::uint8_t kCheckpointMagic[4] = {'S', 'L', 'C', 'P'};
constexpr std::uint8_t kCheckpointVersion = 2;
constexpr std::uint8_t kDownloadCkptMagic[4] = {'S', 'L', 'D', 'C'};
constexpr std::uint8_t kDownloadCkptVersion = 1;
constexpr std::uint8_t kHelperReportMagic[4] = {'S', 'T', 'N', 'R'};
constexpr std::uint8_t kHelperReportVersion = 1;

[[noreturn]] void fail(const std::string& msg) { throw Error(msg); }

void need(bool cond, const std::string& msg) {
  if (!cond) fail(msg);
}

void put_u32(Bytes& out, std::uint32_t v) { codec::append_u32(out, v); }
void put_u64(Bytes& out, std::uint64_t v) { codec::append_u64(out, v); }
std::uint32_t get_u32(View in, std::size_t off) { return codec::peek_u32(in, off); }
std::uint64_t get_u64(View in, std::size_t off) { return codec::peek_u64(in, off); }

std::string random_hex(std::size_t bytes) {
  auto sec = crypto::random_secret(bytes);
  return codec::hex_encode(sec.view());
}

struct MdCtxDeleter {
  void operator()(EVP_MD_CTX* p) const { EVP_MD_CTX_free(p); }
};
using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, MdCtxDeleter>;

struct CipherCtxDeleter {
  void operator()(EVP_CIPHER_CTX* p) const { EVP_CIPHER_CTX_free(p); }
};
using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, CipherCtxDeleter>;

struct PkeyCtxDeleter {
  void operator()(EVP_PKEY_CTX* p) const { EVP_PKEY_CTX_free(p); }
};
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, PkeyCtxDeleter>;

MdCtxPtr make_sha256() {
  MdCtxPtr ctx(EVP_MD_CTX_new());
  need(ctx && EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) == 1, "sha256 init failed");
  return ctx;
}

void sha256_update(EVP_MD_CTX* ctx, const void* data, std::size_t len) {
  if (len == 0) return;
  need(EVP_DigestUpdate(ctx, data, len) == 1, "sha256 update failed");
}

Digest sha256_final(EVP_MD_CTX* ctx) {
  Digest d{};
  unsigned int out_len = 0;
  need(EVP_DigestFinal_ex(ctx, d.data(), &out_len) == 1 && out_len == d.size(),
       "sha256 final failed");
  return d;
}

crypto::Secret hkdf_sha256(View ikm, View salt, View info, std::size_t out_len) {
  PkeyCtxPtr pctx(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr));
  need(pctx != nullptr, "hkdf-sha256 ctx alloc failed");
  need(EVP_PKEY_derive_init(pctx.get()) == 1, "hkdf-sha256 init failed");
  need(EVP_PKEY_CTX_set_hkdf_md(pctx.get(), EVP_sha256()) == 1, "hkdf-sha256 md failed");
  need(EVP_PKEY_CTX_set1_hkdf_salt(pctx.get(), salt.data(), static_cast<int>(salt.size())) == 1,
       "hkdf-sha256 salt failed");
  need(EVP_PKEY_CTX_set1_hkdf_key(pctx.get(), ikm.data(), static_cast<int>(ikm.size())) == 1,
       "hkdf-sha256 key failed");
  if (!info.empty()) {
    need(EVP_PKEY_CTX_add1_hkdf_info(pctx.get(), info.data(), static_cast<int>(info.size())) == 1,
         "hkdf-sha256 info failed");
  }
  crypto::Secret sec(out_len);
  std::size_t derived = out_len;
  const int ok = EVP_PKEY_derive(pctx.get(), sec.writable().data(), &derived);
  need(ok == 1 && derived == out_len, "hkdf-sha256 derive failed");
  return sec;
}

void refuse_symlink_if_exists(const std::filesystem::path& p) {
  std::error_code ec;
  auto st = std::filesystem::symlink_status(p, ec);
  if (!ec && std::filesystem::is_symlink(st)) {
    fail("symlink refused: " + p.string());
  }
}

void sync_parent_dir(const std::filesystem::path& path) {
#if defined(__unix__) || defined(__APPLE__)
  auto parent = path.has_parent_path() ? path.parent_path() : std::filesystem::path(".");
  if (parent.empty()) parent = ".";
  int dfd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY);
  if (dfd >= 0) {
    (void)::fsync(dfd);
    ::close(dfd);
  }
#else
  (void)path;
#endif
}

struct ScopedFile {
#if defined(__unix__) || defined(__APPLE__)
  int fd = -1;
  ~ScopedFile() { close_quiet(); }
  ScopedFile() = default;
  ScopedFile(const ScopedFile&) = delete;
  ScopedFile& operator=(const ScopedFile&) = delete;
  ScopedFile(ScopedFile&& o) noexcept : fd(o.fd) { o.fd = -1; }
  ScopedFile& operator=(ScopedFile&& o) noexcept {
    if (this != &o) {
      close_quiet();
      fd = o.fd;
      o.fd = -1;
    }
    return *this;
  }
  void close_quiet() {
    if (fd >= 0) {
      ::close(fd);
      fd = -1;
    }
  }
  void sync_and_close() {
    need(fd >= 0, "file not open");
    need(::fsync(fd) == 0, "fsync failed");
    need(::close(fd) == 0, "close failed");
    fd = -1;
  }
  std::size_t read_some(Byte* dst, std::size_t cap) {
    std::size_t total = 0;
    while (total < cap) {
      ssize_t n = ::read(fd, dst + total, cap - total);
      if (n < 0) {
        if (errno == EINTR) continue;
        fail("file read failed");
      }
      if (n == 0) break;
      total += static_cast<std::size_t>(n);
    }
    return total;
  }
  void write_all(const Byte* src, std::size_t len) {
    std::size_t sent = 0;
    while (sent < len) {
      ssize_t n = ::write(fd, src + sent, len - sent);
      if (n < 0) {
        if (errno == EINTR) continue;
        fail("file write failed");
      }
      sent += static_cast<std::size_t>(n);
    }
  }
#else
  std::fstream stream;
  void close_quiet() {
    if (stream.is_open()) stream.close();
  }
  void sync_and_close() {
    stream.flush();
    need(static_cast<bool>(stream), "stream flush failed");
    stream.close();
    need(!stream.fail(), "stream close failed");
  }
  std::size_t read_some(Byte* dst, std::size_t cap) {
    stream.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(cap));
    auto got = static_cast<std::size_t>(stream.gcount());
    need(!stream.bad(), "stream read failed");
    return got;
  }
  void write_all(const Byte* src, std::size_t len) {
    stream.write(reinterpret_cast<const char*>(src), static_cast<std::streamsize>(len));
    need(static_cast<bool>(stream), "stream write failed");
  }
#endif
};

ScopedFile open_regular_readonly(const std::filesystem::path& path, std::uint64_t& out_size) {
  refuse_symlink_if_exists(path);
  ScopedFile f;
#if defined(__unix__) || defined(__APPLE__)
  int flags = O_RDONLY;
#ifdef O_NOFOLLOW
  flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
  flags |= O_CLOEXEC;
#endif
  f.fd = ::open(path.c_str(), flags);
  need(f.fd >= 0, "cannot open input file: " + path.string());
  struct stat st {};
  need(::fstat(f.fd, &st) == 0 && S_ISREG(st.st_mode), "input is not a regular file");
  out_size = static_cast<std::uint64_t>(st.st_size);
#else
  need(std::filesystem::is_regular_file(path), "input is not a regular file");
  out_size = std::filesystem::file_size(path);
  f.stream.open(path, std::ios::in | std::ios::binary);
  need(f.stream.is_open(), "cannot open input file: " + path.string());
#endif
  return f;
}

ScopedFile open_exclusive_write(const std::filesystem::path& path) {
  refuse_symlink_if_exists(path);
  ScopedFile f;
#if defined(__unix__) || defined(__APPLE__)
  int flags = O_WRONLY | O_CREAT | O_EXCL;
#ifdef O_NOFOLLOW
  flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
  flags |= O_CLOEXEC;
#endif
  f.fd = ::open(path.c_str(), flags, 0600);
  need(f.fd >= 0, "cannot create exclusive output file: " + path.string());
#else
  need(!std::filesystem::exists(path), "output file already exists: " + path.string());
  f.stream.open(path, std::ios::out | std::ios::binary | std::ios::trunc);
  need(f.stream.is_open(), "cannot create output file: " + path.string());
#endif
  return f;
}

void write_atomic_bytes(const std::filesystem::path& dest, View data) {
  refuse_symlink_if_exists(dest);
  auto parent = dest.has_parent_path() ? dest.parent_path() : std::filesystem::path(".");
  if (!parent.empty()) {
    std::filesystem::create_directories(parent);
  }
  auto tmp = parent / (".tmp-" + dest.filename().string() + "-" + random_hex(8));
  try {
    auto f = open_exclusive_write(tmp);
    if (!data.empty()) {
      f.write_all(data.data(), data.size());
    }
    f.sync_and_close();
    std::filesystem::rename(tmp, dest);
    sync_parent_dir(dest);
  } catch (...) {
    std::error_code ec;
    std::filesystem::remove(tmp, ec);
    throw;
  }
}

Bytes read_bounded_file(const std::filesystem::path& path, std::size_t max_bytes) {
  std::uint64_t sz = 0;
  auto f = open_regular_readonly(path, sz);
  need(sz <= max_bytes, "metadata file exceeds bound");
  Bytes out(static_cast<std::size_t>(sz));
  if (sz > 0) {
    auto got = f.read_some(out.data(), out.size());
    need(got == out.size(), "short read on metadata file");
  }
  return out;
}

// Precomputed GF(2^8) multiplication & inverse tables (primitive polynomial 0x11d).
struct Gf256 {
  std::array<std::array<Byte, 256>, 256> mul{};
  std::array<Byte, 256> inv{};

  Gf256() {
    auto gf_mul_slow = [](Byte a, Byte b) -> Byte {
      Byte p = 0;
      for (int i = 0; i < 8; ++i) {
        if (b & 1U) p ^= a;
        const bool hi = (a & 0x80U) != 0;
        a = static_cast<Byte>(a << 1U);
        if (hi) a ^= 0x1dU;
        b >>= 1U;
      }
      return p;
    };
    for (int a = 0; a < 256; ++a) {
      for (int b = 0; b < 256; ++b) {
        mul[static_cast<std::size_t>(a)][static_cast<std::size_t>(b)] =
            gf_mul_slow(static_cast<Byte>(a), static_cast<Byte>(b));
      }
    }
    inv[0] = 0;
    for (int a = 1; a < 256; ++a) {
      for (int b = 1; b < 256; ++b) {
        if (mul[static_cast<std::size_t>(a)][static_cast<std::size_t>(b)] == 1) {
          inv[static_cast<std::size_t>(a)] = static_cast<Byte>(b);
          break;
        }
      }
    }
  }
};

const Gf256& gf256() {
  static const Gf256 tables;
  return tables;
}

// Generator matrix rows for 3-of-5 systematic Reed-Solomon over GF(2^8):
//   shard 0 = [1, 0, 0]
//   shard 1 = [0, 1, 0]
//   shard 2 = [0, 0, 1]
//   shard 3 = [1, 1, 1]
//   shard 4 = [1, 2, 4]
constexpr std::array<std::array<Byte, 3>, 5> kRsGenerator = {{
    {1, 0, 0},
    {0, 1, 0},
    {0, 0, 1},
    {1, 1, 1},
    {1, 2, 4},
}};

// Inverts the 3x3 submatrix selected by `which` over GF(2^8).
std::array<std::array<Byte, 3>, 3> invert_rs_submatrix(std::span<const int, kShardNeed> which) {
  const auto& g = gf256();
  std::array<std::array<Byte, 6>, 3> aug{};
  for (int r = 0; r < 3; ++r) {
    need(which[static_cast<std::size_t>(r)] >= 0 && which[static_cast<std::size_t>(r)] < kShardTotal,
         "shard index out of range");
    for (int c = 0; c < r; ++c) {
      need(which[static_cast<std::size_t>(c)] != which[static_cast<std::size_t>(r)],
           "duplicate shard index");
    }
    const auto& row = kRsGenerator[static_cast<std::size_t>(which[static_cast<std::size_t>(r)])];
    aug[static_cast<std::size_t>(r)][0] = row[0];
    aug[static_cast<std::size_t>(r)][1] = row[1];
    aug[static_cast<std::size_t>(r)][2] = row[2];
    aug[static_cast<std::size_t>(r)][3] = (r == 0) ? 1 : 0;
    aug[static_cast<std::size_t>(r)][4] = (r == 1) ? 1 : 0;
    aug[static_cast<std::size_t>(r)][5] = (r == 2) ? 1 : 0;
  }
  for (int col = 0; col < 3; ++col) {
    int pivot = -1;
    for (int r = col; r < 3; ++r) {
      if (aug[static_cast<std::size_t>(r)][static_cast<std::size_t>(col)] != 0) {
        pivot = r;
        break;
      }
    }
    need(pivot >= 0, "singular RS matrix");
    if (pivot != col) {
      std::swap(aug[static_cast<std::size_t>(pivot)], aug[static_cast<std::size_t>(col)]);
    }
    const Byte inv_p = g.inv[aug[static_cast<std::size_t>(col)][static_cast<std::size_t>(col)]];
    need(inv_p != 0, "zero pivot inverse");
    for (int c = 0; c < 6; ++c) {
      aug[static_cast<std::size_t>(col)][static_cast<std::size_t>(c)] =
          g.mul[inv_p][aug[static_cast<std::size_t>(col)][static_cast<std::size_t>(c)]];
    }
    for (int r = 0; r < 3; ++r) {
      if (r == col) continue;
      const Byte factor = aug[static_cast<std::size_t>(r)][static_cast<std::size_t>(col)];
      if (factor == 0) continue;
      for (int c = 0; c < 6; ++c) {
        aug[static_cast<std::size_t>(r)][static_cast<std::size_t>(c)] ^=
            g.mul[factor][aug[static_cast<std::size_t>(col)][static_cast<std::size_t>(c)]];
      }
    }
  }
  std::array<std::array<Byte, 3>, 3> out{};
  for (int r = 0; r < 3; ++r) {
    out[static_cast<std::size_t>(r)][0] = aug[static_cast<std::size_t>(r)][3];
    out[static_cast<std::size_t>(r)][1] = aug[static_cast<std::size_t>(r)][4];
    out[static_cast<std::size_t>(r)][2] = aug[static_cast<std::size_t>(r)][5];
  }
  return out;
}

void rs_linear_combine(Byte* dst, std::size_t len, const Byte* s0, const Byte* s1, const Byte* s2,
                       Byte c0, Byte c1, Byte c2) {
  const auto& g = gf256();
  const auto& m0 = g.mul[c0];
  const auto& m1 = g.mul[c1];
  const auto& m2 = g.mul[c2];
  if (c0 == 1 && c1 == 0 && c2 == 0) {
    std::memcpy(dst, s0, len);
    return;
  }
  if (c0 == 0 && c1 == 1 && c2 == 0) {
    std::memcpy(dst, s1, len);
    return;
  }
  if (c0 == 0 && c1 == 0 && c2 == 1) {
    std::memcpy(dst, s2, len);
    return;
  }
  for (std::size_t i = 0; i < len; ++i) {
    dst[i] = static_cast<Byte>(m0[s0[i]] ^ m1[s1[i]] ^ m2[s2[i]]);
  }
}

void validate_options(const StreamOptions& options) {
  need(options.stripe_chunk_bytes >= kMinStripeChunkBytes &&
           options.stripe_chunk_bytes <= kMaxStripeChunkBytes,
       "stripe_chunk_bytes out of bounds");
  if (options.backend == StreamBackend::TinkHelperProcess) {
#if defined(__APPLE__) && !TARGET_OS_OSX
    fail("TinkHelperProcess is unavailable on this Apple platform");
#endif
    need(!options.tink_helper_path.empty(), "tink_helper_path required for TinkHelperProcess");
  }
}

void build_tink_nonce(const Byte* nonce_prefix, std::uint32_t segment_number, bool is_last,
                      std::array<Byte, 12>& out_iv) {
  std::memcpy(out_iv.data(), nonce_prefix, kTinkNoncePrefixBytes);
  out_iv[7] = static_cast<Byte>((segment_number >> 24) & 0xffU);
  out_iv[8] = static_cast<Byte>((segment_number >> 16) & 0xffU);
  out_iv[9] = static_cast<Byte>((segment_number >> 8) & 0xffU);
  out_iv[10] = static_cast<Byte>(segment_number & 0xffU);
  out_iv[11] = is_last ? 1U : 0U;
}

void tink_encrypt_openssl(const std::filesystem::path& in_plain,
                          const std::filesystem::path& out_ct, View object_key,
                          View associated_data, Digest* out_plain_sha256,
                          Digest* out_ct_sha256, std::uint64_t* out_plain_size,
                          std::uint64_t* out_ct_size) {
  need(object_key.size() == 32, "object_key must be 32 bytes");
  std::uint64_t plain_size = 0;
  auto in_file = open_regular_readonly(in_plain, plain_size);
  need(plain_size <= kMaxPlaintextBytes, "plaintext exceeds 4 GiB ceiling");

  auto out_file = open_exclusive_write(out_ct);
  bool success = false;
  struct Cleanup {
    const std::filesystem::path& p;
    ScopedFile& f;
    bool& ok;
    ~Cleanup() {
      if (!ok) {
        f.close_quiet();
        std::error_code ec;
        std::filesystem::remove(p, ec);
      }
    }
  } cleanup{out_ct, out_file, success};

  std::array<Byte, kTinkHeaderBytes> header{};
  header[0] = static_cast<Byte>(kTinkHeaderBytes);
  need(RAND_bytes(header.data() + 1, kTinkSaltBytes + kTinkNoncePrefixBytes) == 1,
       "random header generation failed");
  View salt(header.data() + 1, kTinkSaltBytes);
  const Byte* nonce_prefix = header.data() + 1 + kTinkSaltBytes;

  auto derived = hkdf_sha256(object_key, salt, associated_data, 32);

  CipherCtxPtr cctx(EVP_CIPHER_CTX_new());
  need(cctx != nullptr, "cipher ctx alloc failed");
  need(EVP_EncryptInit_ex(cctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1,
       "aes-256-gcm init failed");
  need(EVP_CIPHER_CTX_ctrl(cctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1,
       "gcm ivlen failed");
  need(EVP_EncryptInit_ex(cctx.get(), nullptr, nullptr, derived.view().data(), nullptr) == 1,
       "gcm key failed");

  MdCtxPtr p_hash = out_plain_sha256 ? make_sha256() : nullptr;
  MdCtxPtr c_hash = out_ct_sha256 ? make_sha256() : nullptr;

  out_file.write_all(header.data(), header.size());
  if (c_hash) sha256_update(c_hash.get(), header.data(), header.size());
  std::uint64_t ct_written = header.size();

  Bytes plain_buf(kTinkPlaintextSegmentBytes);
  Bytes ct_buf(kTinkPlaintextSegmentBytes + kTinkTagBytes);

  std::uint64_t remaining = plain_size;
  std::uint32_t seg = 0;
  while (true) {
    const std::size_t cap =
        (seg == 0) ? kTinkFirstPlaintextSegmentBytes : kTinkPlaintextSegmentBytes;
    const std::size_t take = static_cast<std::size_t>(std::min<std::uint64_t>(cap, remaining));
    if (take > 0) {
      const std::size_t got = in_file.read_some(plain_buf.data(), take);
      need(got == take, "unexpected short read from source file");
      if (p_hash) sha256_update(p_hash.get(), plain_buf.data(), take);
    }
    remaining -= take;
    const bool is_last = (remaining == 0);

    std::array<Byte, 12> iv{};
    build_tink_nonce(nonce_prefix, seg, is_last, iv);
    need(EVP_EncryptInit_ex(cctx.get(), nullptr, nullptr, nullptr, iv.data()) == 1,
         "gcm segment iv failed");

    int outl = 0;
    if (take > 0) {
      need(EVP_EncryptUpdate(cctx.get(), ct_buf.data(), &outl, plain_buf.data(),
                             static_cast<int>(take)) == 1 &&
               outl == static_cast<int>(take),
           "gcm encrypt update failed");
    }
    int finl = 0;
    need(EVP_EncryptFinal_ex(cctx.get(), ct_buf.data() + outl, &finl) == 1 && finl == 0,
         "gcm encrypt final failed");
    need(EVP_CIPHER_CTX_ctrl(cctx.get(), EVP_CTRL_GCM_GET_TAG, kTinkTagBytes,
                             ct_buf.data() + take) == 1,
         "gcm get tag failed");

    const std::size_t seg_ct_len = take + kTinkTagBytes;
    out_file.write_all(ct_buf.data(), seg_ct_len);
    if (c_hash) sha256_update(c_hash.get(), ct_buf.data(), seg_ct_len);
    ct_written += seg_ct_len;

    if (is_last) break;
    need(seg < std::numeric_limits<std::uint32_t>::max(), "segment counter overflow");
    ++seg;
  }

  // Verify source did not grow unexpectedly.
  Byte probe = 0;
  need(in_file.read_some(&probe, 1) == 0, "source file grew during streaming encryption");

  out_file.sync_and_close();
  success = true;

  if (out_plain_sha256) *out_plain_sha256 = sha256_final(p_hash.get());
  if (out_ct_sha256) *out_ct_sha256 = sha256_final(c_hash.get());
  if (out_plain_size) *out_plain_size = plain_size;
  if (out_ct_size) *out_ct_size = ct_written;
}

void decrypt_segments(auto& in_file, auto& out_file, std::uint64_t ct_size, View object_key,
                      View associated_data, Digest* out_plain_sha256, Digest* out_ct_sha256,
                      std::uint64_t* out_plain_size) {
  MdCtxPtr p_hash = out_plain_sha256 ? make_sha256() : nullptr;
  MdCtxPtr c_hash = out_ct_sha256 ? make_sha256() : nullptr;

  std::array<Byte, kTinkHeaderBytes> header{};
  need(in_file.read_some(header.data(), header.size()) == header.size(), "header read failed");
  need(header[0] == kTinkHeaderBytes, "invalid Tink header size byte");
  if (c_hash) sha256_update(c_hash.get(), header.data(), header.size());

  View salt(header.data() + 1, kTinkSaltBytes);
  const Byte* nonce_prefix = header.data() + 1 + kTinkSaltBytes;
  auto derived = hkdf_sha256(object_key, salt, associated_data, 32);

  CipherCtxPtr cctx(EVP_CIPHER_CTX_new());
  need(cctx != nullptr, "cipher ctx alloc failed");
  need(EVP_DecryptInit_ex(cctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1,
       "aes-256-gcm decrypt init failed");
  need(EVP_CIPHER_CTX_ctrl(cctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1,
       "gcm ivlen failed");
  need(EVP_DecryptInit_ex(cctx.get(), nullptr, nullptr, derived.view().data(), nullptr) == 1,
       "gcm key failed");

  Bytes ct_buf(kTinkCiphertextSegmentBytes);
  crypto::Secret scratch(kTinkPlaintextSegmentBytes);
  auto plain_buf = scratch.writable();

  std::uint64_t ct_remaining = ct_size - kTinkHeaderBytes;
  std::uint64_t plain_total = 0;
  std::uint32_t seg = 0;

  while (true) {
    const std::size_t seg_ct_cap =
        (seg == 0) ? (kTinkCiphertextSegmentBytes - kTinkHeaderBytes) : kTinkCiphertextSegmentBytes;
    need(ct_remaining >= kTinkTagBytes, "truncated ciphertext segment");
    const bool is_last = (ct_remaining <= seg_ct_cap);
    const std::size_t seg_ct_len =
        is_last ? static_cast<std::size_t>(ct_remaining) : seg_ct_cap;
    const std::size_t seg_plain_len = seg_ct_len - kTinkTagBytes;
    // Non-first segments cannot be empty in valid Tink AES256_GCM_HKDF_1MB streams.
    if (seg > 0) {
      need(seg_plain_len > 0, "invalid empty trailing segment");
    }
    plain_total += seg_plain_len;
    need(plain_total <= kMaxPlaintextBytes, "decrypted plaintext exceeds 4 GiB ceiling");

    need(in_file.read_some(ct_buf.data(), seg_ct_len) == seg_ct_len, "short ciphertext read");
    if (c_hash) sha256_update(c_hash.get(), ct_buf.data(), seg_ct_len);

    std::array<Byte, 12> iv{};
    build_tink_nonce(nonce_prefix, seg, is_last, iv);
    need(EVP_DecryptInit_ex(cctx.get(), nullptr, nullptr, nullptr, iv.data()) == 1,
         "gcm decrypt segment iv failed");

    int outl = 0;
    if (seg_plain_len > 0) {
      need(EVP_DecryptUpdate(cctx.get(), plain_buf.data(), &outl, ct_buf.data(),
                             static_cast<int>(seg_plain_len)) == 1 &&
               outl == static_cast<int>(seg_plain_len),
           "gcm decrypt update failed");
    }
    need(EVP_CIPHER_CTX_ctrl(cctx.get(), EVP_CTRL_GCM_SET_TAG, kTinkTagBytes,
                             ct_buf.data() + seg_plain_len) == 1,
         "gcm set tag failed");
    int finl = 0;
    need(EVP_DecryptFinal_ex(cctx.get(), plain_buf.data() + outl, &finl) == 1 && finl == 0,
         "Tink AES-GCM-HKDF segment authentication failed");

    if (seg_plain_len > 0) {
      out_file.write_all(plain_buf.data(), seg_plain_len);
      if (p_hash) sha256_update(p_hash.get(), plain_buf.data(), seg_plain_len);
    }

    ct_remaining -= seg_ct_len;
    if (is_last) break;
    need(seg < std::numeric_limits<std::uint32_t>::max(), "segment counter overflow");
    ++seg;
  }

  need(ct_remaining == 0, "unconsumed trailing ciphertext bytes");
  Byte probe = 0;
  need(in_file.read_some(&probe, 1) == 0, "trailing unauthenticated bytes after final segment");

  out_file.sync_and_close();

  if (out_plain_sha256) *out_plain_sha256 = sha256_final(p_hash.get());
  if (out_ct_sha256) *out_ct_sha256 = sha256_final(c_hash.get());
  if (out_plain_size) *out_plain_size = plain_total;
}

void tink_decrypt_openssl(const std::filesystem::path& in_ct,
                          const std::filesystem::path& out_plain, View object_key,
                          View associated_data, Digest* out_plain_sha256,
                          Digest* out_ct_sha256, std::uint64_t* out_plain_size) {
  need(object_key.size() == 32, "object_key must be 32 bytes");
  std::uint64_t ct_size = 0;
  auto in_file = open_regular_readonly(in_ct, ct_size);
  need(ct_size >= kTinkHeaderBytes + kTinkTagBytes, "ciphertext truncated below Tink header+tag");

  auto out_file = open_exclusive_write(out_plain);
  bool success = false;
  struct Cleanup {
    const std::filesystem::path& p;
    ScopedFile& f;
    bool& ok;
    ~Cleanup() {
      if (!ok) {
        f.close_quiet();
        std::error_code ec;
        std::filesystem::remove(p, ec);
      }
    }
  } cleanup{out_plain, out_file, success};

  decrypt_segments(in_file, out_file, ct_size, object_key, associated_data,
                   out_plain_sha256, out_ct_sha256, out_plain_size);
  success = true;
}

struct HelperDigestReport {
  std::uint64_t plain_bytes = 0;
  Digest plain_sha256{};
  std::uint64_t ct_bytes = 0;
};

HelperDigestReport run_tink_helper_process(const std::filesystem::path& helper_path,
                                           const char* mode,
                                           const std::filesystem::path& in_path,
                                           const std::filesystem::path& out_path, View object_key,
                                           View associated_data) {
#if defined(__APPLE__) && !TARGET_OS_OSX
  fail("TinkHelperProcess is unavailable on this Apple platform");
#elif defined(__unix__) || defined(__APPLE__)
  need(object_key.size() == 32, "object_key must be 32 bytes");
  need(associated_data.size() <= 4096, "associated_data exceeds helper bound");
  refuse_symlink_if_exists(in_path);
  refuse_symlink_if_exists(out_path);

  Bytes control;
  control.reserve(4 + 1 + 32 + 4 + associated_data.size());
  control.push_back('S');
  control.push_back('T');
  control.push_back('N');
  control.push_back('K');
  control.push_back(1);
  control.insert(control.end(), object_key.begin(), object_key.end());
  put_u32(control, static_cast<std::uint32_t>(associated_data.size()));
  control.insert(control.end(), associated_data.begin(), associated_data.end());

  struct CleanseControl {
    Bytes& buf;
    ~CleanseControl() {
      if (!buf.empty()) OPENSSL_cleanse(buf.data(), buf.size());
    }
  } cleanse{control};

  int in_pipe[2] = {-1, -1};
  int out_pipe[2] = {-1, -1};
  need(::pipe(in_pipe) == 0, "stdin pipe() failed for Tink helper");
  if (::pipe(out_pipe) != 0) {
    ::close(in_pipe[0]);
    ::close(in_pipe[1]);
    fail("stdout pipe() failed for Tink helper");
  }

  const std::string helper_s = helper_path.string();
  const std::string in_s = in_path.string();
  const std::string out_s = out_path.string();

  char* const argv[] = {
      const_cast<char*>(helper_s.c_str()), const_cast<char*>(mode),
      const_cast<char*>(in_s.c_str()), const_cast<char*>(out_s.c_str()), nullptr};
#if defined(__APPLE__)
  pid_t pid = -1;
  if (!detail::spawn_helper(pid, argv, in_pipe[0], out_pipe[1])) {
#else
  pid_t pid = ::fork();
  if (pid < 0) {
#endif
    ::close(in_pipe[0]);
    ::close(in_pipe[1]);
    ::close(out_pipe[0]);
    ::close(out_pipe[1]);
    fail("failed to start Tink helper");
  }
#if !defined(__APPLE__)
  if (pid == 0) {
    ::close(in_pipe[1]);
    ::close(out_pipe[0]);
    if (::dup2(in_pipe[0], STDIN_FILENO) < 0) _exit(120);
    if (::dup2(out_pipe[1], STDOUT_FILENO) < 0) _exit(121);
    ::close(in_pipe[0]);
    ::close(out_pipe[1]);
    ::execv(helper_s.c_str(), argv);
    _exit(127);
  }
#endif

  ::close(in_pipe[0]);
  ::close(out_pipe[1]);
  std::size_t sent = 0;
  bool write_ok = true;
  while (sent < control.size()) {
    ssize_t n = ::write(in_pipe[1], control.data() + sent, control.size() - sent);
    if (n < 0) {
      if (errno == EINTR) continue;
      write_ok = false;
      break;
    }
    sent += static_cast<std::size_t>(n);
  }
  ::close(in_pipe[1]);

  constexpr std::size_t kReportSize = 4 + 1 + 8 + 32 + 8;  // 53 bytes
  std::array<Byte, kReportSize + 1> report_buf{};
  std::size_t report_got = 0;
  while (report_got < report_buf.size()) {
    ssize_t n = ::read(out_pipe[0], report_buf.data() + report_got,
                       report_buf.size() - report_got);
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (n == 0) break;
    report_got += static_cast<std::size_t>(n);
  }
  ::close(out_pipe[0]);

  int status = 0;
  while (::waitpid(pid, &status, 0) < 0) {
    if (errno == EINTR) continue;
    fail("waitpid() failed for Tink helper");
  }
  need(write_ok, "failed writing control packet to Tink helper pipe");
  need(WIFEXITED(status) && WEXITSTATUS(status) == 0,
       std::string("Tink helper process failed (mode=") + mode + ", exit=" +
           std::to_string(WIFEXITED(status) ? WEXITSTATUS(status) : -1) + ")");
  need(report_got == kReportSize,
       "Tink helper digest report size invalid (expected exact 53-byte STNR packet)");
  View rv(report_buf.data(), kReportSize);
  need(std::memcmp(rv.data(), kHelperReportMagic, 4) == 0 && rv[4] == kHelperReportVersion,
       "Tink helper digest report magic/version invalid");

  HelperDigestReport rep{};
  rep.plain_bytes = get_u64(rv, 5);
  std::copy_n(rv.begin() + 13, 32, rep.plain_sha256.begin());
  rep.ct_bytes = get_u64(rv, 45);
  return rep;
#else
  (void)helper_path;
  (void)mode;
  (void)in_path;
  (void)out_path;
  (void)object_key;
  (void)associated_data;
  fail("TinkHelperProcess requires POSIX");
#endif
}

Bytes serialize_manifest_body(const ObjectManifest& m) {
  Bytes out;
  out.reserve(4 + 1 + 16 + 8 + 8 + 32 + 32 + 4 + 8 + 5 * 8 + 5 * 32);
  out.insert(out.end(), std::begin(kManifestMagic), std::end(kManifestMagic));
  out.push_back(kManifestVersion);
  out.insert(out.end(), m.object_id.begin(), m.object_id.end());
  put_u64(out, m.plaintext_size);
  put_u64(out, m.ciphertext_size);
  out.insert(out.end(), m.plaintext_sha256.begin(), m.plaintext_sha256.end());
  out.insert(out.end(), m.ciphertext_sha256.begin(), m.ciphertext_sha256.end());
  put_u32(out, m.stripe_chunk_bytes);
  put_u64(out, m.stripe_count);
  for (int i = 0; i < kShardTotal; ++i) {
    put_u64(out, m.shard_sizes[static_cast<std::size_t>(i)]);
  }
  for (int i = 0; i < kShardTotal; ++i) {
    const auto& d = m.shard_sha256[static_cast<std::size_t>(i)];
    out.insert(out.end(), d.begin(), d.end());
  }
  return out;
}

ManifestMac compute_domain_mac(View body, View object_key, const char* domain,
                               std::size_t domain_len) {
  need(object_key.size() == 32, "object_key must be 32 bytes");
  const View info(reinterpret_cast<const Byte*>(domain), domain_len);
  auto mac_key = crypto::hkdf_sha384(object_key, View{}, info, 48);
  return crypto::hmac_sha384(mac_key.view(), body);
}

ManifestMac compute_manifest_mac(const ObjectManifest& m, View object_key) {
  static constexpr char kDomain[] = "sealed-stream-manifest-mac-v1";
  auto body = serialize_manifest_body(m);
  return compute_domain_mac(body, object_key, kDomain, sizeof(kDomain) - 1);
}

std::filesystem::path shard_file_path(const std::filesystem::path& shard_dir, int index) {
  return shard_dir / ("shard-" + std::to_string(index) + ".bin");
}

Bytes serialize_checkpoint_body(const TransferCheckpoint& cp) {
  Bytes out;
  out.reserve(4 + 1 + 16 + 8 + 32 + 8 + 32 + 4 + 1 + 8 + 1);
  out.insert(out.end(), std::begin(kCheckpointMagic), std::end(kCheckpointMagic));
  out.push_back(kCheckpointVersion);
  out.insert(out.end(), cp.object_id.begin(), cp.object_id.end());
  put_u64(out, cp.source_size);
  out.insert(out.end(), cp.source_sha256.begin(), cp.source_sha256.end());
  put_u64(out, cp.ciphertext_size);
  out.insert(out.end(), cp.ciphertext_sha256.begin(), cp.ciphertext_sha256.end());
  put_u32(out, cp.stripe_chunk_bytes);
  out.push_back(static_cast<Byte>(cp.phase));
  put_u64(out, cp.completed_stripes);
  out.push_back(cp.shards_ready_mask);
  return out;
}

ManifestMac compute_checkpoint_mac(const TransferCheckpoint& cp, View object_key) {
  static constexpr char kDomain[] = "sealed-stream-checkpoint-mac-v2";
  auto body = serialize_checkpoint_body(cp);
  return compute_domain_mac(body, object_key, kDomain, sizeof(kDomain) - 1);
}

void write_checkpoint_file(const std::filesystem::path& work_dir, TransferCheckpoint& cp,
                           View object_key) {
  cp.mac = compute_checkpoint_mac(cp, object_key);
  auto out = serialize_checkpoint_body(cp);
  out.insert(out.end(), cp.mac.begin(), cp.mac.end());
  write_atomic_bytes(work_dir / "checkpoint.bin", out);
}

Bytes serialize_download_ckpt_body(const DownloadCheckpoint& dcp) {
  Bytes out;
  out.reserve(4 + 1 + 16 + kShardTotal * 8 + 1);
  out.insert(out.end(), std::begin(kDownloadCkptMagic), std::end(kDownloadCkptMagic));
  out.push_back(kDownloadCkptVersion);
  out.insert(out.end(), dcp.object_id.begin(), dcp.object_id.end());
  for (int i = 0; i < kShardTotal; ++i) {
    put_u64(out, dcp.shard_received_bytes[static_cast<std::size_t>(i)]);
  }
  out.push_back(dcp.shards_verified_mask);
  return out;
}

ManifestMac compute_download_ckpt_mac(const DownloadCheckpoint& dcp, View object_key) {
  static constexpr char kDomain[] = "sealed-stream-download-ckpt-mac-v1";
  auto body = serialize_download_ckpt_body(dcp);
  return compute_domain_mac(body, object_key, kDomain, sizeof(kDomain) - 1);
}

void write_download_ckpt_file(const std::filesystem::path& dir, DownloadCheckpoint& dcp,
                              View object_key) {
  dcp.mac = compute_download_ckpt_mac(dcp, object_key);
  auto out = serialize_download_ckpt_body(dcp);
  out.insert(out.end(), dcp.mac.begin(), dcp.mac.end());
  write_atomic_bytes(dir / "download.ckpt", out);
}

DownloadCheckpoint read_download_ckpt_file(const std::filesystem::path& dir, View object_key) {
  constexpr std::size_t kExpected = 4 + 1 + 16 + kShardTotal * 8 + 1 + 48;
  auto blob = read_bounded_file(dir / "download.ckpt", kExpected + 1);
  need(blob.size() == kExpected, "download checkpoint size mismatch");
  need(std::memcmp(blob.data(), kDownloadCkptMagic, 4) == 0 && blob[4] == kDownloadCkptVersion,
       "invalid download checkpoint magic or version");
  DownloadCheckpoint dcp{};
  std::size_t off = 5;
  std::copy_n(blob.begin() + static_cast<std::ptrdiff_t>(off), 16, dcp.object_id.begin());
  off += 16;
  for (int i = 0; i < kShardTotal; ++i) {
    dcp.shard_received_bytes[static_cast<std::size_t>(i)] = get_u64(blob, off);
    off += 8;
  }
  dcp.shards_verified_mask = blob[off++];
  need((dcp.shards_verified_mask & ~0x1fU) == 0, "invalid verified shard mask");
  std::copy_n(blob.begin() + static_cast<std::ptrdiff_t>(off), 48, dcp.mac.begin());
  off += 48;
  need(off == blob.size(), "download checkpoint parse mismatch");
  const auto expected = compute_download_ckpt_mac(dcp, object_key);
  need(CRYPTO_memcmp(expected.data(), dcp.mac.data(), expected.size()) == 0,
       "download checkpoint HMAC verification failed");
  return dcp;
}

void publish_staged_file(const std::filesystem::path& staged, const std::filesystem::path& dest,
                         PublishPolicy policy) {
  refuse_symlink_if_exists(dest);
  if (policy == PublishPolicy::NoClobber) {
#if defined(__unix__) || defined(__APPLE__)
    if (::link(staged.c_str(), dest.c_str()) != 0) {
      if (errno == EEXIST) {
        fail("destination file already exists (PublishPolicy::NoClobber)");
      }
      fail("atomic no-clobber link() failed: " + dest.string());
    }
    (void)::unlink(staged.c_str());
    sync_parent_dir(dest);
#elif defined(_WIN32)
    if (!::MoveFileExW(staged.c_str(), dest.c_str(), MOVEFILE_WRITE_THROUGH)) {
      if (::GetLastError() == ERROR_ALREADY_EXISTS || ::GetLastError() == ERROR_FILE_EXISTS) {
        fail("destination file already exists (PublishPolicy::NoClobber)");
      }
      fail("atomic no-clobber MoveFileExW failed: " + dest.string());
    }
#else
    need(!std::filesystem::exists(dest),
         "destination file already exists (PublishPolicy::NoClobber)");
    std::filesystem::rename(staged, dest);
#endif
  } else {
#if defined(_WIN32)
    need(::MoveFileExW(staged.c_str(), dest.c_str(),
                       MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0,
         "atomic overwrite MoveFileExW failed");
#else
    std::filesystem::rename(staged, dest);
    sync_parent_dir(dest);
#endif
  }
}

// Stripes `ct_path` into 5 RS shards in `shard_dir` in O(1) bounded memory.
void stripe_encode_shards(const std::filesystem::path& ct_path,
                          const std::filesystem::path& shard_dir, ObjectManifest& manifest) {
  std::uint64_t ct_size = 0;
  auto ct_in = open_regular_readonly(ct_path, ct_size);
  need(ct_size == manifest.ciphertext_size && ct_size >= kTinkHeaderBytes + kTinkTagBytes,
       "ciphertext size mismatch before sharding");

  const std::uint32_t chunk = manifest.stripe_chunk_bytes;
  need(chunk >= kMinStripeChunkBytes && chunk <= kMaxStripeChunkBytes, "invalid stripe width");
  const std::uint64_t stripe_data = static_cast<std::uint64_t>(chunk) * kShardNeed;
  const std::uint64_t stripe_count = 1 + (ct_size - 1) / stripe_data;
  const auto expected_shard_bytes = sealed_rs_shard_bytes(
      manifest.plaintext_size, ct_size, chunk, stripe_count);
  need(expected_shard_bytes != 0, "noncanonical ciphertext or stripe count");
  manifest.stripe_count = stripe_count;

  std::filesystem::create_directories(shard_dir);

  std::array<std::filesystem::path, kShardTotal> tmp_paths{};
  std::array<ScopedFile, kShardTotal> out_files{};
  std::array<MdCtxPtr, kShardTotal> shard_hashes{};
  const std::string tag = random_hex(8);
  bool success = false;
  struct Cleanup {
    std::array<std::filesystem::path, kShardTotal>& paths;
    std::array<ScopedFile, kShardTotal>& files;
    bool& ok;
    ~Cleanup() {
      if (!ok) {
        for (int i = 0; i < kShardTotal; ++i) {
          files[static_cast<std::size_t>(i)].close_quiet();
          if (!paths[static_cast<std::size_t>(i)].empty()) {
            std::error_code ec;
            std::filesystem::remove(paths[static_cast<std::size_t>(i)], ec);
          }
        }
      }
    }
  } cleanup{tmp_paths, out_files, success};

  for (int i = 0; i < kShardTotal; ++i) {
    tmp_paths[static_cast<std::size_t>(i)] =
        shard_dir / (".tmp-shard-" + std::to_string(i) + "-" + tag);
    out_files[static_cast<std::size_t>(i)] = open_exclusive_write(tmp_paths[static_cast<std::size_t>(i)]);
    shard_hashes[static_cast<std::size_t>(i)] = make_sha256();
  }

  Bytes stripe_in(static_cast<std::size_t>(stripe_data));
  Bytes p3(chunk);
  Bytes p4(chunk);
  const auto& g = gf256();
  const auto& mul2 = g.mul[2];
  const auto& mul4 = g.mul[4];

  std::uint64_t remaining = ct_size;
  for (std::uint64_t s = 0; s < stripe_count; ++s) {
    const std::size_t want = static_cast<std::size_t>(std::min<std::uint64_t>(stripe_data, remaining));
    const std::size_t got = ct_in.read_some(stripe_in.data(), want);
    need(got == want, "short read while striping ciphertext");
    if (want < stripe_in.size()) {
      std::memset(stripe_in.data() + want, 0, stripe_in.size() - want);
    }
    remaining -= want;

    const Byte* d0 = stripe_in.data();
    const Byte* d1 = stripe_in.data() + chunk;
    const Byte* d2 = stripe_in.data() + static_cast<std::size_t>(chunk) * 2;
    for (std::size_t i = 0; i < chunk; ++i) {
      p3[i] = static_cast<Byte>(d0[i] ^ d1[i] ^ d2[i]);
      p4[i] = static_cast<Byte>(d0[i] ^ mul2[d1[i]] ^ mul4[d2[i]]);
    }

    const std::array<const Byte*, kShardTotal> bufs = {d0, d1, d2, p3.data(), p4.data()};
    for (int k = 0; k < kShardTotal; ++k) {
      out_files[static_cast<std::size_t>(k)].write_all(bufs[static_cast<std::size_t>(k)], chunk);
      sha256_update(shard_hashes[static_cast<std::size_t>(k)].get(),
                    bufs[static_cast<std::size_t>(k)], chunk);
    }
  }
  need(remaining == 0, "unconsumed ciphertext bytes during striping");

  for (int i = 0; i < kShardTotal; ++i) {
    out_files[static_cast<std::size_t>(i)].sync_and_close();
    manifest.shard_sizes[static_cast<std::size_t>(i)] = expected_shard_bytes;
    manifest.shard_sha256[static_cast<std::size_t>(i)] =
        sha256_final(shard_hashes[static_cast<std::size_t>(i)].get());
  }
  for (int i = 0; i < kShardTotal; ++i) {
    auto final_p = shard_file_path(shard_dir, i);
    refuse_symlink_if_exists(final_p);
    std::filesystem::rename(tmp_paths[static_cast<std::size_t>(i)], final_p);
  }
  sync_parent_dir(shard_file_path(shard_dir, 0));
  success = true;
}

// Reconstructs ciphertext in O(1) bounded memory from 3 verified shards into the supplied sink.
void reconstruct_to(auto open_shard,
                    const ObjectManifest& manifest,
                    std::span<const int, kShardNeed> available_shards,
                    auto& ct_out) {
  const auto inv = invert_rs_submatrix(available_shards);
  const std::uint32_t chunk = manifest.stripe_chunk_bytes;
  const auto expected_shard_size = sealed_rs_shard_bytes(
      manifest.plaintext_size, manifest.ciphertext_size, chunk, manifest.stripe_count);
  need(expected_shard_size != 0, "manifest stripe layout invalid");

  std::uint64_t sz = 0;
  std::array<decltype(open_shard(0, 0, sz)), kShardNeed> in_files{};
  std::array<MdCtxPtr, kShardNeed> in_hashes{};
  for (int k = 0; k < kShardNeed; ++k) {
    const int idx = available_shards[static_cast<std::size_t>(k)];
    in_files[static_cast<std::size_t>(k)] = open_shard(k, idx, sz);
    need(sz == expected_shard_size &&
             sz == manifest.shard_sizes[static_cast<std::size_t>(idx)],
         "shard size mismatch");
    in_hashes[static_cast<std::size_t>(k)] = make_sha256();
  }

  MdCtxPtr ct_hash = make_sha256();
  std::array<Bytes, kShardNeed> in_bufs = {Bytes(chunk), Bytes(chunk), Bytes(chunk)};
  std::array<Bytes, kShardNeed> out_bufs = {Bytes(chunk), Bytes(chunk), Bytes(chunk)};

  std::uint64_t ct_remaining = manifest.ciphertext_size;
  for (std::uint64_t s = 0; s < manifest.stripe_count; ++s) {
    for (int k = 0; k < kShardNeed; ++k) {
      const std::size_t got = in_files[static_cast<std::size_t>(k)].read_some(
          in_bufs[static_cast<std::size_t>(k)].data(), chunk);
      need(got == chunk, "short read on shard");
      sha256_update(in_hashes[static_cast<std::size_t>(k)].get(),
                    in_bufs[static_cast<std::size_t>(k)].data(), chunk);
    }

    for (int d = 0; d < kShardNeed; ++d) {
      rs_linear_combine(out_bufs[static_cast<std::size_t>(d)].data(), chunk,
                        in_bufs[0].data(), in_bufs[1].data(), in_bufs[2].data(),
                        inv[static_cast<std::size_t>(d)][0],
                        inv[static_cast<std::size_t>(d)][1],
                        inv[static_cast<std::size_t>(d)][2]);
      const std::size_t emit =
          static_cast<std::size_t>(std::min<std::uint64_t>(chunk, ct_remaining));
      if (emit > 0) {
        ct_out.write_all(out_bufs[static_cast<std::size_t>(d)].data(), emit);
        sha256_update(ct_hash.get(), out_bufs[static_cast<std::size_t>(d)].data(), emit);
        ct_remaining -= emit;
      }
      // Verify trailing zero-padding in final stripe is clean (rejects forged padding).
      if (emit < chunk) {
        for (std::size_t z = emit; z < chunk; ++z) {
          need(out_bufs[static_cast<std::size_t>(d)][z] == 0,
               "non-zero padding in reconstructed final stripe");
        }
      }
    }
  }
  need(ct_remaining == 0, "reconstructed ciphertext size mismatch");

  for (int k = 0; k < kShardNeed; ++k) {
    const int idx = available_shards[static_cast<std::size_t>(k)];
    const Digest got_d = sha256_final(in_hashes[static_cast<std::size_t>(k)].get());
    need(CRYPTO_memcmp(got_d.data(),
                       manifest.shard_sha256[static_cast<std::size_t>(idx)].data(),
                       got_d.size()) == 0,
         "shard SHA-256 verification failed");
  }
  const Digest ct_got = sha256_final(ct_hash.get());
  need(CRYPTO_memcmp(ct_got.data(), manifest.ciphertext_sha256.data(), ct_got.size()) == 0,
       "reconstructed ciphertext SHA-256 mismatch");

  ct_out.sync_and_close();
}

void stripe_reconstruct_ciphertext(const std::filesystem::path& shard_dir,
                                   const ObjectManifest& manifest,
                                   std::span<const int, kShardNeed> available_shards,
                                   const std::filesystem::path& out_ct_path) {
  auto ct_out = open_exclusive_write(out_ct_path);
  bool success = false;
  struct Cleanup {
    const std::filesystem::path& p;
    ScopedFile& f;
    bool& ok;
    ~Cleanup() {
      if (!ok) {
        f.close_quiet();
        std::error_code ec;
        std::filesystem::remove(p, ec);
      }
    }
  } cleanup{out_ct_path, ct_out, success};

  auto open_shard = [&](int, int index, std::uint64_t& size) {
    return open_regular_readonly(shard_file_path(shard_dir, index), size);
  };
  reconstruct_to(open_shard, manifest, available_shards, ct_out);
  success = true;
}

void decrypt_to_staged_and_publish(const std::filesystem::path& ct_path,
                                   const ObjectManifest& manifest, View object_key,
                                   const std::filesystem::path& dest_path,
                                   const StreamOptions& options) {
  refuse_symlink_if_exists(dest_path);
  if (options.publish_policy == PublishPolicy::NoClobber) {
    std::error_code ec;
    need(!std::filesystem::exists(dest_path, ec),
         "destination file already exists (PublishPolicy::NoClobber)");
  }
  auto parent = dest_path.has_parent_path() ? dest_path.parent_path() : std::filesystem::path(".");
  if (!parent.empty()) {
    std::filesystem::create_directories(parent);
  }
  auto staged_plain = parent / (".stage-plain-" + random_hex(12));
  bool published = false;
  struct Cleanup {
    const std::filesystem::path& p;
    bool& done;
    ~Cleanup() {
      if (!done) {
        std::error_code ec;
        std::filesystem::remove(p, ec);
      }
    }
  } cleanup{staged_plain, published};

  auto aad = object_associated_data(manifest.object_id);
  Digest plain_got{};
  Digest ct_got{};
  std::uint64_t plain_size_got = 0;

  if (options.backend == StreamBackend::TinkHelperProcess) {
    std::uint64_t ct_size_got = 0;
    ct_got = hash_file_streaming(ct_path, &ct_size_got);
    need(ct_size_got == manifest.ciphertext_size, "ciphertext size mismatch");
    need(CRYPTO_memcmp(ct_got.data(), manifest.ciphertext_sha256.data(), ct_got.size()) == 0,
         "ciphertext SHA-256 mismatch");
    const auto rep = run_tink_helper_process(options.tink_helper_path, "decrypt", ct_path,
                                             staged_plain, object_key, aad);
    need(rep.ct_bytes == manifest.ciphertext_size, "helper consumed ciphertext size mismatch");
    plain_size_got = rep.plain_bytes;
    plain_got = rep.plain_sha256;
  } else {
    tink_decrypt_openssl(ct_path, staged_plain, object_key, aad, &plain_got, &ct_got,
                         &plain_size_got);
    need(CRYPTO_memcmp(ct_got.data(), manifest.ciphertext_sha256.data(), ct_got.size()) == 0,
         "ciphertext SHA-256 mismatch");
  }

  need(plain_size_got == manifest.plaintext_size, "plaintext size mismatch");
  need(CRYPTO_memcmp(plain_got.data(), manifest.plaintext_sha256.data(), plain_got.size()) == 0,
       "plaintext SHA-256 mismatch");

  publish_staged_file(staged_plain, dest_path, options.publish_policy);
  published = true;
}

}  // namespace

ObjectKey fresh_object_key() {
  auto sec = crypto::random_secret(32);
  ObjectKey k{};
  std::copy_n(sec.view().begin(), k.size(), k.begin());
  return k;
}

ObjectId fresh_object_id() {
  auto sec = crypto::random_secret(16);
  ObjectId id{};
  std::copy_n(sec.view().begin(), id.size(), id.begin());
  return id;
}

Digest hash_file_streaming(const std::filesystem::path& path, std::uint64_t* out_size) {
  std::uint64_t sz = 0;
  auto f = open_regular_readonly(path, sz);
  auto ctx = make_sha256();
  Bytes buf(kHashIoBufferBytes);
  std::uint64_t total = 0;
  while (true) {
    const std::size_t got = f.read_some(buf.data(), buf.size());
    if (got == 0) break;
    sha256_update(ctx.get(), buf.data(), got);
    total += got;
  }
  need(total == sz, "file size changed during streaming hash");
  if (out_size) *out_size = sz;
  return sha256_final(ctx.get());
}

Bytes object_associated_data(const ObjectId& object_id) {
  static constexpr char kPrefix[] = "sealed-v2-object-tink-aes256-gcm-hkdf-1mb:";
  Bytes aad;
  aad.reserve(sizeof(kPrefix) - 1 + object_id.size());
  aad.insert(aad.end(), reinterpret_cast<const Byte*>(kPrefix),
             reinterpret_cast<const Byte*>(kPrefix) + sizeof(kPrefix) - 1);
  aad.insert(aad.end(), object_id.begin(), object_id.end());
  return aad;
}

void tink_encrypt_file(const std::filesystem::path& in_plain,
                       const std::filesystem::path& out_ct, View object_key,
                       View associated_data, const StreamOptions& options) {
  validate_options(options);
  if (options.backend == StreamBackend::TinkHelperProcess) {
    (void)run_tink_helper_process(options.tink_helper_path, "encrypt", in_plain, out_ct, object_key,
                                  associated_data);
  } else {
    tink_encrypt_openssl(in_plain, out_ct, object_key, associated_data, nullptr, nullptr, nullptr,
                         nullptr);
  }
}

void tink_decrypt_file(const std::filesystem::path& in_ct,
                       const std::filesystem::path& out_plain, View object_key,
                       View associated_data, const StreamOptions& options) {
  validate_options(options);
  if (options.backend == StreamBackend::TinkHelperProcess) {
    (void)run_tink_helper_process(options.tink_helper_path, "decrypt", in_ct, out_plain, object_key,
                                  associated_data);
  } else {
    tink_decrypt_openssl(in_ct, out_plain, object_key, associated_data, nullptr, nullptr, nullptr);
  }
}

void sign_manifest(ObjectManifest& manifest, View object_key) {
  manifest.mac = compute_manifest_mac(manifest, object_key);
}

void verify_manifest(const ObjectManifest& manifest, View object_key) {
  need(manifest.plaintext_size <= kMaxPlaintextBytes, "manifest plaintext exceeds 4 GiB ceiling");
  const auto size = sealed_rs_shard_bytes(manifest.plaintext_size, manifest.ciphertext_size,
                                          manifest.stripe_chunk_bytes, manifest.stripe_count);
  need(size != 0, "manifest ciphertext or stripe layout invalid");
  for (auto bytes : manifest.shard_sizes) need(bytes == size, "manifest shard length mismatch");
  const auto expected = compute_manifest_mac(manifest, object_key);
  need(CRYPTO_memcmp(expected.data(), manifest.mac.data(), expected.size()) == 0,
       "manifest HMAC verification failed");
}

void write_manifest_file(const std::filesystem::path& path, const ObjectManifest& manifest) {
  auto out = serialize_manifest_body(manifest);
  out.insert(out.end(), manifest.mac.begin(), manifest.mac.end());
  write_atomic_bytes(path, out);
}

ObjectManifest read_manifest_file(const std::filesystem::path& path, View object_key) {
  constexpr std::size_t kExpectedSize =
      4 + 1 + 16 + 8 + 8 + 32 + 32 + 4 + 8 + 5 * 8 + 5 * 32 + 48;
  auto blob = read_bounded_file(path, kExpectedSize + 1);
  need(blob.size() == kExpectedSize, "manifest file size mismatch");
  need(std::memcmp(blob.data(), kManifestMagic, 4) == 0 && blob[4] == kManifestVersion,
       "invalid manifest magic or version");

  ObjectManifest m{};
  std::size_t off = 5;
  std::copy_n(blob.begin() + static_cast<std::ptrdiff_t>(off), 16, m.object_id.begin());
  off += 16;
  m.plaintext_size = get_u64(blob, off);
  off += 8;
  m.ciphertext_size = get_u64(blob, off);
  off += 8;
  std::copy_n(blob.begin() + static_cast<std::ptrdiff_t>(off), 32, m.plaintext_sha256.begin());
  off += 32;
  std::copy_n(blob.begin() + static_cast<std::ptrdiff_t>(off), 32, m.ciphertext_sha256.begin());
  off += 32;
  m.stripe_chunk_bytes = get_u32(blob, off);
  off += 4;
  m.stripe_count = get_u64(blob, off);
  off += 8;
  for (int i = 0; i < kShardTotal; ++i) {
    m.shard_sizes[static_cast<std::size_t>(i)] = get_u64(blob, off);
    off += 8;
  }
  for (int i = 0; i < kShardTotal; ++i) {
    std::copy_n(blob.begin() + static_cast<std::ptrdiff_t>(off), 32,
                m.shard_sha256[static_cast<std::size_t>(i)].begin());
    off += 32;
  }
  std::copy_n(blob.begin() + static_cast<std::ptrdiff_t>(off), 48, m.mac.begin());
  off += 48;
  need(off == blob.size(), "manifest parse offset mismatch");

  verify_manifest(m, object_key);
  return m;
}

TransferCheckpoint load_checkpoint(const std::filesystem::path& work_dir, View object_key) {
  constexpr std::size_t kExpectedSize =
      4 + 1 + 16 + 8 + 32 + 8 + 32 + 4 + 1 + 8 + 1 + 48;  // 163 bytes exact
  auto blob = read_bounded_file(work_dir / "checkpoint.bin", kExpectedSize + 1);
  need(blob.size() == kExpectedSize, "checkpoint size mismatch");
  need(std::memcmp(blob.data(), kCheckpointMagic, 4) == 0 && blob[4] == kCheckpointVersion,
       "invalid checkpoint magic or version");
  TransferCheckpoint cp{};
  std::size_t off = 5;
  std::copy_n(blob.begin() + static_cast<std::ptrdiff_t>(off), 16, cp.object_id.begin());
  off += 16;
  cp.source_size = get_u64(blob, off);
  off += 8;
  std::copy_n(blob.begin() + static_cast<std::ptrdiff_t>(off), 32, cp.source_sha256.begin());
  off += 32;
  cp.ciphertext_size = get_u64(blob, off);
  off += 8;
  std::copy_n(blob.begin() + static_cast<std::ptrdiff_t>(off), 32, cp.ciphertext_sha256.begin());
  off += 32;
  cp.stripe_chunk_bytes = get_u32(blob, off);
  off += 4;
  need(cp.stripe_chunk_bytes >= kMinStripeChunkBytes &&
           cp.stripe_chunk_bytes <= kMaxStripeChunkBytes,
       "invalid checkpoint stripe_chunk_bytes");
  const Byte ph = blob[off++];
  need(ph >= static_cast<Byte>(TransferPhase::Initialized) &&
           ph <= static_cast<Byte>(TransferPhase::Completed),
       "invalid checkpoint phase");
  cp.phase = static_cast<TransferPhase>(ph);
  cp.completed_stripes = get_u64(blob, off);
  off += 8;
  cp.shards_ready_mask = blob[off++];
  need((cp.shards_ready_mask & ~0x1fU) == 0, "invalid checkpoint shard mask");
  std::copy_n(blob.begin() + static_cast<std::ptrdiff_t>(off), 48, cp.mac.begin());
  off += 48;
  need(off == blob.size(), "checkpoint parse mismatch");

  const auto expected_mac = compute_checkpoint_mac(cp, object_key);
  need(CRYPTO_memcmp(expected_mac.data(), cp.mac.data(), expected_mac.size()) == 0,
       "checkpoint HMAC-SHA384 verification failed");
  return cp;
}

ObjectManifest seal_and_shard(const std::filesystem::path& object_dir,
                              const ObjectId& object_id, View object_key,
                              const std::filesystem::path& source_path,
                              const StreamOptions& options) {
  validate_options(options);
  need(object_key.size() == 32, "object_key must be 32 bytes");
  refuse_symlink_if_exists(object_dir);
  need(!std::filesystem::exists(object_dir), "object_dir already exists (refusing reseal)");
  std::filesystem::create_directories(object_dir);

  ObjectManifest manifest{};
  manifest.object_id = object_id;
  manifest.stripe_chunk_bytes = options.stripe_chunk_bytes;

  auto aad = object_associated_data(object_id);
  auto ct_path = object_dir / "object.ct";

  if (options.backend == StreamBackend::TinkHelperProcess) {
    // Single-pass exact consumed-plaintext digest reported directly by Tink helper (zero TOCTOU).
    const auto rep = run_tink_helper_process(options.tink_helper_path, "encrypt", source_path,
                                             ct_path, object_key, aad);
    need(rep.plain_bytes <= kMaxPlaintextBytes, "plaintext exceeds 4 GiB ceiling");
    manifest.plaintext_size = rep.plain_bytes;
    manifest.plaintext_sha256 = rep.plain_sha256;
    manifest.ciphertext_sha256 = hash_file_streaming(ct_path, &manifest.ciphertext_size);
    need(manifest.ciphertext_size == rep.ct_bytes, "ciphertext size mismatch after Tink encrypt");
  } else {
    tink_encrypt_openssl(source_path, ct_path, object_key, aad, &manifest.plaintext_sha256,
                         &manifest.ciphertext_sha256, &manifest.plaintext_size,
                         &manifest.ciphertext_size);
  }

  stripe_encode_shards(ct_path, object_dir / "shards", manifest);
  sign_manifest(manifest, object_key);
  write_manifest_file(object_dir / "manifest.bin", manifest);
  write_atomic_bytes(object_dir / "ready", View{});
  return manifest;
}

ObjectManifest seal_and_shard_resumable(const std::filesystem::path& work_dir,
                                        const ObjectId& object_id, View object_key,
                                        const std::filesystem::path& source_path,
                                        const StreamOptions& options,
                                        TransferPhase stop_after_phase) {
  validate_options(options);
  need(object_key.size() == 32, "object_key must be 32 bytes");
  refuse_symlink_if_exists(work_dir);

  std::uint64_t src_size = 0;
  const Digest src_hash = hash_file_streaming(source_path, &src_size);
  need(src_size <= kMaxPlaintextBytes, "plaintext exceeds 4 GiB ceiling");

  TransferCheckpoint cp{};
  const auto cp_path = work_dir / "checkpoint.bin";
  if (std::filesystem::exists(cp_path)) {
    cp = load_checkpoint(work_dir, object_key);
    need(cp.object_id == object_id, "checkpoint object_id mismatch");
    need(cp.stripe_chunk_bytes == options.stripe_chunk_bytes,
         "checkpoint stripe_chunk_bytes mismatch");
    need(cp.source_size == src_size &&
             CRYPTO_memcmp(cp.source_sha256.data(), src_hash.data(), src_hash.size()) == 0,
         "source file mutated since transfer started; refusing resume (allocate fresh key/id)");
  } else {
    if (std::filesystem::exists(work_dir)) {
      // Refuse blind recovery if committed artifacts exist without an authenticated checkpoint.
      need(!std::filesystem::exists(work_dir / "ready") &&
               !std::filesystem::exists(work_dir / "manifest.bin") &&
               !std::filesystem::exists(work_dir / "object.ct") &&
               !std::filesystem::exists(work_dir / "shards"),
           "missing checkpoint.bin in populated work_dir; refusing blind recovery");
      // Sweep any orphaned temporary files from a crash prior to initial checkpoint commit.
      for (const auto& entry : std::filesystem::directory_iterator(work_dir)) {
        const auto name = entry.path().filename().string();
        if (name.rfind(".tmp-", 0) == 0) {
          std::error_code ec;
          std::filesystem::remove(entry.path(), ec);
        }
      }
    } else {
      std::filesystem::create_directories(work_dir);
    }
    cp.object_id = object_id;
    cp.source_size = src_size;
    cp.source_sha256 = src_hash;
    cp.ciphertext_size = 0;
    cp.ciphertext_sha256 = Digest{};
    cp.stripe_chunk_bytes = options.stripe_chunk_bytes;
    cp.phase = TransferPhase::Initialized;
    cp.completed_stripes = 0;
    cp.shards_ready_mask = 0;
    write_checkpoint_file(work_dir, cp, object_key);
  }

  if (cp.phase == TransferPhase::Completed && std::filesystem::exists(work_dir / "ready")) {
    auto m = read_manifest_file(work_dir / "manifest.bin", object_key);
    need(m.object_id == object_id && m.plaintext_size == src_size &&
             CRYPTO_memcmp(m.plaintext_sha256.data(), src_hash.data(), src_hash.size()) == 0 &&
             m.ciphertext_size == cp.ciphertext_size &&
             CRYPTO_memcmp(m.ciphertext_sha256.data(), cp.ciphertext_sha256.data(), 32) == 0,
         "completed manifest does not match authenticated checkpoint");
    return m;
  }

  ObjectManifest manifest{};
  manifest.object_id = object_id;
  manifest.plaintext_size = src_size;
  manifest.plaintext_sha256 = src_hash;
  manifest.stripe_chunk_bytes = options.stripe_chunk_bytes;

  auto ct_path = work_dir / "object.ct";
  auto aad = object_associated_data(object_id);

  if (static_cast<std::uint8_t>(cp.phase) < static_cast<std::uint8_t>(TransferPhase::Encrypted)) {
    // Clean up any uncommitted temporary ciphertext from a prior crash.
    for (const auto& entry : std::filesystem::directory_iterator(work_dir)) {
      const auto name = entry.path().filename().string();
      if (name.rfind(".tmp-object-", 0) == 0) {
        std::error_code ec;
        std::filesystem::remove(entry.path(), ec);
      }
    }
    std::error_code ec;
    std::filesystem::remove(ct_path, ec);
    auto ct_tmp = work_dir / (".tmp-object-" + random_hex(8) + ".ct");
    bool committed_ct = false;
    struct CleanupTmp {
      const std::filesystem::path& p;
      bool& ok;
      ~CleanupTmp() {
        if (!ok) {
          std::error_code e;
          std::filesystem::remove(p, e);
        }
      }
    } cleanup_tmp{ct_tmp, committed_ct};

    if (options.backend == StreamBackend::TinkHelperProcess) {
      const auto rep = run_tink_helper_process(options.tink_helper_path, "encrypt", source_path,
                                               ct_tmp, object_key, aad);
      need(rep.plain_bytes == src_size &&
               CRYPTO_memcmp(rep.plain_sha256.data(), src_hash.data(), src_hash.size()) == 0,
           "source file mutated during Tink helper encryption (TOCTOU prevented)");
      manifest.ciphertext_sha256 = hash_file_streaming(ct_tmp, &manifest.ciphertext_size);
      need(manifest.ciphertext_size == rep.ct_bytes, "Tink ciphertext size mismatch");
    } else {
      Digest enc_plain_hash{};
      std::uint64_t enc_plain_sz = 0;
      tink_encrypt_openssl(source_path, ct_tmp, object_key, aad, &enc_plain_hash,
                           &manifest.ciphertext_sha256, &enc_plain_sz,
                           &manifest.ciphertext_size);
      need(enc_plain_sz == src_size &&
               CRYPTO_memcmp(enc_plain_hash.data(), src_hash.data(), src_hash.size()) == 0,
           "source file mutated during encryption");
    }
    std::filesystem::rename(ct_tmp, ct_path);
    sync_parent_dir(ct_path);
    committed_ct = true;

    cp.ciphertext_size = manifest.ciphertext_size;
    cp.ciphertext_sha256 = manifest.ciphertext_sha256;
    cp.phase = TransferPhase::Encrypted;
    write_checkpoint_file(work_dir, cp, object_key);
    if (stop_after_phase == TransferPhase::Encrypted) {
      return manifest;
    }
  } else {
    // Strictly authenticate existing object.ct against the HMAC-verified checkpoint before reuse!
    need(cp.ciphertext_size >= kTinkHeaderBytes + kTinkTagBytes,
         "checkpoint missing committed ciphertext digest");
    std::uint64_t disk_ct_size = 0;
    const Digest disk_ct_hash = hash_file_streaming(ct_path, &disk_ct_size);
    need(disk_ct_size == cp.ciphertext_size &&
             CRYPTO_memcmp(disk_ct_hash.data(), cp.ciphertext_sha256.data(), 32) == 0,
         "committed object.ct corrupted or replaced before resume; refusing reuse");
    manifest.ciphertext_size = disk_ct_size;
    manifest.ciphertext_sha256 = disk_ct_hash;
  }

  if (static_cast<std::uint8_t>(cp.phase) < static_cast<std::uint8_t>(TransferPhase::Sharded)) {
    stripe_encode_shards(ct_path, work_dir / "shards", manifest);
    sign_manifest(manifest, object_key);
    write_manifest_file(work_dir / "manifest.bin", manifest);
    cp.phase = TransferPhase::Sharded;
    cp.completed_stripes = manifest.stripe_count;
    cp.shards_ready_mask = 0x1f;
    write_checkpoint_file(work_dir, cp, object_key);
    if (stop_after_phase == TransferPhase::Sharded) {
      return manifest;
    }
  } else {
    manifest = read_manifest_file(work_dir / "manifest.bin", object_key);
    need(manifest.object_id == object_id && manifest.ciphertext_size == cp.ciphertext_size &&
             CRYPTO_memcmp(manifest.ciphertext_sha256.data(), cp.ciphertext_sha256.data(), 32) ==
                 0,
         "manifest does not match authenticated checkpoint");
    for (int i = 0; i < kShardTotal; ++i) {
      std::uint64_t sh_sz = 0;
      const auto sh_hash = hash_file_streaming(shard_file_path(work_dir / "shards", i), &sh_sz);
      need(sh_sz == manifest.shard_sizes[static_cast<std::size_t>(i)] &&
               CRYPTO_memcmp(sh_hash.data(),
                             manifest.shard_sha256[static_cast<std::size_t>(i)].data(), 32) == 0,
           "shard verification failed during Sharded->Completed recovery");
    }
  }

  write_atomic_bytes(work_dir / "ready", View{});
  cp.phase = TransferPhase::Completed;
  write_checkpoint_file(work_dir, cp, object_key);
  return manifest;
}

// ---------------------------------------------------------------------------
// ResumableEncryptedDownload (encrypted-only shard partials, zero plaintext)
// ---------------------------------------------------------------------------

struct ResumableEncryptedDownload::Impl {
  std::filesystem::path dir;
  ObjectManifest manifest{};
  ObjectKey key{};
  DownloadCheckpoint ckpt{};

  ~Impl() { OPENSSL_cleanse(key.data(), key.size()); }

  std::filesystem::path shards_dir() const { return dir / "shards"; }
  std::filesystem::path part_path(int idx) const {
    return shards_dir() / ("shard-" + std::to_string(idx) + ".bin.part");
  }
  std::filesystem::path final_path(int idx) const { return shard_file_path(shards_dir(), idx); }
};

ResumableEncryptedDownload::ResumableEncryptedDownload(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl)) {}
ResumableEncryptedDownload::~ResumableEncryptedDownload() = default;
ResumableEncryptedDownload::ResumableEncryptedDownload(ResumableEncryptedDownload&&) noexcept =
    default;
ResumableEncryptedDownload& ResumableEncryptedDownload::operator=(
    ResumableEncryptedDownload&&) noexcept = default;

ResumableEncryptedDownload ResumableEncryptedDownload::open_or_create(
    const std::filesystem::path& download_dir, const ObjectManifest& manifest, View object_key) {
  need(object_key.size() == 32, "object_key must be 32 bytes");
  verify_manifest(manifest, object_key);
  refuse_symlink_if_exists(download_dir);

  auto impl = std::make_unique<Impl>();
  impl->dir = download_dir;
  impl->manifest = manifest;
  std::copy_n(object_key.begin(), 32, impl->key.begin());

  const auto ckpt_path = download_dir / "download.ckpt";
  if (std::filesystem::exists(ckpt_path)) {
    impl->ckpt = read_download_ckpt_file(download_dir, object_key);
    need(impl->ckpt.object_id == manifest.object_id, "download checkpoint object_id mismatch");
    // Reconcile on-disk .part and final shard files against authenticated checkpoint.
    for (int i = 0; i < kShardTotal; ++i) {
      const bool verified = (impl->ckpt.shards_verified_mask & (1U << i)) != 0;
      const auto expected_sz = manifest.shard_sizes[static_cast<std::size_t>(i)];
      if (verified) {
        std::uint64_t sz = 0;
        const auto h = hash_file_streaming(impl->final_path(i), &sz);
        need(sz == expected_sz &&
                 CRYPTO_memcmp(h.data(), manifest.shard_sha256[static_cast<std::size_t>(i)].data(),
                               32) == 0,
             "verified shard on disk failed integrity check on download resume");
      } else {
        const auto rec = impl->ckpt.shard_received_bytes[static_cast<std::size_t>(i)];
        need(rec <= expected_sz, "download checkpoint offset exceeds shard size");
        auto pp = impl->part_path(i);
        if (rec == 0) {
          if (std::filesystem::exists(pp)) {
            std::error_code ec;
            std::filesystem::remove(pp, ec);
          }
        } else {
          refuse_symlink_if_exists(pp);
          need(std::filesystem::is_regular_file(pp),
               "missing encrypted .part file for persisted download offset");
          const auto disk_sz = std::filesystem::file_size(pp);
          need(disk_sz >= rec, "encrypted .part file truncated below checkpoint offset");
          if (disk_sz > rec) {
            // Crash happened after writing bytes to .part and before checkpoint commit: trim tail!
            std::filesystem::resize_file(pp, rec);
          }
        }
      }
    }
  } else {
    std::filesystem::create_directories(impl->shards_dir());
    write_manifest_file(download_dir / "manifest.bin", manifest);
    impl->ckpt.object_id = manifest.object_id;
    impl->ckpt.shard_received_bytes.fill(0);
    impl->ckpt.shards_verified_mask = 0;
    write_download_ckpt_file(download_dir, impl->ckpt, object_key);
  }
  return ResumableEncryptedDownload{std::move(impl)};
}

const ObjectManifest& ResumableEncryptedDownload::manifest() const noexcept {
  return impl_->manifest;
}

DownloadCheckpoint ResumableEncryptedDownload::checkpoint() const { return impl_->ckpt; }

std::uint64_t ResumableEncryptedDownload::shard_offset(int shard_index) const {
  need(shard_index >= 0 && shard_index < kShardTotal, "shard_index out of range");
  return impl_->ckpt.shard_received_bytes[static_cast<std::size_t>(shard_index)];
}

bool ResumableEncryptedDownload::shard_verified(int shard_index) const {
  need(shard_index >= 0 && shard_index < kShardTotal, "shard_index out of range");
  return (impl_->ckpt.shards_verified_mask & (1U << shard_index)) != 0;
}

int ResumableEncryptedDownload::verified_shard_count() const {
  int cnt = 0;
  for (int i = 0; i < kShardTotal; ++i) {
    if (shard_verified(i)) ++cnt;
  }
  return cnt;
}

void ResumableEncryptedDownload::append_shard_chunk(int shard_index, std::uint64_t offset,
                                                    View encrypted_chunk) {
  need(shard_index >= 0 && shard_index < kShardTotal, "shard_index out of range");
  if (shard_verified(shard_index)) {
    return;  // Already verified and committed; idempotent
  }
  const auto cur = impl_->ckpt.shard_received_bytes[static_cast<std::size_t>(shard_index)];
  const auto target_sz = impl_->manifest.shard_sizes[static_cast<std::size_t>(shard_index)];
  need(offset == cur, "non-contiguous encrypted shard chunk offset");
  need(encrypted_chunk.size() <= target_sz - cur, "encrypted shard chunk overflows shard size");

  auto pp = impl_->part_path(shard_index);
  refuse_symlink_if_exists(pp);
  if (!encrypted_chunk.empty()) {
#if defined(__unix__) || defined(__APPLE__)
    int flags = O_WRONLY | O_CREAT;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd = ::open(pp.c_str(), flags, 0600);
    need(fd >= 0, "cannot open encrypted shard .part file");
    struct stat st {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        static_cast<std::uint64_t>(st.st_size) != cur) {
      ::close(fd);
      fail("encrypted .part file size mismatch before append");
    }
    if (::lseek(fd, static_cast<off_t>(cur), SEEK_SET) != static_cast<off_t>(cur)) {
      ::close(fd);
      fail("lseek failed on encrypted .part file");
    }
    std::size_t sent = 0;
    while (sent < encrypted_chunk.size()) {
      ssize_t n = ::write(fd, encrypted_chunk.data() + sent, encrypted_chunk.size() - sent);
      if (n < 0) {
        if (errno == EINTR) continue;
        ::close(fd);
        fail("write failed on encrypted .part file");
      }
      sent += static_cast<std::size_t>(n);
    }
    if (::fsync(fd) != 0) {
      ::close(fd);
      fail("fsync failed on encrypted .part file");
    }
    ::close(fd);
#else
    std::fstream f(pp, std::ios::in | std::ios::out | std::ios::binary);
    if (!f.is_open()) {
      f.open(pp, std::ios::out | std::ios::binary | std::ios::trunc);
    }
    need(f.is_open(), "cannot open encrypted .part file");
    f.seekp(0, std::ios::end);
    need(static_cast<std::uint64_t>(f.tellp()) == cur, "encrypted .part size mismatch");
    f.write(reinterpret_cast<const char*>(encrypted_chunk.data()),
            static_cast<std::streamsize>(encrypted_chunk.size()));
    f.flush();
    need(static_cast<bool>(f), "write failed on encrypted .part file");
    f.close();
#endif
  }

  const std::uint64_t new_off = cur + encrypted_chunk.size();
  impl_->ckpt.shard_received_bytes[static_cast<std::size_t>(shard_index)] = new_off;

  if (new_off == target_sz) {
    std::uint64_t got_sz = 0;
    const auto got_hash = hash_file_streaming(pp, &got_sz);
    if (got_sz != target_sz ||
        CRYPTO_memcmp(got_hash.data(),
                      impl_->manifest.shard_sha256[static_cast<std::size_t>(shard_index)].data(),
                      32) != 0) {
      // Corrupt encrypted download: purge .part, reset offset to 0, persist checkpoint, fail closed.
      std::error_code ec;
      std::filesystem::remove(pp, ec);
      impl_->ckpt.shard_received_bytes[static_cast<std::size_t>(shard_index)] = 0;
      write_download_ckpt_file(impl_->dir, impl_->ckpt, impl_->key);
      fail("downloaded shard SHA-256 mismatch; purged corrupt partial");
    }
    auto fin = impl_->final_path(shard_index);
    refuse_symlink_if_exists(fin);
    std::filesystem::rename(pp, fin);
    sync_parent_dir(fin);
    impl_->ckpt.shards_verified_mask |= static_cast<std::uint8_t>(1U << shard_index);
  }
  write_download_ckpt_file(impl_->dir, impl_->ckpt, impl_->key);
}

ObjectManifest ResumableEncryptedDownload::finalize_and_open(const std::filesystem::path& dest_path,
                                                             const StreamOptions& options) {
  std::array<int, kShardNeed> chosen{};
  int count = 0;
  for (int i = 0; i < kShardTotal && count < kShardNeed; ++i) {
    if (shard_verified(i)) {
      chosen[static_cast<std::size_t>(count++)] = i;
    }
  }
  need(count == kShardNeed, "need at least 3 verified encrypted shards before reconstruction");
  return reconstruct_and_open(impl_->shards_dir(), impl_->dir / "manifest.bin", impl_->key, chosen,
                              dest_path, options);
}

ObjectManifest open_sealed(const std::filesystem::path& object_dir, View object_key,
                           const std::filesystem::path& dest_path,
                           const StreamOptions& options) {
  validate_options(options);
  need(std::filesystem::exists(object_dir / "ready"), "object directory not ready");
  auto manifest = read_manifest_file(object_dir / "manifest.bin", object_key);
  decrypt_to_staged_and_publish(object_dir / "object.ct", manifest, object_key, dest_path,
                                options);
  return manifest;
}

// Complete authentication precedes release. No destination or staging file is opened.
crypto::Secret reconstruct_in_memory(std::span<const View, kShardNeed> shards,
                                     const ObjectManifest& manifest, View object_key,
                                     std::span<const int, kShardNeed> available_shards) {
  need(object_key.size() == 32, "object_key must be 32 bytes");
  verify_manifest(manifest, object_key);
  need(manifest.ciphertext_size >= kTinkHeaderBytes + kTinkTagBytes &&
       manifest.ciphertext_size <= crypto::record_limit &&
       manifest.plaintext_size <= crypto::record_limit, "volatile object size");
  struct Buffer {
    crypto::Secret data;
    std::size_t used = 0, offset = 0;
    void write_all(const Byte* p, std::size_t n) {
      need(n <= data.view().size() - used, "volatile output overflow");
      std::copy_n(p, n, data.writable().data() + used);
      used += n;
    }
    std::size_t read_some(Byte* p, std::size_t n) {
      n = std::min(n, used - offset);
      std::copy_n(data.view().data() + offset, n, p);
      offset += n;
      return n;
    }
    void sync_and_close() { need(used == data.view().size(), "volatile output incomplete"); }
  };
  Buffer ciphertext{crypto::Secret(static_cast<std::size_t>(manifest.ciphertext_size))};
  struct Reader {
    View unread;
    std::size_t read_some(Byte* p, std::size_t n) {
      n = std::min(n, unread.size());
      std::copy_n(unread.begin(), n, p);
      unread = unread.subspan(n);
      return n;
    }
  };
  auto open_shard = [&](int k, int, std::uint64_t& size) {
    const auto v = shards[static_cast<std::size_t>(k)];
    size = v.size();
    return Reader{v};
  };
  reconstruct_to(open_shard, manifest, available_shards, ciphertext);
  Buffer plaintext{crypto::Secret(static_cast<std::size_t>(manifest.plaintext_size))};
  Digest plain{}, cipher{};
  std::uint64_t size = 0;
  decrypt_segments(ciphertext, plaintext, manifest.ciphertext_size, object_key,
                   object_associated_data(manifest.object_id), &plain, &cipher, &size);
  need(size == manifest.plaintext_size && crypto::ct_equal(plain, manifest.plaintext_sha256) &&
       crypto::ct_equal(cipher, manifest.ciphertext_sha256), "volatile object mismatch");
  return std::move(plaintext.data);
}

ObjectManifest reconstruct_and_open(const std::filesystem::path& shard_dir,
                                    const std::filesystem::path& manifest_path, View object_key,
                                    std::span<const int, kShardNeed> available_shards,
                                    const std::filesystem::path& dest_path,
                                    const StreamOptions& options) {
  validate_options(options);
  auto manifest = read_manifest_file(manifest_path, object_key);

  auto parent = dest_path.has_parent_path() ? dest_path.parent_path() : std::filesystem::path(".");
  if (!parent.empty()) {
    std::filesystem::create_directories(parent);
  }
  auto tmp_ct = parent / (".stage-reconstruct-" + random_hex(12) + ".ct");
  struct CleanupCt {
    const std::filesystem::path& p;
    ~CleanupCt() {
      std::error_code ec;
      std::filesystem::remove(p, ec);
    }
  } cleanup_ct{tmp_ct};

  stripe_reconstruct_ciphertext(shard_dir, manifest, available_shards, tmp_ct);
  decrypt_to_staged_and_publish(tmp_ct, manifest, object_key, dest_path, options);
  return manifest;
}

void repair_missing_shards(const std::filesystem::path& shard_dir,
                           const std::filesystem::path& manifest_path, View object_key,
                           std::span<const int, kShardNeed> available_shards) {
  auto manifest = read_manifest_file(manifest_path, object_key);
  const auto inv = invert_rs_submatrix(available_shards);
  const std::uint32_t chunk = manifest.stripe_chunk_bytes;
  // read_manifest_file already checked that all five sizes match the exact layout.
  const auto expected_shard_size = manifest.shard_sizes.front();

  std::array<bool, kShardTotal> is_avail{};
  std::array<ScopedFile, kShardNeed> in_files{};
  std::array<MdCtxPtr, kShardNeed> in_hashes{};
  for (int k = 0; k < kShardNeed; ++k) {
    const int idx = available_shards[static_cast<std::size_t>(k)];
    is_avail[static_cast<std::size_t>(idx)] = true;
    std::uint64_t sz = 0;
    in_files[static_cast<std::size_t>(k)] = open_regular_readonly(shard_file_path(shard_dir, idx), sz);
    need(sz == expected_shard_size &&
             sz == manifest.shard_sizes[static_cast<std::size_t>(idx)],
         "available shard size mismatch");
    in_hashes[static_cast<std::size_t>(k)] = make_sha256();
  }

  std::vector<int> missing;
  for (int i = 0; i < kShardTotal; ++i) {
    if (!is_avail[static_cast<std::size_t>(i)]) missing.push_back(i);
  }
  if (missing.empty()) return;

  // Compute direct repair matrix rows: R_m = G[m] * inv (3-byte linear combination of available).
  const auto& g = gf256();
  std::vector<std::array<Byte, 3>> repair_rows(missing.size());
  std::vector<std::filesystem::path> tmp_paths(missing.size());
  std::vector<ScopedFile> out_files(missing.size());
  std::vector<MdCtxPtr> out_hashes(missing.size());
  const std::string tag = random_hex(8);
  bool success = false;
  struct Cleanup {
    std::vector<std::filesystem::path>& paths;
    std::vector<ScopedFile>& files;
    bool& ok;
    ~Cleanup() {
      if (!ok) {
        for (std::size_t i = 0; i < paths.size(); ++i) {
          files[i].close_quiet();
          if (!paths[i].empty()) {
            std::error_code ec;
            std::filesystem::remove(paths[i], ec);
          }
        }
      }
    }
  } cleanup{tmp_paths, out_files, success};

  for (std::size_t m = 0; m < missing.size(); ++m) {
    const int target = missing[m];
    const auto& grow = kRsGenerator[static_cast<std::size_t>(target)];
    for (int col = 0; col < 3; ++col) {
      repair_rows[m][static_cast<std::size_t>(col)] = static_cast<Byte>(
          g.mul[grow[0]][inv[0][static_cast<std::size_t>(col)]] ^
          g.mul[grow[1]][inv[1][static_cast<std::size_t>(col)]] ^
          g.mul[grow[2]][inv[2][static_cast<std::size_t>(col)]]);
    }
    tmp_paths[m] = shard_dir / (".tmp-repair-" + std::to_string(target) + "-" + tag);
    out_files[m] = open_exclusive_write(tmp_paths[m]);
    out_hashes[m] = make_sha256();
  }

  std::array<Bytes, kShardNeed> in_bufs = {Bytes(chunk), Bytes(chunk), Bytes(chunk)};
  Bytes out_buf(chunk);
  for (std::uint64_t s = 0; s < manifest.stripe_count; ++s) {
    for (int k = 0; k < kShardNeed; ++k) {
      need(in_files[static_cast<std::size_t>(k)].read_some(
               in_bufs[static_cast<std::size_t>(k)].data(), chunk) == chunk,
           "short read during shard repair");
      sha256_update(in_hashes[static_cast<std::size_t>(k)].get(),
                    in_bufs[static_cast<std::size_t>(k)].data(), chunk);
    }
    for (std::size_t m = 0; m < missing.size(); ++m) {
      rs_linear_combine(out_buf.data(), chunk, in_bufs[0].data(), in_bufs[1].data(),
                        in_bufs[2].data(), repair_rows[m][0], repair_rows[m][1],
                        repair_rows[m][2]);
      out_files[m].write_all(out_buf.data(), chunk);
      sha256_update(out_hashes[m].get(), out_buf.data(), chunk);
    }
  }

  for (int k = 0; k < kShardNeed; ++k) {
    const int idx = available_shards[static_cast<std::size_t>(k)];
    const Digest got = sha256_final(in_hashes[static_cast<std::size_t>(k)].get());
    need(CRYPTO_memcmp(got.data(), manifest.shard_sha256[static_cast<std::size_t>(idx)].data(),
                       got.size()) == 0,
         "source shard integrity failed during repair");
  }
  for (std::size_t m = 0; m < missing.size(); ++m) {
    const int target = missing[m];
    const Digest got = sha256_final(out_hashes[m].get());
    need(CRYPTO_memcmp(got.data(), manifest.shard_sha256[static_cast<std::size_t>(target)].data(),
                       got.size()) == 0,
         "repaired shard SHA-256 mismatch");
    out_files[m].sync_and_close();
  }
  for (std::size_t m = 0; m < missing.size(); ++m) {
    auto dest = shard_file_path(shard_dir, missing[m]);
    refuse_symlink_if_exists(dest);
    std::filesystem::rename(tmp_paths[m], dest);
  }
  sync_parent_dir(shard_file_path(shard_dir, missing[0]));
  success = true;
}

StorageAmplification compute_amplification(const ObjectManifest& manifest) {
  StorageAmplification a{};
  a.plaintext_bytes = manifest.plaintext_size;
  a.ciphertext_bytes = manifest.ciphertext_size;
  for (int i = 0; i < kShardTotal; ++i) {
    a.total_shard_bytes += manifest.shard_sizes[static_cast<std::size_t>(i)];
  }
  if (a.plaintext_bytes > 0) {
    a.ciphertext_ratio =
        static_cast<double>(a.ciphertext_bytes) / static_cast<double>(a.plaintext_bytes);
    a.shard_ratio =
        static_cast<double>(a.total_shard_bytes) / static_cast<double>(a.plaintext_bytes);
  }
  return a;
}

}  // namespace sealed::streaming_files
