#include "tink/config/global_registry.h"
#include "tink/keyset_handle.h"
#include "tink/streaming_aead.h"
#include "tink/streamingaead/streaming_aead_config.h"
#include "tink/streamingaead/streaming_aead_key_templates.h"
#include "tink/subtle/aes_gcm_hkdf_streaming.h"
#include "tink/subtle/common_enums.h"
#include "tink/util/file_input_stream.h"
#include "tink/util/file_output_stream.h"
#include "tink/util/secret_data.h"

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <string>
#include <string_view>
#include <vector>

#if defined(__unix__) || defined(__APPLE__)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace {

constexpr std::uint64_t kMaxPlaintextBytes = 4294967296ULL;  // 4 GiB exact
constexpr int kSegmentCiphertextBytes = 1048576;             // 1 MiB (AES256_GCM_HKDF_1MB)
constexpr int kDerivedKeyBytes = 32;
constexpr int kStreamBufferBytes = 262144;                   // 256 KiB bounded I/O buffer
constexpr std::uint32_t kMaxAadBytes = 4096;
constexpr char kPipeMagic[4] = {'S', 'T', 'N', 'K'};
constexpr std::uint8_t kPipeVersion = 1;
constexpr char kReportMagic[4] = {'S', 'T', 'N', 'R'};
constexpr std::uint8_t kReportVersion = 1;

int run_probe() {
  auto st = crypto::tink::StreamingAeadConfig::Register();
  if (!st.ok()) {
    std::cerr << st.message() << '\n';
    return 1;
  }
  auto kh = crypto::tink::KeysetHandle::GenerateNew(
      crypto::tink::StreamingAeadKeyTemplates::Aes256GcmHkdf1MB(),
      crypto::tink::KeyGenConfigGlobalRegistry());
  if (!kh.ok()) {
    std::cerr << kh.status().message() << '\n';
    return 2;
  }
  auto saead =
      (*kh)->GetPrimitive<crypto::tink::StreamingAead>(crypto::tink::ConfigGlobalRegistry());
  if (!saead.ok()) {
    std::cerr << saead.status().message() << '\n';
    return 3;
  }
  std::cout << "tink-openssl-probe-ok template=Aes256GcmHkdf1MB openssl_header="
            << OPENSSL_VERSION_TEXT << '\n';
  return 0;
}

#if defined(__unix__) || defined(__APPLE__)

bool read_exact_fd(int fd, std::uint8_t* dst, std::size_t len) {
  std::size_t got = 0;
  while (got < len) {
    ssize_t n = ::read(fd, dst + got, len - got);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) return false;
    got += static_cast<std::size_t>(n);
  }
  return true;
}

bool write_exact_fd(int fd, const void* src, std::size_t len) {
  const auto* p = static_cast<const std::uint8_t*>(src);
  std::size_t sent = 0;
  while (sent < len) {
    ssize_t n = ::write(fd, p + sent, len - sent);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    sent += static_cast<std::size_t>(n);
  }
  return true;
}

void put_be64(std::uint8_t* dst, std::uint64_t v) {
  for (int i = 0; i < 8; ++i) {
    dst[i] = static_cast<std::uint8_t>((v >> ((7 - i) * 8)) & 0xffU);
  }
}

// Emits exact 53-byte digest report on STDOUT_FILENO so the parent verifies the EXACT bytes
// consumed/emitted inside the single-pass stream without TOCTOU re-reads:
//   "STNR" (4B) || version=1 (1B) || be64(plain_bytes) (8B) || plain_sha256 (32B) ||
//   be64(ct_bytes) (8B)
bool emit_digest_report(std::uint64_t plain_bytes, const std::uint8_t plain_sha256[32],
                        std::uint64_t ct_bytes) {
  std::uint8_t pkt[4 + 1 + 8 + 32 + 8]{};
  std::memcpy(pkt, kReportMagic, 4);
  pkt[4] = kReportVersion;
  put_be64(pkt + 5, plain_bytes);
  std::memcpy(pkt + 13, plain_sha256, 32);
  put_be64(pkt + 45, ct_bytes);
  return write_exact_fd(STDOUT_FILENO, pkt, sizeof(pkt));
}

struct MdCtxDeleter {
  void operator()(EVP_MD_CTX* p) const { EVP_MD_CTX_free(p); }
};
using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, MdCtxDeleter>;

struct ControlPacket {
  std::uint8_t ikm[32]{};
  std::string aad;

  ~ControlPacket() {
    OPENSSL_cleanse(ikm, sizeof(ikm));
    if (!aad.empty()) {
      OPENSSL_cleanse(aad.data(), aad.size());
    }
  }
};

// Reads key + AAD exclusively from stdin pipe (never argv, env, or disk).
// Format: "STNK" (4B) || version=1 (1B) || ikm (32B) || be32(aad_len) (4B) || aad.
bool read_control_stdin(ControlPacket& out) {
  std::uint8_t header[4 + 1 + 32 + 4]{};
  if (!read_exact_fd(STDIN_FILENO, header, sizeof(header))) {
    OPENSSL_cleanse(header, sizeof(header));
    std::cerr << "tink-helper: failed reading control header from stdin\n";
    return false;
  }
  if (std::memcmp(header, kPipeMagic, 4) != 0 || header[4] != kPipeVersion) {
    OPENSSL_cleanse(header, sizeof(header));
    std::cerr << "tink-helper: invalid control magic or version\n";
    return false;
  }
  std::memcpy(out.ikm, header + 5, 32);
  const std::uint32_t aad_len =
      (static_cast<std::uint32_t>(header[37]) << 24) |
      (static_cast<std::uint32_t>(header[38]) << 16) |
      (static_cast<std::uint32_t>(header[39]) << 8) |
      static_cast<std::uint32_t>(header[40]);
  OPENSSL_cleanse(header, sizeof(header));
  if (aad_len > kMaxAadBytes) {
    std::cerr << "tink-helper: AAD exceeds bound\n";
    return false;
  }
  out.aad.resize(aad_len);
  if (aad_len > 0 &&
      !read_exact_fd(STDIN_FILENO, reinterpret_cast<std::uint8_t*>(out.aad.data()), aad_len)) {
    std::cerr << "tink-helper: truncated AAD on stdin\n";
    return false;
  }
  // Ensure no trailing control bytes.
  std::uint8_t extra = 0;
  ssize_t trailing = ::read(STDIN_FILENO, &extra, 1);
  if (trailing > 0) {
    std::cerr << "tink-helper: unexpected trailing bytes on stdin\n";
    return false;
  }
  return true;
}

absl::StatusOr<std::unique_ptr<crypto::tink::subtle::AesGcmHkdfStreaming>> make_streaming(
    const ControlPacket& ctrl) {
  crypto::tink::subtle::AesGcmHkdfStreaming::Params params;
  params.ikm = crypto::tink::util::SecretDataFromStringView(
      absl::string_view(reinterpret_cast<const char*>(ctrl.ikm), sizeof(ctrl.ikm)));
  params.hkdf_hash = crypto::tink::subtle::SHA256;
  params.derived_key_size = kDerivedKeyBytes;
  params.ciphertext_segment_size = kSegmentCiphertextBytes;
  params.ciphertext_offset = 0;
  return crypto::tink::subtle::AesGcmHkdfStreaming::New(std::move(params));
}

int open_regular_readonly(const char* path, std::uint64_t& out_size) {
  int flags = O_RDONLY;
#ifdef O_NOFOLLOW
  flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
  flags |= O_CLOEXEC;
#endif
  int fd = ::open(path, flags);
  if (fd < 0) return -1;
  struct stat st {};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    ::close(fd);
    return -1;
  }
  out_size = static_cast<std::uint64_t>(st.st_size);
  return fd;
}

int open_exclusive_output(const char* path) {
  int flags = O_WRONLY | O_CREAT | O_EXCL;
#ifdef O_NOFOLLOW
  flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
  flags |= O_CLOEXEC;
#endif
  return ::open(path, flags, 0600);
}

int run_encrypt(const char* in_path, const char* out_path) {
  ControlPacket ctrl;
  if (!read_control_stdin(ctrl)) return 10;

  std::uint64_t in_size = 0;
  int in_fd = open_regular_readonly(in_path, in_size);
  if (in_fd < 0) {
    std::cerr << "tink-helper: failed opening input file (must be regular non-symlink)\n";
    return 11;
  }
  if (in_size > kMaxPlaintextBytes) {
    ::close(in_fd);
    std::cerr << "tink-helper: plaintext exceeds 4 GiB ceiling\n";
    return 12;
  }

  int out_fd = open_exclusive_output(out_path);
  if (out_fd < 0) {
    ::close(in_fd);
    std::cerr << "tink-helper: failed creating exclusive output file\n";
    return 13;
  }

  auto fail_cleanup = [&](int code, const std::string& msg) {
    if (in_fd >= 0) ::close(in_fd);
    ::unlink(out_path);
    std::cerr << "tink-helper: " << msg << '\n';
    return code;
  };

  MdCtxPtr plain_md(EVP_MD_CTX_new());
  if (!plain_md || EVP_DigestInit_ex(plain_md.get(), EVP_sha256(), nullptr) != 1) {
    ::close(out_fd);
    return fail_cleanup(14, "sha256 init failed");
  }

  auto streaming = make_streaming(ctrl);
  if (!streaming.ok()) {
    ::close(out_fd);
    return fail_cleanup(14, std::string(streaming.status().message()));
  }

  // Keep a dup'd fd so we can fsync and fstat exact written size after FileOutputStream closes.
  int sync_fd = ::dup(out_fd);
  if (sync_fd < 0) {
    ::close(out_fd);
    return fail_cleanup(15, "dup failed");
  }

  auto out_stream = std::make_unique<crypto::tink::util::FileOutputStream>(out_fd, kStreamBufferBytes);
  auto enc_stream_or = (*streaming)->NewEncryptingStream(std::move(out_stream), ctrl.aad);
  if (!enc_stream_or.ok()) {
    ::close(sync_fd);
    return fail_cleanup(16, std::string(enc_stream_or.status().message()));
  }
  auto enc_stream = std::move(*enc_stream_or);

  std::vector<std::uint8_t> buf(kStreamBufferBytes);
  std::uint64_t total_read = 0;
  while (true) {
    ssize_t n = ::read(in_fd, buf.data(), buf.size());
    if (n < 0) {
      if (errno == EINTR) continue;
      ::close(sync_fd);
      return fail_cleanup(17, "input read error");
    }
    if (n == 0) break;
    total_read += static_cast<std::uint64_t>(n);
    if (total_read > kMaxPlaintextBytes) {
      ::close(sync_fd);
      return fail_cleanup(18, "input grew beyond 4 GiB ceiling during streaming");
    }
    if (EVP_DigestUpdate(plain_md.get(), buf.data(), static_cast<std::size_t>(n)) != 1) {
      ::close(sync_fd);
      return fail_cleanup(18, "sha256 update failed");
    }
    std::size_t off = 0;
    const std::size_t chunk = static_cast<std::size_t>(n);
    while (off < chunk) {
      void* out_buf = nullptr;
      auto next = enc_stream->Next(&out_buf);
      if (!next.ok()) {
        ::close(sync_fd);
        return fail_cleanup(19, std::string(next.status().message()));
      }
      const std::size_t avail = static_cast<std::size_t>(*next);
      const std::size_t take = std::min(avail, chunk - off);
      std::memcpy(out_buf, buf.data() + off, take);
      off += take;
      if (avail > take) {
        enc_stream->BackUp(static_cast<int>(avail - take));
      }
    }
  }

  auto close_st = enc_stream->Close();
  enc_stream.reset();
  if (!close_st.ok()) {
    ::close(sync_fd);
    return fail_cleanup(20, std::string(close_st.message()));
  }
  if (::fsync(sync_fd) != 0) {
    ::close(sync_fd);
    return fail_cleanup(21, "fsync failed");
  }
  struct stat out_st {};
  if (::fstat(sync_fd, &out_st) != 0) {
    ::close(sync_fd);
    return fail_cleanup(22, "fstat output failed");
  }
  const std::uint64_t ct_bytes = static_cast<std::uint64_t>(out_st.st_size);
  ::close(sync_fd);
  ::close(in_fd);
  in_fd = -1;

  std::uint8_t plain_sha[32]{};
  unsigned int dlen = 0;
  if (EVP_DigestFinal_ex(plain_md.get(), plain_sha, &dlen) != 1 || dlen != 32) {
    ::unlink(out_path);
    std::cerr << "tink-helper: sha256 final failed\n";
    return 23;
  }
  if (!emit_digest_report(total_read, plain_sha, ct_bytes)) {
    ::unlink(out_path);
    std::cerr << "tink-helper: failed writing digest report to stdout\n";
    return 24;
  }
  return 0;
}

int run_decrypt(const char* in_path, const char* out_path) {
  ControlPacket ctrl;
  if (!read_control_stdin(ctrl)) return 30;

  std::uint64_t in_size = 0;
  int in_fd = open_regular_readonly(in_path, in_size);
  if (in_fd < 0) {
    std::cerr << "tink-helper: failed opening ciphertext file\n";
    return 31;
  }
  int out_fd = open_exclusive_output(out_path);
  if (out_fd < 0) {
    ::close(in_fd);
    std::cerr << "tink-helper: failed creating exclusive plaintext output\n";
    return 32;
  }

  auto fail_cleanup = [&](int code, const std::string& msg) {
    if (out_fd >= 0) ::close(out_fd);
    ::unlink(out_path);
    std::cerr << "tink-helper: " << msg << '\n';
    return code;
  };

  MdCtxPtr plain_md(EVP_MD_CTX_new());
  if (!plain_md || EVP_DigestInit_ex(plain_md.get(), EVP_sha256(), nullptr) != 1) {
    ::close(in_fd);
    return fail_cleanup(33, "sha256 init failed");
  }

  auto streaming = make_streaming(ctrl);
  if (!streaming.ok()) {
    ::close(in_fd);
    return fail_cleanup(33, std::string(streaming.status().message()));
  }

  auto in_stream_raw =
      std::make_unique<crypto::tink::util::FileInputStream>(in_fd, kStreamBufferBytes);
  auto* in_stream_ptr = in_stream_raw.get();
  auto dec_stream_or = (*streaming)->NewDecryptingStream(std::move(in_stream_raw), ctrl.aad);
  if (!dec_stream_or.ok()) {
    return fail_cleanup(34, std::string(dec_stream_or.status().message()));
  }
  auto dec_stream = std::move(*dec_stream_or);

  std::uint64_t total_plain = 0;
  while (true) {
    const void* data = nullptr;
    auto next = dec_stream->Next(&data);
    if (next.status().code() == absl::StatusCode::kOutOfRange) {
      break;
    }
    if (!next.ok()) {
      return fail_cleanup(35, std::string(next.status().message()));
    }
    const int n = *next;
    if (n < 0) {
      return fail_cleanup(36, "negative read from decrypting stream");
    }
    total_plain += static_cast<std::uint64_t>(n);
    if (total_plain > kMaxPlaintextBytes) {
      return fail_cleanup(37, "decrypted plaintext exceeds 4 GiB ceiling");
    }
    if (n > 0) {
      if (EVP_DigestUpdate(plain_md.get(), data, static_cast<std::size_t>(n)) != 1) {
        return fail_cleanup(38, "sha256 update failed");
      }
      if (!write_exact_fd(out_fd, data, static_cast<std::size_t>(n))) {
        return fail_cleanup(38, "plaintext write error");
      }
    }
  }

  // Strict trailing-byte rejection: verify the underlying FileInputStream reached exact EOF.
  if (static_cast<std::uint64_t>(in_stream_ptr->Position()) != in_size) {
    return fail_cleanup(39, "trailing unauthenticated bytes after final Tink segment");
  }

  dec_stream.reset();
  if (::fsync(out_fd) != 0) {
    return fail_cleanup(40, "plaintext fsync failed");
  }
  ::close(out_fd);
  out_fd = -1;

  std::uint8_t plain_sha[32]{};
  unsigned int dlen = 0;
  if (EVP_DigestFinal_ex(plain_md.get(), plain_sha, &dlen) != 1 || dlen != 32) {
    ::unlink(out_path);
    std::cerr << "tink-helper: sha256 final failed\n";
    return 41;
  }
  if (!emit_digest_report(total_plain, plain_sha, in_size)) {
    ::unlink(out_path);
    std::cerr << "tink-helper: failed writing digest report to stdout\n";
    return 42;
  }
  return 0;
}

#endif  // __unix__ || __APPLE__

}  // namespace

int main(int argc, char** argv) {
  if (argc <= 1 || std::string_view(argv[1]) == "probe") {
    return run_probe();
  }
#if defined(__unix__) || defined(__APPLE__)
  if (argc == 4 && std::string_view(argv[1]) == "encrypt") {
    return run_encrypt(argv[2], argv[3]);
  }
  if (argc == 4 && std::string_view(argv[1]) == "decrypt") {
    return run_decrypt(argv[2], argv[3]);
  }
#endif
  std::cerr << "usage: sealed-tink-stream-helper [probe | encrypt <in> <out> | decrypt <in> <out>]\n";
  return 64;
}
