#include "sealed/platform.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/sha.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__APPLE__) && defined(SEALED_HAVE_KEYCHAIN)
#include <Security/Security.h>
#endif

namespace sealed::platform {
namespace {

constexpr Byte kWrapMagic[4] = {'S', 'L', 'W', 'K'};
constexpr Byte kWrapVersion = 2;
constexpr Byte kKdfNone = 0;
constexpr Byte kKdfArgon2id = 1;
// Header layout (36 bytes, all authenticated as GCM AAD):
//   [0..3]   "SLWK"
//   [4]      version (2)
//   [5]      ProtectorKind
//   [6]      kdf_alg (1=Argon2id, 0=none for OS keychain)
//   [7]      WrapPurpose (1=vault_keys, 2=history_backup_key)
//   [8..11]  mem_kib (BE u32)
//   [12..15] iterations (BE u32)
//   [16..19] lanes (BE u32)
//   [20..35] salt (16 bytes; zero for keychain)
constexpr std::size_t kHeaderSize = 36;
constexpr std::size_t kNonceSize = 12;
constexpr std::size_t kTagSize = 16;
constexpr std::size_t kVaultPayloadSize = 64;   // active(32) || history(32)
constexpr std::size_t kBackupPayloadSize = 80;  // backup_key(32) || db_sha256(32) || backup_id(16)

[[noreturn]] void fail(const char* why) { throw std::runtime_error(why); }
void need(bool ok, const char* why) {
  if (!ok) {
    fail(why);
  }
}

void append_bytes(Bytes& out, View v) { out.insert(out.end(), v.begin(), v.end()); }

void append_u32_be(Bytes& out, std::uint32_t v) {
  out.push_back(static_cast<Byte>((v >> 24) & 0xff));
  out.push_back(static_cast<Byte>((v >> 16) & 0xff));
  out.push_back(static_cast<Byte>((v >> 8) & 0xff));
  out.push_back(static_cast<Byte>(v & 0xff));
}

std::uint32_t read_u32_be(View v, std::size_t offset) {
  need(offset + 4 <= v.size(), "u32 bounds");
  return (static_cast<std::uint32_t>(v[offset]) << 24) |
         (static_cast<std::uint32_t>(v[offset + 1]) << 16) |
         (static_cast<std::uint32_t>(v[offset + 2]) << 8) |
         static_cast<std::uint32_t>(v[offset + 3]);
}

void validate_kdf_params(const KdfParams& p) {
  need(p.mem_kib <= kMaxUntrustedMemKib, "kdf mem_kib exceeds maximum bound");
  need(p.iterations >= 1 && p.iterations <= kMaxUntrustedIterations,
       "kdf iterations out of bounds");
  need(p.lanes >= 1 && p.lanes <= kMaxUntrustedLanes, "kdf lanes out of bounds");
  need(p.mem_kib >= kMinProdMemKib, "kdf mem_kib below minimum policy");
  need(p.iterations >= kMinProdIterations, "kdf iterations below minimum policy");
  need(p.lanes >= kMinProdLanes, "kdf lanes below minimum policy");
}

Secret derive_argon2id_key(View passphrase, View salt, const KdfParams& params) {
  need(!passphrase.empty() && passphrase.size() <= kMaxPassphraseBytes, "passphrase bounds");
  need(salt.size() == 16, "salt length");
  validate_kdf_params(params);

  auto* fetched = EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr);
  need(fetched != nullptr, "argon2id unavailable");
  std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)> alg(fetched, &EVP_KDF_free);
  std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)> ctx(EVP_KDF_CTX_new(alg.get()),
                                                                &EVP_KDF_CTX_free);
  need(ctx != nullptr, "argon2id ctx");

  unsigned mem = params.mem_kib;
  unsigned iter = params.iterations;
  unsigned lanes = params.lanes;

  OSSL_PARAM ossl_params[] = {
      OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD,
                                        const_cast<Byte*>(passphrase.data()), passphrase.size()),
      OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<Byte*>(salt.data()),
                                        salt.size()),
      OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ARGON2_MEMCOST, &mem),
      OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &iter),
      OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
      OSSL_PARAM_construct_end()};

  Secret out(32);
  need(EVP_KDF_derive(ctx.get(), out.writable().data(), out.writable().size(), ossl_params) == 1,
       "argon2id derive");
  return out;
}

Bytes build_header(ProtectorKind kind, Byte kdf_alg, WrapPurpose purpose, const KdfParams& params,
                   View salt16) {
  need(salt16.size() == 16, "header salt length");
  Bytes hdr;
  hdr.reserve(kHeaderSize);
  hdr.insert(hdr.end(), kWrapMagic, kWrapMagic + 4);
  hdr.push_back(kWrapVersion);
  hdr.push_back(static_cast<Byte>(kind));
  hdr.push_back(kdf_alg);
  hdr.push_back(static_cast<Byte>(purpose));
  append_u32_be(hdr, params.mem_kib);
  append_u32_be(hdr, params.iterations);
  append_u32_be(hdr, params.lanes);
  append_bytes(hdr, salt16);
  need(hdr.size() == kHeaderSize, "header size");
  return hdr;
}

Bytes seal_envelope(View wrap_key, View header_aad, View plaintext) {
  auto nonce = crypto::random_secret(kNonceSize);
  auto sealed = crypto::seal(wrap_key, nonce.view(), header_aad, plaintext);
  Bytes out;
  out.reserve(header_aad.size() + kNonceSize + sealed.ciphertext.size() + kTagSize);
  append_bytes(out, header_aad);
  append_bytes(out, nonce.view());
  append_bytes(out, sealed.ciphertext);
  append_bytes(out, sealed.tag);
  return out;
}

struct ParsedHeader {
  ProtectorKind kind{};
  Byte kdf_alg = 0;
  WrapPurpose purpose{};
  KdfParams params{};
  View header_aad;
  View salt;
  View nonce;
  View ciphertext;
  View tag;
};

ParsedHeader parse_envelope(View blob, ProtectorKind expected_kind, Byte expected_kdf,
                            WrapPurpose expected_purpose, std::size_t expected_payload_len) {
  if (blob.size() < 4 || std::memcmp(blob.data(), kWrapMagic, 4) != 0) {
    fail("unsupported or legacy unversioned wrap blob");
  }
  const std::size_t expected_total = kHeaderSize + kNonceSize + expected_payload_len + kTagSize;
  need(blob.size() == expected_total, "wrapped envelope size mismatch");
  need(blob[4] == kWrapVersion, "unsupported wrap version");
  need(blob[5] == static_cast<Byte>(expected_kind), "protector kind mismatch");
  need(blob[6] == expected_kdf, "kdf algorithm mismatch");
  need(blob[7] == static_cast<Byte>(expected_purpose), "wrap purpose mismatch");

  ParsedHeader parsed{};
  parsed.kind = expected_kind;
  parsed.kdf_alg = expected_kdf;
  parsed.purpose = expected_purpose;
  parsed.params.mem_kib = read_u32_be(blob, 8);
  parsed.params.iterations = read_u32_be(blob, 12);
  parsed.params.lanes = read_u32_be(blob, 16);
  parsed.header_aad = blob.subspan(0, kHeaderSize);
  parsed.salt = blob.subspan(20, 16);
  parsed.nonce = blob.subspan(kHeaderSize, kNonceSize);
  parsed.ciphertext = blob.subspan(kHeaderSize + kNonceSize, expected_payload_len);
  parsed.tag = blob.subspan(kHeaderSize + kNonceSize + expected_payload_len, kTagSize);
  return parsed;
}

struct FdCloser {
  int fd = -1;
  explicit FdCloser(int f) noexcept : fd(f) {}
  ~FdCloser() {
    if (fd >= 0) {
      ::close(fd);
    }
  }
  FdCloser(const FdCloser&) = delete;
  FdCloser& operator=(const FdCloser&) = delete;
};

std::string random_hex8() {
  auto r = crypto::random_secret(8);
  static constexpr char alphabet[] = "0123456789abcdef";
  std::string out(16, '\0');
  for (std::size_t i = 0; i < 8; ++i) {
    out[2 * i] = alphabet[r.view()[i] >> 4];
    out[2 * i + 1] = alphabet[r.view()[i] & 15];
  }
  return out;
}

}  // namespace

struct Session::Impl {
  bool open = false;
  Secret active{32};
  Secret history{32};
};

Session::Session() : impl_(std::make_unique<Impl>()) {}
Session::~Session() { lock(); }
Session::Session(Session&&) noexcept = default;
Session& Session::operator=(Session&&) noexcept = default;

bool Session::unlocked() const noexcept { return impl_ && impl_->open; }

void Session::unlock(Secret active, Secret history) {
  need(active.view().size() == 32 && history.view().size() == 32, "session key length");
  std::copy(active.view().begin(), active.view().end(), impl_->active.writable().begin());
  std::copy(history.view().begin(), history.view().end(), impl_->history.writable().begin());
  impl_->open = true;
}

void Session::lock() noexcept {
  if (!impl_) {
    return;
  }
  if (impl_->open) {
    OPENSSL_cleanse(impl_->active.writable().data(), impl_->active.writable().size());
    OPENSSL_cleanse(impl_->history.writable().data(), impl_->history.writable().size());
  }
  impl_->open = false;
}

View Session::active_key() const {
  if (!unlocked()) {
    throw LockedError("session locked");
  }
  return impl_->active.view();
}

View Session::history_key() const {
  if (!unlocked()) {
    throw LockedError("session locked");
  }
  return impl_->history.view();
}

WrappedKeys wrap_with_passphrase(View passphrase, View active_key, View history_key,
                                 KdfParams params) {
  need(active_key.size() == 32 && history_key.size() == 32, "vault key length");
  need(CRYPTO_memcmp(active_key.data(), history_key.data(), 32) != 0,
       "distinct active and history keys required");
  auto salt = crypto::random_secret(16);
  auto wrap_key = derive_argon2id_key(passphrase, salt.view(), params);
  auto header = build_header(ProtectorKind::passphrase_wrap, kKdfArgon2id, WrapPurpose::vault_keys,
                             params, salt.view());
  Secret plaintext(kVaultPayloadSize);
  std::copy(active_key.begin(), active_key.end(), plaintext.writable().begin());
  std::copy(history_key.begin(), history_key.end(), plaintext.writable().begin() + 32);
  WrappedKeys out;
  out.kind = ProtectorKind::passphrase_wrap;
  out.blob = seal_envelope(wrap_key.view(), header, plaintext.view());
  return out;
}

void unwrap_with_passphrase(View passphrase, const WrappedKeys& wrapped, Secret& active_out,
                            Secret& history_out) {
  need(wrapped.kind == ProtectorKind::passphrase_wrap, "wrong protector kind");
  const auto parsed = parse_envelope(wrapped.blob, ProtectorKind::passphrase_wrap, kKdfArgon2id,
                                     WrapPurpose::vault_keys, kVaultPayloadSize);
  auto wrap_key = derive_argon2id_key(passphrase, parsed.salt, parsed.params);
  auto plain = crypto::open(wrap_key.view(), parsed.nonce, parsed.header_aad, parsed.ciphertext,
                            parsed.tag);
  need(plain.view().size() == kVaultPayloadSize, "unwrapped length");
  active_out = Secret(32);
  history_out = Secret(32);
  std::copy_n(plain.view().begin(), 32, active_out.writable().begin());
  std::copy_n(plain.view().begin() + 32, 32, history_out.writable().begin());
}

Bytes wrap_backup_key(View passphrase, View backup_key, View db_sha256, View backup_id,
                      KdfParams params) {
  need(backup_key.size() == 32, "backup key length");
  need(db_sha256.size() == 32, "backup db sha256 length");
  need(backup_id.size() == 16, "backup id length");
  auto salt = crypto::random_secret(16);
  auto wrap_key = derive_argon2id_key(passphrase, salt.view(), params);
  auto header = build_header(ProtectorKind::passphrase_wrap, kKdfArgon2id,
                             WrapPurpose::history_backup_key, params, salt.view());
  Secret plaintext(kBackupPayloadSize);
  std::copy(backup_key.begin(), backup_key.end(), plaintext.writable().begin());
  std::copy(db_sha256.begin(), db_sha256.end(), plaintext.writable().begin() + 32);
  std::copy(backup_id.begin(), backup_id.end(), plaintext.writable().begin() + 64);
  return seal_envelope(wrap_key.view(), header, plaintext.view());
}

BackupWrapPayload unwrap_backup_key(View passphrase, View wrapped_blob) {
  const auto parsed = parse_envelope(wrapped_blob, ProtectorKind::passphrase_wrap, kKdfArgon2id,
                                     WrapPurpose::history_backup_key, kBackupPayloadSize);
  auto wrap_key = derive_argon2id_key(passphrase, parsed.salt, parsed.params);
  auto plain = crypto::open(wrap_key.view(), parsed.nonce, parsed.header_aad, parsed.ciphertext,
                            parsed.tag);
  need(plain.view().size() == kBackupPayloadSize, "backup payload length");
  BackupWrapPayload out;
  std::copy_n(plain.view().begin(), 32, out.backup_key.writable().begin());
  std::copy_n(plain.view().begin() + 32, 32, out.db_sha256.begin());
  std::copy_n(plain.view().begin() + 64, 16, out.backup_id.begin());
  return out;
}

#if defined(__APPLE__) && defined(SEALED_HAVE_KEYCHAIN)

namespace {
struct CfDeleter {
  void operator()(CFTypeRef ref) const noexcept {
    if (ref) {
      CFRelease(ref);
    }
  }
};
using CfHandle = std::unique_ptr<const void, CfDeleter>;

CfHandle make_cf_string(std::string_view s) {
  CfHandle h(CFStringCreateWithBytes(nullptr, reinterpret_cast<const UInt8*>(s.data()),
                                     static_cast<CFIndex>(s.size()), kCFStringEncodingUTF8, false));
  need(h != nullptr, "cfstring");
  return h;
}
}  // namespace

void delete_keychain_item(std::string_view service, std::string_view account) {
  auto svc = make_cf_string(service);
  auto acct = make_cf_string(account);
  const void* keys[] = {kSecClass, kSecAttrService, kSecAttrAccount};
  const void* vals[] = {kSecClassGenericPassword, svc.get(), acct.get()};
  CfHandle query(CFDictionaryCreate(nullptr, keys, vals, 3, &kCFTypeDictionaryKeyCallBacks,
                                    &kCFTypeDictionaryValueCallBacks));
  if (query) {
    SecItemDelete(static_cast<CFDictionaryRef>(query.get()));
  }
}

namespace {
void keychain_store(std::string_view service, std::string_view account, View secret) {
  delete_keychain_item(service, account);
  auto svc = make_cf_string(service);
  auto acct = make_cf_string(account);
  CfHandle data(CFDataCreate(nullptr, secret.data(), static_cast<CFIndex>(secret.size())));
  need(data != nullptr, "cfdata");
  const void* keys[] = {kSecClass, kSecAttrService, kSecAttrAccount, kSecValueData,
                        kSecAttrAccessible};
  const void* vals[] = {kSecClassGenericPassword, svc.get(), acct.get(), data.get(),
                        kSecAttrAccessibleWhenUnlockedThisDeviceOnly};
  CfHandle query(CFDictionaryCreate(nullptr, keys, vals, 5, &kCFTypeDictionaryKeyCallBacks,
                                    &kCFTypeDictionaryValueCallBacks));
  need(query != nullptr, "cfdict");
  need(SecItemAdd(static_cast<CFDictionaryRef>(query.get()), nullptr) == errSecSuccess,
       "keychain add");
}

Secret keychain_load(std::string_view service, std::string_view account) {
  auto svc = make_cf_string(service);
  auto acct = make_cf_string(account);
  const void* keys[] = {kSecClass, kSecAttrService, kSecAttrAccount, kSecReturnData, kSecMatchLimit};
  const void* vals[] = {kSecClassGenericPassword, svc.get(), acct.get(), kCFBooleanTrue,
                        kSecMatchLimitOne};
  CfHandle query(CFDictionaryCreate(nullptr, keys, vals, 5, &kCFTypeDictionaryKeyCallBacks,
                                    &kCFTypeDictionaryValueCallBacks));
  need(query != nullptr, "cfdict");
  CFTypeRef raw_result = nullptr;
  need(SecItemCopyMatching(static_cast<CFDictionaryRef>(query.get()), &raw_result) == errSecSuccess,
       "keychain copy");
  CfHandle result(raw_result);
  auto data = static_cast<CFDataRef>(result.get());
  need(CFDataGetLength(data) == 32, "keychain secret length");
  Secret out(32);
  std::memcpy(out.writable().data(), CFDataGetBytePtr(data), 32);
  return out;
}
}  // namespace

WrappedKeys wrap_with_keychain(std::string_view service, std::string_view account, View active_key,
                               View history_key) {
  need(active_key.size() == 32 && history_key.size() == 32, "vault key length");
  auto wrap = crypto::random_secret(32);
  keychain_store(service, account, wrap.view());
  const std::array<Byte, 16> zero_salt{};
  const KdfParams no_kdf{0, 0, 0};
  auto header = build_header(ProtectorKind::macos_keychain, kKdfNone, WrapPurpose::vault_keys,
                             no_kdf, zero_salt);
  Secret plaintext(kVaultPayloadSize);
  std::copy(active_key.begin(), active_key.end(), plaintext.writable().begin());
  std::copy(history_key.begin(), history_key.end(), plaintext.writable().begin() + 32);
  WrappedKeys out;
  out.kind = ProtectorKind::macos_keychain;
  out.blob = seal_envelope(wrap.view(), header, plaintext.view());
  return out;
}

void unwrap_with_keychain(std::string_view service, std::string_view account,
                          const WrappedKeys& wrapped, Secret& active_out, Secret& history_out) {
  need(wrapped.kind == ProtectorKind::macos_keychain, "wrong protector kind");
  const auto parsed = parse_envelope(wrapped.blob, ProtectorKind::macos_keychain, kKdfNone,
                                     WrapPurpose::vault_keys, kVaultPayloadSize);
  auto wrap = keychain_load(service, account);
  auto plain = crypto::open(wrap.view(), parsed.nonce, parsed.header_aad, parsed.ciphertext,
                            parsed.tag);
  need(plain.view().size() == kVaultPayloadSize, "unwrapped length");
  active_out = Secret(32);
  history_out = Secret(32);
  std::copy_n(plain.view().begin(), 32, active_out.writable().begin());
  std::copy_n(plain.view().begin() + 32, 32, history_out.writable().begin());
}
#endif

std::filesystem::path default_app_data_dir() {
#if defined(__APPLE__)
  const char* home = std::getenv("HOME");
  need(home && *home, "HOME unset");
  return std::filesystem::path(home) / "Library" / "Application Support" / "Sealed";
#else
  if (const char* xdg = std::getenv("XDG_DATA_HOME"); xdg && *xdg) {
    return std::filesystem::path(xdg) / "sealed";
  }
  const char* home = std::getenv("HOME");
  need(home && *home, "HOME unset");
  return std::filesystem::path(home) / ".local" / "share" / "sealed";
#endif
}

void reject_symlink(const std::filesystem::path& path) {
  std::error_code ec;
  const auto st = std::filesystem::symlink_status(path, ec);
  if (!ec && std::filesystem::is_symlink(st)) {
    fail("symlink refused");
  }
}

void ensure_private_dir(const std::filesystem::path& path) {
  reject_symlink(path);
  struct stat st{};
  if (::lstat(path.c_str(), &st) == 0) {
    need(S_ISDIR(st.st_mode), "expected directory");
    need(::chmod(path.c_str(), 0700) == 0, "chmod private dir");
    return;
  }
  need(errno == ENOENT, "stat dir");
  if (path.has_parent_path() && !path.parent_path().empty() &&
      path.parent_path() != path) {
    std::error_code ec;
    if (!std::filesystem::exists(path.parent_path(), ec)) {
      ensure_private_dir(path.parent_path());
    }
  }
  need(::mkdir(path.c_str(), 0700) == 0 || errno == EEXIST, "mkdir private dir");
  reject_symlink(path);
  need(::chmod(path.c_str(), 0700) == 0, "chmod private dir");
}

void create_exclusive_private_dir(const std::filesystem::path& path) {
  reject_symlink(path);
  need(::mkdir(path.c_str(), 0700) == 0, "exclusive private directory already exists or failed");
}

void fsync_dir(const std::filesystem::path& dir) {
  FdCloser fd(::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW));
  if (fd.fd >= 0) {
    ::fsync(fd.fd);
  }
}

void write_private_file_atomic(const std::filesystem::path& path, View bytes) {
  reject_symlink(path);
  const auto parent = path.parent_path();
  need(!parent.empty(), "file parent path");
  reject_symlink(parent);
  const auto tmp = parent / (path.filename().string() + ".tmp-" + random_hex8());
  FdCloser fd(::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600));
  need(fd.fd >= 0, "open exclusive temp file");
  std::size_t off = 0;
  while (off < bytes.size()) {
    const ssize_t n = ::write(fd.fd, bytes.data() + off, bytes.size() - off);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      ::unlink(tmp.c_str());
      fail("write temp file");
    }
    off += static_cast<std::size_t>(n);
  }
  if (::fsync(fd.fd) != 0) {
    ::unlink(tmp.c_str());
    fail("fsync temp file");
  }
  ::close(fd.fd);
  fd.fd = -1;
  if (::rename(tmp.c_str(), path.c_str()) != 0) {
    ::unlink(tmp.c_str());
    fail("atomic rename");
  }
  fsync_dir(parent);
}

Bytes read_private_file_bounded(const std::filesystem::path& path, std::size_t max_bytes) {
  reject_symlink(path);
  FdCloser fd(::open(path.c_str(), O_RDONLY | O_NOFOLLOW));
  need(fd.fd >= 0, "open private file");
  struct stat st{};
  need(::fstat(fd.fd, &st) == 0 && S_ISREG(st.st_mode), "regular file required");
  need(st.st_size >= 0 && static_cast<std::uint64_t>(st.st_size) <= max_bytes,
       "file exceeds size bound");
  Bytes out(static_cast<std::size_t>(st.st_size));
  std::size_t off = 0;
  while (off < out.size()) {
    const ssize_t n = ::read(fd.fd, out.data() + off, out.size() - off);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      fail("read private file");
    }
    if (n == 0) {
      fail("unexpected eof");
    }
    off += static_cast<std::size_t>(n);
  }
  return out;
}

std::array<Byte, 32> sha256_file_nofollow(const std::filesystem::path& path) {
  reject_symlink(path);
  FdCloser fd(::open(path.c_str(), O_RDONLY | O_NOFOLLOW));
  need(fd.fd >= 0, "open file for hash");
  struct stat st{};
  need(::fstat(fd.fd, &st) == 0 && S_ISREG(st.st_mode), "regular file required");
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
  need(ctx != nullptr && EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) == 1, "sha256 init");
  std::array<Byte, 65536> buf{};
  for (;;) {
    const ssize_t n = ::read(fd.fd, buf.data(), buf.size());
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      fail("read hash file");
    }
    if (n == 0) {
      break;
    }
    need(EVP_DigestUpdate(ctx.get(), buf.data(), static_cast<std::size_t>(n)) == 1,
         "sha256 update");
  }
  std::array<Byte, 32> digest{};
  unsigned int out_len = 0;
  need(EVP_DigestFinal_ex(ctx.get(), digest.data(), &out_len) == 1 && out_len == 32,
       "sha256 final");
  return digest;
}

void assert_history_backup_only(const std::filesystem::path& backup_root) {
  reject_symlink(backup_root);
  need(std::filesystem::exists(backup_root) && std::filesystem::is_directory(backup_root),
       "backup directory missing");
  reject_symlink(backup_root / "history-backup.db");
  need(std::filesystem::exists(backup_root / "history-backup.db"), "history backup db missing");
  need(!std::filesystem::exists(backup_root / "active.db"), "active vault in backup");
  need(!std::filesystem::exists(backup_root / "active.sqlite"), "active sqlite in backup");
  need(!std::filesystem::exists(backup_root / "outbox"), "outbox in backup");
  need(!std::filesystem::exists(backup_root / "backup.key"),
       "insecure legacy unwrapped backup.key refused");
}

Bytes encode_opaque_wakeup(const OpaqueWakeup& wake) {
  Bytes out;
  out.push_back(0x01);
  append_bytes(out, wake.token);
  return out;
}

OpaqueWakeup decode_opaque_wakeup(View bytes) {
  need(bytes.size() == 1 + 16 && bytes[0] == 0x01, "wakeup encoding");
  OpaqueWakeup out{};
  std::copy_n(bytes.begin() + 1, 16, out.token.begin());
  return out;
}

std::string protector_name(ProtectorKind kind) {
  switch (kind) {
    case ProtectorKind::development_file:
      return "development_file";
    case ProtectorKind::passphrase_wrap:
      return "passphrase_wrap";
    case ProtectorKind::macos_keychain:
      return "macos_keychain";
  }
  return "unknown";
}

}  // namespace sealed::platform
