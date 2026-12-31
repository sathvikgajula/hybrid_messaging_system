#include "durable_adapter.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <stdexcept>
#include <sys/stat.h>
#include <sys/file.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace {

extern "C" {
struct SealedMlsBuf {
  std::uint8_t* ptr;
  std::size_t len;
};

void sealed_mls_free_buf(SealedMlsBuf buf);

int sealed_mls_init_identity(SealedMlsBuf* out_state, SealedMlsBuf* out_leaf_vk);

int sealed_mls_set_credential(const std::uint8_t* in_state_ptr, std::size_t in_state_len,
                              const std::uint8_t* cred_ptr, std::size_t cred_len,
                              SealedMlsBuf* out_state);

int sealed_mls_create_key_package(const std::uint8_t* in_state_ptr, std::size_t in_state_len,
                                  SealedMlsBuf* out_state, SealedMlsBuf* out_kp);

int sealed_mls_inspect_key_package(const std::uint8_t* kp_ptr, std::size_t kp_len,
                                   SealedMlsBuf* out_cred, SealedMlsBuf* out_leaf_vk);

int sealed_mls_create_group(const std::uint8_t* in_state_ptr, std::size_t in_state_len,
                            const std::uint8_t* gid_ptr, std::size_t gid_len,
                            SealedMlsBuf* out_state, std::uint64_t* out_epoch,
                            SealedMlsBuf* out_epoch_auth);

int sealed_mls_add_members(const std::uint8_t* in_state_ptr, std::size_t in_state_len,
                           const std::uint8_t* gid_ptr, std::size_t gid_len,
                           const std::uint8_t* kps_blob_ptr, std::size_t kps_blob_len,
                           SealedMlsBuf* out_state, SealedMlsBuf* out_commit,
                           SealedMlsBuf* out_welcome, std::uint64_t* out_epoch,
                           SealedMlsBuf* out_epoch_auth);

int sealed_mls_join_welcome(const std::uint8_t* in_state_ptr, std::size_t in_state_len,
                            const std::uint8_t* welcome_ptr, std::size_t welcome_len,
                            SealedMlsBuf* out_state, SealedMlsBuf* out_group_id,
                            std::uint64_t* out_epoch, SealedMlsBuf* out_epoch_auth,
                            SealedMlsBuf* out_members_blob);

int sealed_mls_process_commit(const std::uint8_t* in_state_ptr, std::size_t in_state_len,
                              const std::uint8_t* gid_ptr, std::size_t gid_len,
                              const std::uint8_t* commit_ptr, std::size_t commit_len,
                              SealedMlsBuf* out_state, std::uint64_t* out_epoch,
                              SealedMlsBuf* out_epoch_auth, std::uint8_t* out_active,
                              std::uint8_t* out_changed_membership,
                              SealedMlsBuf* out_sender_cred, SealedMlsBuf* out_members_blob);

int sealed_mls_self_update(const std::uint8_t* in_state_ptr, std::size_t in_state_len,
                           const std::uint8_t* gid_ptr, std::size_t gid_len,
                           SealedMlsBuf* out_state, SealedMlsBuf* out_commit,
                           std::uint64_t* out_epoch, SealedMlsBuf* out_epoch_auth);

int sealed_mls_remove_member(const std::uint8_t* in_state_ptr, std::size_t in_state_len,
                             const std::uint8_t* gid_ptr, std::size_t gid_len,
                             std::uint32_t leaf_index, SealedMlsBuf* out_state,
                             SealedMlsBuf* out_commit, std::uint64_t* out_epoch,
                             SealedMlsBuf* out_epoch_auth);

int sealed_mls_protect_app(const std::uint8_t* in_state_ptr, std::size_t in_state_len,
                           const std::uint8_t* gid_ptr, std::size_t gid_len,
                           const std::uint8_t* pt_ptr, std::size_t pt_len,
                           SealedMlsBuf* out_state, SealedMlsBuf* out_wire);

int sealed_mls_unprotect_app(const std::uint8_t* in_state_ptr, std::size_t in_state_len,
                             const std::uint8_t* gid_ptr, std::size_t gid_len,
                             const std::uint8_t* wire_ptr, std::size_t wire_len,
                             SealedMlsBuf* out_state, SealedMlsBuf* out_pt,
                             SealedMlsBuf* out_sender_cred);

int sealed_mls_retire_fork(const std::uint8_t* state, std::size_t state_len,
                            const std::uint8_t* gid, std::size_t gid_len, SealedMlsBuf* out_state);

int sealed_mls_purge_inactive_group(const std::uint8_t* in_state_ptr, std::size_t in_state_len,
                                    const std::uint8_t* gid_ptr, std::size_t gid_len,
                                    SealedMlsBuf* out_state);

int sealed_mls_group_info(const std::uint8_t* in_state_ptr, std::size_t in_state_len,
                          const std::uint8_t* gid_ptr, std::size_t gid_len,
                          std::uint64_t* out_epoch, SealedMlsBuf* out_epoch_auth,
                          std::uint8_t* out_active, SealedMlsBuf* out_members_blob);
}  // extern "C"

struct OwnedBuf {
  SealedMlsBuf b{nullptr, 0};
  ~OwnedBuf() { sealed_mls_free_buf(b); }
  OwnedBuf() = default;
  OwnedBuf(const OwnedBuf&) = delete;
  OwnedBuf& operator=(const OwnedBuf&) = delete;
  sealed::crypto::Bytes to_bytes() const {
    if (!b.ptr || b.len == 0) return {};
    return sealed::crypto::Bytes(b.ptr, b.ptr + b.len);
  }
};

using sealed::crypto::Byte;
using sealed::crypto::Bytes;
using sealed::crypto::View;

constexpr char kBindingCtx[] = "sealed.v2.mls-leaf-binding.v1";
constexpr char kAccountRootPrefix[] = "sealed.v2.account-root-id.v1:";

void need(bool ok, const char* msg) {
  if (!ok) throw std::runtime_error(msg);
}

void put_u32(Bytes& out, std::uint32_t v) {
  out.push_back(static_cast<Byte>((v >> 24) & 0xff));
  out.push_back(static_cast<Byte>((v >> 16) & 0xff));
  out.push_back(static_cast<Byte>((v >> 8) & 0xff));
  out.push_back(static_cast<Byte>(v & 0xff));
}

void put_u64(Bytes& out, std::uint64_t v) {
  for (int s = 56; s >= 0; s -= 8) {
    out.push_back(static_cast<Byte>((v >> s) & 0xff));
  }
}

void put_blob(Bytes& out, View v) {
  need(v.size() <= 0x7fffffffU, "blob exceeds u32 bound");
  put_u32(out, static_cast<std::uint32_t>(v.size()));
  out.insert(out.end(), v.begin(), v.end());
}

std::uint32_t get_u32(View in, std::size_t& off) {
  need(off + 4 <= in.size(), "truncated u32");
  std::uint32_t v = (static_cast<std::uint32_t>(in[off]) << 24) |
                    (static_cast<std::uint32_t>(in[off + 1]) << 16) |
                    (static_cast<std::uint32_t>(in[off + 2]) << 8) |
                    static_cast<std::uint32_t>(in[off + 3]);
  off += 4;
  return v;
}

Bytes get_blob(View in, std::size_t& off) {
  const auto n = get_u32(in, off);
  need(off + n <= in.size(), "truncated blob");
  Bytes out(in.begin() + static_cast<std::ptrdiff_t>(off),
            in.begin() + static_cast<std::ptrdiff_t>(off + n));
  off += n;
  return out;
}

sealed::client::AccountId compute_account_id(View root_vk) {
  Bytes buf;
  buf.insert(buf.end(), reinterpret_cast<const Byte*>(kAccountRootPrefix),
             reinterpret_cast<const Byte*>(kAccountRootPrefix) + std::strlen(kAccountRootPrefix));
  buf.insert(buf.end(), root_vk.begin(), root_vk.end());
  return sealed::crypto::sha256(buf);
}

Bytes binding_transcript(sealed::research_mls::GroupRole role,
                         const sealed::client::AccountId& account,
                         const sealed::client::DeviceId& device, View leaf_vk) {
  Bytes msg;
  msg.push_back(static_cast<Byte>(role));
  msg.insert(msg.end(), account.begin(), account.end());
  msg.insert(msg.end(), device.begin(), device.end());
  put_blob(msg, leaf_vk);
  return msg;
}

void checkpoint([[maybe_unused]] const char* boundary) {
#ifdef SEALED_MLS_TEST_FAULTS
  const auto* fault = std::getenv("SEALED_MLS_TEST_EXIT");
  if (fault && std::strcmp(fault, boundary) == 0) ::_exit(71);
#endif
}

// The private state directory reserves .lock and .pending beside each SLGS1
// file. At most one unpublished ciphertext exists per cooperating writer set.
class SnapshotLock {
 public:
  explicit SnapshotLock(const fs::path& path)
      : fd_(::open((path.string() + ".lock").c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600)) {
    if (fd_ < 0 || ::flock(fd_, LOCK_EX) != 0) {
      if (fd_ >= 0) ::close(fd_);
      throw std::runtime_error("cannot lock MLS snapshot");
    }
  }
  ~SnapshotLock() { ::close(fd_); }
  SnapshotLock(const SnapshotLock&) = delete;
  SnapshotLock& operator=(const SnapshotLock&) = delete;
  void discard_pending(const fs::path& path) const {
    const auto tmp = path.string() + ".pending";
    struct stat st{};
    if (::lstat(tmp.c_str(), &st) != 0) {
      need(errno == ENOENT, "cannot inspect pending MLS snapshot");
      return;
    }
    need(S_ISREG(st.st_mode) && st.st_nlink == 1 && st.st_uid == ::geteuid() &&
         (st.st_mode & 077) == 0 && ::unlink(tmp.c_str()) == 0, "unexpected pending MLS snapshot");
  }
 private:
  int fd_;
};

void write_atomic_file(const fs::path& path, View data, bool snapshot = false) {
  if (path.has_parent_path()) {
    fs::create_directories(path.parent_path());
  }
  const fs::path tmp = path.string() + (snapshot ? ".pending" : ".tmp." + std::to_string(::getpid()));
  int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  need(fd >= 0, "open temp state file failed");
  std::size_t off = 0;
  while (off < data.size()) {
    ssize_t n = ::write(fd, data.data() + off, data.size() - off);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) continue;
      ::close(fd);
      ::unlink(tmp.c_str());
      throw std::runtime_error("write temp state file failed");
    }
    off += static_cast<std::size_t>(n);
  }
  if (::fsync(fd) != 0) {
    ::close(fd);
    ::unlink(tmp.c_str());
    throw std::runtime_error("fsync temp state file failed");
  }
  ::close(fd);
  if (snapshot) checkpoint("before-rename");
  if (::rename(tmp.c_str(), path.c_str()) != 0) {
    ::unlink(tmp.c_str());
    throw std::runtime_error("atomic rename state file failed");
  }
  const auto parent = path.has_parent_path() ? path.parent_path() : fs::path(".");
  const int dfd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  need(dfd >= 0, "open snapshot directory failed, reopen required");
  const auto rc = ::fsync(dfd);
  ::close(dfd);
  need(rc == 0, "sync snapshot directory failed, reopen required");
  if (snapshot) checkpoint("after-sync");
}

Bytes read_file_bytes(const fs::path& path, std::size_t max_bytes) {
  int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW);
  need(fd >= 0, "open state file failed");
  struct stat st {};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
      static_cast<std::size_t>(st.st_size) > max_bytes) {
    ::close(fd);
    throw std::runtime_error("state file size/type invalid");
  }
  Bytes out(static_cast<std::size_t>(st.st_size));
  std::size_t off = 0;
  while (off < out.size()) {
    ssize_t n = ::read(fd, out.data() + off, out.size() - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      throw std::runtime_error("read state file failed");
    }
    if (n == 0) break;
    off += static_cast<std::size_t>(n);
  }
  ::close(fd);
  need(off == out.size(), "truncated read");
  return out;
}

std::vector<sealed::research_mls::VerifiedMlsMember> parse_and_verify_members(
    View members_blob, const sealed::research_mls::MlsPolicyContext& policy) {
  std::size_t off = 0;
  const auto n = get_u32(members_blob, off);
  std::vector<sealed::research_mls::VerifiedMlsMember> out;
  out.reserve(n);
  for (std::uint32_t i = 0; i < n; ++i) {
    const auto leaf_idx = get_u32(members_blob, off);
    const auto cred_wire = get_blob(members_blob, off);
    const auto leaf_vk = get_blob(members_blob, off);
    if (policy.enrolled_leaves) {
      const auto expected = policy.enrolled_leaves->find(leaf_idx);
      need(expected != policy.enrolled_leaves->end() && expected->second == cred_wire,
           "unapproved MLS roster position");
    }
    out.push_back(sealed::research_mls::verify_mls_credential_binding(
        cred_wire, leaf_vk, policy, leaf_idx));
  }
  need(off == members_blob.size(), "trailing bytes in members blob");
  return out;
}

}  // namespace

namespace sealed::research_mls {

void MlsPolicyContext::trust_root_vk(View root_vk) {
  const auto aid = compute_account_id(root_vk);
  trusted_account_roots[aid] = Bytes(root_vk.begin(), root_vk.end());
}

void MlsPolicyContext::apply_revocation_wire(View slrv1_wire) {
  auto rev = client::verify_device_revocation(slrv1_wire);
  const auto it = trusted_account_roots.find(rev.account);
  need(it != trusted_account_roots.end(), "revocation from untrusted account root");
  need(it->second.size() == rev.root_vk.size() &&
           CRYPTO_memcmp(it->second.data(), rev.root_vk.data(), rev.root_vk.size()) == 0,
       "revocation root key mismatch");
  revoked_devices.insert(rev.revoked_device);
}

Bytes make_mls_credential_binding(View slcr1_wire, const crypto::SigningKey& device_signing_key,
                                  View mls_leaf_vk, GroupRole role, std::int64_t now_s) {
  need(!mls_leaf_vk.empty(), "empty mls_leaf_vk");
  const auto cred = client::verify_device_credential(slcr1_wire, now_s);
  const auto dev_vk = device_signing_key.export_public();
  need(dev_vk.size() == cred.device_vk.size() &&
           CRYPTO_memcmp(dev_vk.data(), cred.device_vk.data(), dev_vk.size()) == 0,
       "device_signing_key does not match SLCR1 credential");
  const auto transcript = binding_transcript(role, cred.account, cred.device, mls_leaf_vk);
  const View ctx{reinterpret_cast<const Byte*>(kBindingCtx), std::strlen(kBindingCtx)};
  const auto sig = device_signing_key.sign(transcript, ctx);

  Bytes out;
  const char magic[] = "SLML1";
  out.insert(out.end(), reinterpret_cast<const Byte*>(magic),
             reinterpret_cast<const Byte*>(magic) + 5);
  out.push_back(static_cast<Byte>(role));
  put_blob(out, slcr1_wire);
  put_blob(out, mls_leaf_vk);
  out.insert(out.end(), sig.begin(), sig.end());
  return out;
}

VerifiedMlsMember verify_mls_credential_binding(View slml1_wire, View expected_leaf_vk,
                                                const MlsPolicyContext& policy,
                                                std::uint32_t leaf_index) {
  need(slml1_wire.size() >= 6 && std::memcmp(slml1_wire.data(), "SLML1", 5) == 0,
       "bad SLML1 magic");
  const Byte role_raw = slml1_wire[5];
  need(role_raw == static_cast<Byte>(GroupRole::member) ||
           role_raw == static_cast<Byte>(GroupRole::admin),
       "invalid group role");
  const auto role = static_cast<GroupRole>(role_raw);
  std::size_t off = 6;
  const auto slcr1_wire = get_blob(slml1_wire, off);
  const auto leaf_vk = get_blob(slml1_wire, off);
  need(off + sizeof(crypto::Signature) == slml1_wire.size(), "SLML1 signature length/trailing");
  const View sig{slml1_wire.data() + off, sizeof(crypto::Signature)};

  const auto cred = client::verify_device_credential(slcr1_wire, policy.now_s);
  const auto it = policy.trusted_account_roots.find(cred.account);
  need(it != policy.trusted_account_roots.end(), "untrusted account root in SLML1");
  need(it->second.size() == cred.root_vk.size() &&
           CRYPTO_memcmp(it->second.data(), cred.root_vk.data(), cred.root_vk.size()) == 0,
       "SLCR1 root_vk mismatch against trusted root");
  need(policy.revoked_devices.count(cred.device) == 0, "revoked device rejected");

  if (!expected_leaf_vk.empty()) {
    need(leaf_vk.size() == expected_leaf_vk.size() &&
             CRYPTO_memcmp(leaf_vk.data(), expected_leaf_vk.data(), leaf_vk.size()) == 0,
         "MLS leaf signature key mismatch against SLML1 binding");
  }

  const auto dev_vk = crypto::VerificationKey::import_raw(cred.device_vk);
  const auto transcript = binding_transcript(role, cred.account, cred.device, leaf_vk);
  const View ctx{reinterpret_cast<const Byte*>(kBindingCtx), std::strlen(kBindingCtx)};
  need(dev_vk.verify(transcript, ctx, sig), "SLML1 device signature verification failed");
  if (policy.enrolled_leaves) {
    const auto& pins = *policy.enrolled_leaves;
    const auto pin = std::find_if(pins.begin(), pins.end(), [&](const auto& item) {
      return std::ranges::equal(item.second, slml1_wire);
    });
    need(pin != pins.end(), "unenrolled MLS identity");
    // The ABI supplies only the authenticated sender credential on app
    // messages and commits. Recover its index from the pinned roster.
    leaf_index = pin->first;
  }

  return VerifiedMlsMember{leaf_index, role, cred, leaf_vk};
}

void DurableMlsDevice::persist_atomic(Bytes next_state, bool next_forked, View new_fork) {
  struct Wipe {
    Bytes& data;
    ~Wipe() { if (!data.empty()) OPENSSL_cleanse(data.data(), data.size()); }
  } next_guard{next_state};
  // A stable lock survives snapshot replacement. Serialize compare-and-publish
  // across cooperating processes. A stale handle must reopen and revalidate.
  if (state_path_.has_parent_path()) fs::create_directories(state_path_.parent_path());
  SnapshotLock lock(state_path_);
  if (disk_digest_) {
    const auto current = read_file_bytes(state_path_, 64 * 1024 * 1024);
    need(crypto::sha256(current) == *disk_digest_, "stale MLS snapshot, reopen required");
    lock.discard_pending(state_path_);
  } else {
    struct stat st{};
    need(::lstat(state_path_.c_str(), &st) < 0 && errno == ENOENT, "MLS snapshot already exists");
  }
  Bytes plain;
  Wipe plain_guard{plain};
  Bytes fork_id;
  if (next_forked) {
    if (new_fork.empty()) fork_id = fork_id_;
    else fork_id.assign(new_fork.begin(), new_fork.end());
  }
  plain.reserve(18 + leaf_vk_.size() + slml1_cred_.size() + next_state.size() + fork_id.size());
  plain.push_back(static_cast<Byte>(role_));
  plain.push_back(!fork_id.empty() ? 2 : (next_forked ? 1 : 0));
  put_blob(plain, leaf_vk_);
  put_blob(plain, slml1_cred_);
  put_blob(plain, next_state);
  if (!fork_id.empty()) put_blob(plain, fork_id);

  auto nonce_sec = crypto::random_secret(12);
  Bytes header;
  const char magic[] = "SLGS1";
  header.insert(header.end(), reinterpret_cast<const Byte*>(magic),
                reinterpret_cast<const Byte*>(magic) + 5);
  header.insert(header.end(), nonce_sec.view().begin(), nonce_sec.view().end());

  const auto sealed = crypto::seal(storage_key_, nonce_sec.view(), header, plain);
  Bytes disk = header;
  disk.insert(disk.end(), sealed.tag.begin(), sealed.tag.end());
  disk.insert(disk.end(), sealed.ciphertext.begin(), sealed.ciphertext.end());
  need(disk.size() <= 64 * 1024 * 1024, "oversized MLS state");
  const auto digest = crypto::sha256(disk);
  write_atomic_file(state_path_, disk, true);
  disk_digest_ = digest;
  rust_state_.swap(next_state);
  forked_ = next_forked;
  fork_id_.swap(fork_id);
}

DurableMlsDevice DurableMlsDevice::create(const fs::path& state_path,
                                          const std::array<Byte, 32>& storage_key, View slcr1_wire,
                                          const crypto::SigningKey& device_signing_key,
                                          GroupRole role, std::int64_t now_s) {
  OwnedBuf st1, lvk;
  need(sealed_mls_init_identity(&st1.b, &lvk.b) == 0, "sealed_mls_init_identity failed");
  Bytes leaf_vk = lvk.to_bytes();
  Bytes slml1 = make_mls_credential_binding(slcr1_wire, device_signing_key, leaf_vk, role, now_s);

  OwnedBuf st2;
  need(sealed_mls_set_credential(st1.b.ptr, st1.b.len, slml1.data(), slml1.size(), &st2.b) == 0,
       "sealed_mls_set_credential failed");

  DurableMlsDevice dev;
  dev.state_path_ = state_path;
  dev.storage_key_ = storage_key;
  dev.role_ = role;
  dev.forked_ = false;
  dev.leaf_vk_ = std::move(leaf_vk);
  dev.slml1_cred_ = std::move(slml1);
  dev.persist_atomic(st2.to_bytes(), false);
  return dev;
}

DurableMlsDevice DurableMlsDevice::reopen(const fs::path& state_path,
                                          const std::array<Byte, 32>& storage_key) {
  SnapshotLock lock(state_path);
  const auto disk = read_file_bytes(state_path, 64 * 1024 * 1024);
  need(disk.size() >= 5 + 12 + 16 && std::memcmp(disk.data(), "SLGS1", 5) == 0,
       "corrupt SLGS1 encrypted group state");
  const View header{disk.data(), 17};
  const View nonce{disk.data() + 5, 12};
  const View tag{disk.data() + 17, 16};
  const View ct{disk.data() + 33, disk.size() - 33};
  const auto plain = crypto::open(storage_key, nonce, header, ct, tag);
  const View pv = plain.view();
  need(pv.size() >= 2, "truncated decrypted SLGS1");

  DurableMlsDevice dev;
  dev.state_path_ = state_path;
  dev.storage_key_ = storage_key;
  dev.role_ = static_cast<GroupRole>(pv[0]);
  dev.forked_ = pv[1] != 0;
  std::size_t off = 2;
  dev.leaf_vk_ = get_blob(pv, off);
  dev.slml1_cred_ = get_blob(pv, off);
  dev.rust_state_ = get_blob(pv, off);
  need(pv[1] <= 2, "unknown fork status");
  if (pv[1] == 2) {
    dev.fork_id_ = get_blob(pv, off);
    need(!dev.fork_id_.empty(), "unbound fork marker");
  }
  dev.disk_digest_ = crypto::sha256(disk);
  need(off == pv.size(), "trailing bytes in decrypted SLGS1");
  lock.discard_pending(state_path);
  return dev;
}

Bytes DurableMlsDevice::create_key_package() {
  OwnedBuf next_st, kp;
  need(sealed_mls_create_key_package(rust_state_.data(), rust_state_.size(), &next_st.b, &kp.b) ==
           0,
       "sealed_mls_create_key_package failed");
  persist_atomic(next_st.to_bytes(), forked_);
  return kp.to_bytes();
}

VerifiedMlsMember DurableMlsDevice::inspect_and_verify_key_package(View kp_wire,
                                                                   const MlsPolicyContext& policy) {
  OwnedBuf cred, lvk;
  need(sealed_mls_inspect_key_package(kp_wire.data(), kp_wire.size(), &cred.b, &lvk.b) == 0,
       "invalid KeyPackage or suite mismatch");
  return verify_mls_credential_binding(cred.to_bytes(), lvk.to_bytes(), policy, 0);
}

GroupSnapshotInfo DurableMlsDevice::create_group(View group_id, const MlsPolicyContext& policy) {
  need(!forked_, "forked device requires explicit recovery");
  need(role_ == GroupRole::admin, "only admin may create group");
  (void)verify_mls_credential_binding(slml1_cred_, leaf_vk_, policy, 0);
  OwnedBuf next_st, eauth;
  std::uint64_t epoch = 0;
  need(sealed_mls_create_group(rust_state_.data(), rust_state_.size(), group_id.data(),
                               group_id.size(), &next_st.b, &epoch, &eauth.b) == 0,
       "sealed_mls_create_group failed");
  persist_atomic(next_st.to_bytes(), false);
  return group_info(group_id, policy);
}

CommitResult DurableMlsDevice::add_members(View group_id, const std::vector<Bytes>& key_packages,
                                           const MlsPolicyContext& policy) {
  need(role_ == GroupRole::admin, "only admin may add members");
  need(!forked_, "cannot add members while group is forked");
  need(!key_packages.empty(), "empty key_packages");

  Bytes kps_blob;
  put_u32(kps_blob, static_cast<std::uint32_t>(key_packages.size()));
  for (const auto& kp : key_packages) {
    (void)inspect_and_verify_key_package(kp, policy);
    put_blob(kps_blob, kp);
  }

  OwnedBuf next_st, commit, welcome, eauth;
  std::uint64_t epoch = 0;
  need(sealed_mls_add_members(rust_state_.data(), rust_state_.size(), group_id.data(),
                              group_id.size(), kps_blob.data(), kps_blob.size(), &next_st.b,
                              &commit.b, &welcome.b, &epoch, &eauth.b) == 0,
       "sealed_mls_add_members failed");
  if (policy.enrolled_leaves) {
    OwnedBuf check_auth, members;
    std::uint64_t next_epoch = 0;
    std::uint8_t active = 0;
    need(sealed_mls_group_info(next_st.b.ptr, next_st.b.len, group_id.data(), group_id.size(),
                                &next_epoch, &check_auth.b, &active, &members.b) == 0 &&
             active && next_epoch == epoch, "cannot verify candidate roster");
    (void)parse_and_verify_members(members.to_bytes(), policy);
  }
  persist_atomic(next_st.to_bytes(), forked_);
  return CommitResult{commit.to_bytes(), welcome.to_bytes(), epoch, eauth.to_bytes()};
}

std::pair<Bytes, GroupSnapshotInfo> DurableMlsDevice::join_welcome(View welcome_wire,
                                                                   const MlsPolicyContext& policy) {
  need(!forked_, "forked device requires explicit recovery");
  return join_verified(welcome_wire, policy);
}

std::pair<Bytes, GroupSnapshotInfo> DurableMlsDevice::join_verified(
    View welcome_wire, const MlsPolicyContext& policy, const RecoveryHead* approved) {
  OwnedBuf next_st, gid, eauth, members_blob;
  std::uint64_t epoch = 0;
  need(sealed_mls_join_welcome(rust_state_.data(), rust_state_.size(), welcome_wire.data(),
                               welcome_wire.size(), &next_st.b, &gid.b, &epoch, &eauth.b,
                               &members_blob.b) == 0,
       "sealed_mls_join_welcome failed");

  // Validate EVERY member's SLCR1 + SLML1 chain BEFORE persisting state!
  auto members = parse_and_verify_members(members_blob.to_bytes(), policy);
  bool has_admin = false;
  for (const auto& m : members) {
    if (m.role == GroupRole::admin) has_admin = true;
  }
  need(has_admin, "group welcome has no authorized admin");

  if (approved) {
    need(!fork_id_.empty() && approved->group_id != fork_id_ &&
             gid.to_bytes() == approved->group_id && epoch == approved->epoch &&
             crypto::ct_equal(eauth.to_bytes(), approved->authenticator),
         "recovery head does not match approved replacement");
    OwnedBuf retired;
    need(sealed_mls_retire_fork(next_st.b.ptr, next_st.b.len, fork_id_.data(),
                                fork_id_.size(), &retired.b) == 0, "cannot retire fork");
    persist_atomic(retired.to_bytes(), false);
  } else {
    persist_atomic(next_st.to_bytes(), false);
  }
  return {gid.to_bytes(),
          GroupSnapshotInfo{epoch, eauth.to_bytes(), true, false, std::move(members)}};
}

InboundCommitInfo DurableMlsDevice::process_commit(View group_id, View commit_wire,
                                                   const MlsPolicyContext& policy) {
  need(!forked_, "group forked: commit processing withheld until authorized recovery");
  OwnedBuf next_st, eauth, sender_cred, members_blob;
  std::uint64_t epoch = 0;
  std::uint8_t active = 0;
  std::uint8_t changed_membership = 0;
  need(sealed_mls_process_commit(rust_state_.data(), rust_state_.size(), group_id.data(),
                                 group_id.size(), commit_wire.data(), commit_wire.size(),
                                 &next_st.b, &epoch, &eauth.b, &active, &changed_membership,
                                 &sender_cred.b, &members_blob.b) == 0,
       "sealed_mls_process_commit failed");

  // Validate committer's SLCR1 + role and EVERY resulting member BEFORE persisting!
  auto committer = verify_mls_credential_binding(sender_cred.to_bytes(), {}, policy, 0);
  if (changed_membership != 0) {
    need(committer.role == GroupRole::admin,
         "non-admin membership commit rejected transactionally");
  }
  auto members = parse_and_verify_members(members_blob.to_bytes(), policy);

  persist_atomic(next_st.to_bytes(), forked_);
  return InboundCommitInfo{epoch,
                           eauth.to_bytes(),
                           active != 0,
                           changed_membership != 0,
                           std::move(committer),
                           std::move(members)};
}

CommitResult DurableMlsDevice::self_update(View group_id) {
  need(!forked_, "cannot self-update while group is forked");
  OwnedBuf next_st, commit, eauth;
  std::uint64_t epoch = 0;
  need(sealed_mls_self_update(rust_state_.data(), rust_state_.size(), group_id.data(),
                              group_id.size(), &next_st.b, &commit.b, &epoch, &eauth.b) == 0,
       "sealed_mls_self_update failed");
  persist_atomic(next_st.to_bytes(), forked_);
  return CommitResult{commit.to_bytes(), {}, epoch, eauth.to_bytes()};
}

CommitResult DurableMlsDevice::remove_member(View group_id, std::uint32_t leaf_index) {
  need(role_ == GroupRole::admin, "only admin may remove members");
  need(!forked_, "cannot remove member while group is forked");
  OwnedBuf next_st, commit, eauth;
  std::uint64_t epoch = 0;
  need(sealed_mls_remove_member(rust_state_.data(), rust_state_.size(), group_id.data(),
                                group_id.size(), leaf_index, &next_st.b, &commit.b, &epoch,
                                &eauth.b) == 0,
       "sealed_mls_remove_member failed");
  persist_atomic(next_st.to_bytes(), forked_);
  return CommitResult{commit.to_bytes(), {}, epoch, eauth.to_bytes()};
}

Bytes DurableMlsDevice::protect_app(View group_id, View plaintext) {
  need(!forked_, "group forked: application delivery withheld until authorized recovery");
  OwnedBuf next_st, wire;
  need(sealed_mls_protect_app(rust_state_.data(), rust_state_.size(), group_id.data(),
                              group_id.size(), plaintext.data(), plaintext.size(), &next_st.b,
                              &wire.b) == 0,
       "sealed_mls_protect_app failed");
  persist_atomic(next_st.to_bytes(), forked_);
  return wire.to_bytes();
}

ReceivedAppMessage DurableMlsDevice::unprotect_app(View group_id, View ciphertext,
                                                   const MlsPolicyContext& policy) {
  need(!forked_, "group forked: application delivery withheld until authorized recovery");
  OwnedBuf next_st, pt, sender_cred;
  need(sealed_mls_unprotect_app(rust_state_.data(), rust_state_.size(), group_id.data(),
                                group_id.size(), ciphertext.data(), ciphertext.size(), &next_st.b,
                                &pt.b, &sender_cred.b) == 0,
       "sealed_mls_unprotect_app failed");
  auto sender = verify_mls_credential_binding(sender_cred.to_bytes(), {}, policy, 0);
  persist_atomic(next_st.to_bytes(), forked_);
  return ReceivedAppMessage{pt.to_bytes(), std::move(sender)};
}

GroupSnapshotInfo DurableMlsDevice::group_info(View group_id,
                                               const MlsPolicyContext& policy) const {
  OwnedBuf eauth, members_blob;
  std::uint64_t epoch = 0;
  std::uint8_t active = 0;
  need(sealed_mls_group_info(rust_state_.data(), rust_state_.size(), group_id.data(),
                             group_id.size(), &epoch, &eauth.b, &active, &members_blob.b) == 0,
       "sealed_mls_group_info failed");
  return GroupSnapshotInfo{epoch, eauth.to_bytes(), active != 0, forked_,
                           parse_and_verify_members(members_blob.to_bytes(), policy)};
}

bool DurableMlsDevice::check_and_mark_fork(View group_id, std::uint64_t expected_epoch,
                                           View expected_epoch_authenticator) {
  OwnedBuf eauth, members_blob;
  std::uint64_t epoch = 0;
  std::uint8_t active = 0;
  need(sealed_mls_group_info(rust_state_.data(), rust_state_.size(), group_id.data(),
                             group_id.size(), &epoch, &eauth.b, &active, &members_blob.b) == 0,
       "sealed_mls_group_info failed");
  const auto local_auth = eauth.to_bytes();
  const bool diverged =
      (epoch == expected_epoch) &&
      (local_auth.size() != expected_epoch_authenticator.size() ||
       CRYPTO_memcmp(local_auth.data(), expected_epoch_authenticator.data(), local_auth.size()) !=
           0);
  if (diverged && !forked_) {
    need(!group_id.empty(), "unbound fork");
    persist_atomic(rust_state_, true, group_id);
  }
  return diverged;
}

void DurableMlsDevice::purge_inactive_group(View group_id) {
  OwnedBuf next_st;
  need(sealed_mls_purge_inactive_group(rust_state_.data(), rust_state_.size(), group_id.data(),
                                       group_id.size(), &next_st.b) == 0,
       "sealed_mls_purge_inactive_group failed");
  persist_atomic(next_st.to_bytes(), forked_);
}

std::pair<Bytes, GroupSnapshotInfo> DurableMlsDevice::recover_from_fork(
    View admin_welcome_wire, const MlsPolicyContext& policy, const RecoveryHead& approved) {
  need(forked_ && !fork_id_.empty(), "recovery requires a bound fork");
  return join_verified(admin_welcome_wire, policy, &approved);
}

// ============================================================================
// Non-Circular Bulk Commit / Welcome Transport
// ============================================================================

namespace {

Bytes bulk_aad(View group_id, std::uint64_t target_epoch, BulkArtifactKind kind,
               const client::DeviceId& device_id) {
  Bytes out;
  const char tag[] = "sealed.v2.mls-bulk-wrap.v1:";
  out.insert(out.end(), reinterpret_cast<const Byte*>(tag),
             reinterpret_cast<const Byte*>(tag) + std::strlen(tag));
  put_blob(out, group_id);
  put_u64(out, target_epoch);
  out.push_back(static_cast<Byte>(kind));
  out.insert(out.end(), device_id.begin(), device_id.end());
  return out;
}

}  // namespace

SealedBulkArtifact seal_bulk_group_artifact(
    View artifact_bytes, View group_id, std::uint64_t target_epoch, BulkArtifactKind kind,
    const std::vector<BulkRecipientKey>& recipients, const fs::path& object_dir,
    const streaming_files::StreamOptions& stream_opts) {
  need(!artifact_bytes.empty() && !recipients.empty(), "invalid bulk artifact args");
  const auto oid = streaming_files::fresh_object_id();
  const auto okey = streaming_files::fresh_object_key();

  // Stage artifact bytes in a sibling temp file, seal + 3-of-5 RS shard via streaming_files.
  const fs::path tmp_plain = object_dir.string() + ".bulk_plain.tmp";
  write_atomic_file(tmp_plain, artifact_bytes);
  streaming_files::ObjectManifest manifest{};
  try {
    manifest = streaming_files::seal_and_shard(object_dir, oid, okey, tmp_plain, stream_opts);
  } catch (...) {
    std::error_code ec;
    fs::remove(tmp_plain, ec);
    throw;
  }
  std::error_code ec;
  fs::remove(tmp_plain, ec);
  fs::remove(object_dir / "object.ct", ec);

  const Bytes manifest_wire = read_file_bytes(object_dir / "manifest.bin", 65536);
  Bytes wrap_plain;
  wrap_plain.reserve(32 + manifest_wire.size());
  wrap_plain.insert(wrap_plain.end(), okey.begin(), okey.end());
  wrap_plain.insert(wrap_plain.end(), manifest_wire.begin(), manifest_wire.end());

  std::vector<BulkRecipientEnvelope> envelopes;
  envelopes.reserve(recipients.size());
  for (const auto& r : recipients) {
    auto pk = crypto::KemPublic::import_raw(r.ml_kem_768_pk);
    auto enc = pk.encapsulate();
    const auto aad = bulk_aad(group_id, target_epoch, kind, r.device_id);
    const auto wrap_key = crypto::hkdf_sha384(enc.shared.view(), group_id, aad, 32);
    const auto nonce_sec = crypto::random_secret(12);
    const auto sealed = crypto::seal(wrap_key.view(), nonce_sec.view(), aad, wrap_plain);

    BulkRecipientEnvelope env{};
    env.device_id = r.device_id;
    env.kem_ciphertext.assign(enc.ciphertext.begin(), enc.ciphertext.end());
    std::copy_n(nonce_sec.view().begin(), 12, env.nonce.begin());
    env.ciphertext_and_tag = sealed.ciphertext;
    env.ciphertext_and_tag.insert(env.ciphertext_and_tag.end(), sealed.tag.begin(),
                                  sealed.tag.end());
    envelopes.push_back(std::move(env));
  }
  OPENSSL_cleanse(wrap_plain.data(), wrap_plain.size());
  return SealedBulkArtifact{oid, manifest, std::move(envelopes)};
}

Bytes open_bulk_group_artifact(const BulkRecipientEnvelope& envelope,
                               const crypto::KemPrivate& recipient_kem_key, View group_id,
                               std::uint64_t target_epoch, BulkArtifactKind kind,
                               const fs::path& shards_dir,
                               const std::array<int, 3>& survivor_indices,
                               const fs::path& scratch_dir,
                               const streaming_files::StreamOptions& stream_opts) {
  need(envelope.ciphertext_and_tag.size() > 32 + 16, "truncated bulk envelope");
  const auto ss = recipient_kem_key.decapsulate(envelope.kem_ciphertext);
  const auto aad = bulk_aad(group_id, target_epoch, kind, envelope.device_id);

  // HKDF salt binds group_id (known to sender and recipient) while info binds the full AAD.
  const auto wrap_key = crypto::hkdf_sha384(ss.view(), group_id, aad, 32);
  const std::size_t ct_len = envelope.ciphertext_and_tag.size() - 16;
  const View ct{envelope.ciphertext_and_tag.data(), ct_len};
  const View tag{envelope.ciphertext_and_tag.data() + ct_len, 16};
  const auto plain = crypto::open(wrap_key.view(), envelope.nonce, aad, ct, tag);
  const View pv = plain.view();
  need(pv.size() > 32, "decrypted bulk envelope too small");

  streaming_files::ObjectKey okey{};
  std::copy_n(pv.begin(), 32, okey.begin());
  const View manifest_wire{pv.data() + 32, pv.size() - 32};

  fs::create_directories(scratch_dir);
  const fs::path manifest_path = scratch_dir / "manifest.bin";
  const fs::path out_path = scratch_dir / "artifact.bin";
  std::error_code ec;
  fs::remove(out_path, ec);
  write_atomic_file(manifest_path, manifest_wire);
  (void)streaming_files::reconstruct_and_open(shards_dir, manifest_path, okey, survivor_indices,
                                              out_path, stream_opts);
  auto out = read_file_bytes(out_path, 64 * 1024 * 1024);
  fs::remove(out_path, ec);
  fs::remove(manifest_path, ec);
  return out;
}

}  // namespace sealed::research_mls
