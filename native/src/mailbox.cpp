#include "sealed/mailbox.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <sqlite3.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <source_location>
#include <string_view>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#ifdef SEALED_MAILBOX_TEST_FAULTS
#include <cstdlib>
#endif

namespace sealed::mailbox {
namespace {

constexpr int kAppId = 0x534d4232;  // "SMB2"
constexpr int kSchemaVersion = 2;
constexpr int kStateStaged = 0;
constexpr int kStateCommitted = 1;
constexpr int kStateDeleting = 2;
constexpr char kReceiptContext[] = "sealed-v2-mailbox-receipt-v1";

[[noreturn]] void fail(const char* why) { throw std::runtime_error(why); }
void need(bool ok, const char* why) {
  if (!ok) {
    fail(why);
  }
}

void validate_limits(const Limits& limits) {
  need(limits.max_object_bytes > 0 && limits.max_store_bytes >= limits.max_object_bytes &&
           limits.max_objects > 0 && limits.max_capabilities > 0 &&
           limits.default_ttl_seconds > 0 && limits.max_ttl_seconds >= limits.default_ttl_seconds &&
           limits.max_ttl_seconds <= kMaxRetentionTtlSeconds,
       "invalid mailbox limits");
}

void fault([[maybe_unused]] const char* point) {
#ifdef SEALED_MAILBOX_TEST_FAULTS
  const char* at = std::getenv("SEALED_MAILBOX_CRASH_AT");
  if (at && std::string_view(at) == point) {
    std::_Exit(71);
  }
#endif
}

void ok_sql(int rc, std::source_location at = std::source_location::current()) {
  if (rc != SQLITE_OK) {
    throw std::runtime_error(std::string("mailbox db: ") + sqlite3_errstr(rc) + " at " +
                             at.function_name() + ":" + std::to_string(at.line()));
  }
}

struct CloseDb {
  void operator()(sqlite3* p) const noexcept { sqlite3_close_v2(p); }
};
using DbHandle = std::unique_ptr<sqlite3, CloseDb>;

struct FinalizeStmt {
  void operator()(sqlite3_stmt* p) const noexcept { sqlite3_finalize(p); }
};

struct Query {
  std::unique_ptr<sqlite3_stmt, FinalizeStmt> stmt;
  Query(sqlite3* db, const char* sql) {
    sqlite3_stmt* p = nullptr;
    const int rc = sqlite3_prepare_v2(db, sql, -1, &p, nullptr);
    stmt.reset(p);
    ok_sql(rc);
  }
  void blob(int i, View b) {
    static constexpr Byte empty{};
    ok_sql(sqlite3_bind_blob64(stmt.get(), i, b.empty() ? &empty : b.data(), b.size(),
                               SQLITE_TRANSIENT));
  }
  void text_arg(int i, std::string_view s) {
    ok_sql(sqlite3_bind_text64(stmt.get(), i, s.empty() ? "" : s.data(), s.size(),
                               SQLITE_TRANSIENT, SQLITE_UTF8));
  }
  void integer(int i, std::int64_t n) { ok_sql(sqlite3_bind_int64(stmt.get(), i, n)); }
  bool row() {
    const int rc = sqlite3_step(stmt.get());
    if (rc == SQLITE_DONE) {
      return false;
    }
    need(rc == SQLITE_ROW, "mailbox query step failed");
    return true;
  }
  void done() { need(!row(), "unexpected mailbox query row"); }
  std::int64_t number(int i = 0) const {
    need(sqlite3_column_type(stmt.get(), i) == SQLITE_INTEGER, "expected integer column");
    return sqlite3_column_int64(stmt.get(), i);
  }
  View bytes(int i = 0) const {
    need(sqlite3_column_type(stmt.get(), i) == SQLITE_BLOB, "expected blob column");
    const auto* p = static_cast<const Byte*>(sqlite3_column_blob(stmt.get(), i));
    const int n = sqlite3_column_bytes(stmt.get(), i);
    need(n >= 0 && (!n || p), "invalid blob length");
    return {p, static_cast<std::size_t>(n)};
  }
  std::string_view text(int i = 0) const {
    const auto* p = sqlite3_column_text(stmt.get(), i);
    need(p != nullptr, "expected text column");
    return {reinterpret_cast<const char*>(p),
            static_cast<std::size_t>(sqlite3_column_bytes(stmt.get(), i))};
  }
};

void exec_sql(sqlite3* db, const char* sql) { ok_sql(sqlite3_exec(db, sql, nullptr, nullptr, nullptr)); }

struct Tx {
  sqlite3* db = nullptr;
  explicit Tx(sqlite3* p, bool immediate = true) : db(p) {
    exec_sql(p, immediate ? "BEGIN IMMEDIATE" : "BEGIN");
  }
  ~Tx() {
    if (db) {
      sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr);
    }
  }
  void commit() {
    exec_sql(db, "COMMIT");
    db = nullptr;
  }
  Tx(const Tx&) = delete;
  Tx& operator=(const Tx&) = delete;
};

struct FdCloser {
  int fd = -1;
  explicit FdCloser(int f = -1) noexcept : fd(f) {}
  ~FdCloser() {
    if (fd >= 0) {
      ::close(fd);
    }
  }
  FdCloser(FdCloser&& other) noexcept : fd(other.fd) { other.fd = -1; }
  FdCloser& operator=(FdCloser&& other) noexcept {
    if (this != &other) {
      if (fd >= 0) {
        ::close(fd);
      }
      fd = other.fd;
      other.fd = -1;
    }
    return *this;
  }
  FdCloser(const FdCloser&) = delete;
  FdCloser& operator=(const FdCloser&) = delete;
};

std::string hex(View bytes) {
  static constexpr char alphabet[] = "0123456789abcdef";
  std::string out(bytes.size() * 2, '\0');
  for (std::size_t i = 0; i < bytes.size(); ++i) {
    out[2 * i] = alphabet[bytes[i] >> 4];
    out[2 * i + 1] = alphabet[bytes[i] & 15];
  }
  return out;
}

bool parse_hex16(std::string_view s, ObjectId* out) {
  if (s.size() != 32 || !out) {
    return false;
  }
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
  };
  for (std::size_t i = 0; i < 16; ++i) {
    const int hi = nibble(s[2 * i]);
    const int lo = nibble(s[2 * i + 1]);
    if (hi < 0 || lo < 0) {
      return false;
    }
    (*out)[i] = static_cast<Byte>((hi << 4) | lo);
  }
  return true;
}

template <std::size_t N>
std::array<Byte, N> random_bytes() {
  auto secret = crypto::random_secret(N);
  std::array<Byte, N> out{};
  std::copy_n(secret.view().begin(), N, out.begin());
  return out;
}

void reject_symlink(const std::filesystem::path& path) {
  std::error_code ec;
  const auto st = std::filesystem::symlink_status(path, ec);
  if (!ec && std::filesystem::is_symlink(st)) {
    fail("symlink refused in mailbox storage");
  }
}

void fsync_dir(const std::filesystem::path& dir) {
  FdCloser fd(::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
  need(fd.fd >= 0 && ::fsync(fd.fd) == 0, "sync mailbox directory");
}

bool unlink_or_absent(const std::filesystem::path& path) {
  return ::unlink(path.c_str()) == 0 || errno == ENOENT;
}

void write_exclusive_file(const std::filesystem::path& path, View bytes) {
  reject_symlink(path);
  FdCloser fd(::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600));
  need(fd.fd >= 0, "open exclusive mailbox file");
  std::size_t off = 0;
  while (off < bytes.size()) {
    const ssize_t n = ::write(fd.fd, bytes.data() + off, bytes.size() - off);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      ::unlink(path.c_str());
      fail("write mailbox file");
    }
    off += static_cast<std::size_t>(n);
  }
  if (::fsync(fd.fd) != 0) {
    ::unlink(path.c_str());
    fail("fsync mailbox file");
  }
}

Bytes read_file_bounded(const std::filesystem::path& path, std::size_t max_bytes) {
  reject_symlink(path);
  FdCloser fd(::open(path.c_str(), O_RDONLY | O_NOFOLLOW));
  need(fd.fd >= 0, "open mailbox file");
  struct stat st{};
  need(::fstat(fd.fd, &st) == 0 && S_ISREG(st.st_mode), "regular file required");
  need(st.st_size >= 0 && static_cast<std::uint64_t>(st.st_size) <= max_bytes,
       "mailbox file size bound");
  Bytes out(static_cast<std::size_t>(st.st_size));
  std::size_t off = 0;
  while (off < out.size()) {
    const ssize_t n = ::read(fd.fd, out.data() + off, out.size() - off);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      fail("read mailbox file");
    }
    if (n == 0) {
      fail("unexpected eof");
    }
    off += static_cast<std::size_t>(n);
  }
  return out;
}

bool verify_object_file_integrity(const std::filesystem::path& path, std::uint64_t expected_size,
                                  const Digest& expected_digest) {
  std::error_code ec;
  const auto sst = std::filesystem::symlink_status(path, ec);
  if (ec || std::filesystem::is_symlink(sst) || !std::filesystem::is_regular_file(sst)) {
    return false;
  }
  FdCloser fd(::open(path.c_str(), O_RDONLY | O_NOFOLLOW));
  if (fd.fd < 0) {
    return false;
  }
  struct stat st{};
  if (::fstat(fd.fd, &st) != 0 || !S_ISREG(st.st_mode) ||
      st.st_size < 0 || static_cast<std::uint64_t>(st.st_size) != expected_size) {
    return false;
  }
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
  if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
    return false;
  }
  std::array<Byte, 65536> buf{};
  std::uint64_t total = 0;
  for (;;) {
    const ssize_t n = ::read(fd.fd, buf.data(), buf.size());
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    if (n == 0) {
      break;
    }
    total += static_cast<std::uint64_t>(n);
    if (total > expected_size) {
      return false;
    }
    if (EVP_DigestUpdate(ctx.get(), buf.data(), static_cast<std::size_t>(n)) != 1) {
      return false;
    }
  }
  if (total != expected_size) {
    return false;
  }
  Digest actual{};
  unsigned int out_len = 0;
  if (EVP_DigestFinal_ex(ctx.get(), actual.data(), &out_len) != 1 || out_len != 32) {
    return false;
  }
  return CRYPTO_memcmp(actual.data(), expected_digest.data(), 32) == 0;
}

void append_u64(Bytes& out, std::uint64_t value) {
  for (int shift = 56; shift >= 0; shift -= 8) {
    out.push_back(static_cast<Byte>((value >> shift) & 0xff));
  }
}

bool has_scope(std::uint8_t scopes, Scope want) {
  return (scopes & static_cast<std::uint8_t>(want)) != 0;
}

Digest commit_token(const CapToken& token) {
  return crypto::sha256(View{token.data(), token.size()});
}

bool same_resource(const ResourceId& resource, const ObjectId& object) {
  return crypto::ct_equal(View{resource.data(), resource.size()},
                          View{object.data(), object.size()});
}

Digest hmac_sha256(View key, View msg) { return crypto::hmac_sha256(key, msg); }

Bytes receipt_transcript(const Receipt& r) {
  Bytes msg;
  msg.reserve(32 + 16 + 32 + 32 + 8 + 8 + 8);
  msg.insert(msg.end(), r.issuer.begin(), r.issuer.end());
  msg.insert(msg.end(), r.object.begin(), r.object.end());
  msg.insert(msg.end(), r.capability_commitment.begin(), r.capability_commitment.end());
  msg.insert(msg.end(), r.wire_digest.begin(), r.wire_digest.end());
  append_u64(msg, r.size);
  append_u64(msg, r.accepted_at);
  append_u64(msg, r.expires_at);
  return msg;
}

DbHandle open_mailbox_db(const std::filesystem::path& path, bool create) {
  reject_symlink(path);
  sqlite3* raw = nullptr;
  const int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_NOFOLLOW |
                    (create ? SQLITE_OPEN_CREATE : 0);
  const int rc = sqlite3_open_v2(path.c_str(), &raw, flags, nullptr);
  DbHandle db(raw);
  ok_sql(rc);
  if (create) {
    ::chmod(path.c_str(), 0600);
  }
  sqlite3_limit(raw, SQLITE_LIMIT_LENGTH, 4 * 1024 * 1024);
  ok_sql(sqlite3_busy_timeout(raw, 5000));
  exec_sql(raw, "PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; PRAGMA synchronous=FULL;");
  Query wal(raw, "PRAGMA journal_mode=WAL");
  need(wal.row() && wal.text() == "wal" && !wal.row(), "mailbox WAL required");
  Query cap(raw, "PRAGMA max_page_count=524288");
  need(cap.row() && cap.number() == 524288, "mailbox db page cap");
  return db;
}

int pragma_int(sqlite3* db, const char* sql) {
  Query q(db, sql);
  need(q.row(), "missing pragma");
  return static_cast<int>(q.number());
}

void init_schema(sqlite3* db, const NodeId& id, View verify_key) {
  Tx tx(db);
  exec_sql(db,
           "PRAGMA application_id=0x534d4232;"
           "CREATE TABLE node_meta("
           " singleton INTEGER PRIMARY KEY CHECK(singleton=1),"
           " node_id BLOB NOT NULL CHECK(length(node_id)=32),"
           " verify_key BLOB NOT NULL,"
           " puts_accepted INTEGER NOT NULL DEFAULT 0,"
           " gets_served INTEGER NOT NULL DEFAULT 0,"
           " rejects INTEGER NOT NULL DEFAULT 0,"
           " retries INTEGER NOT NULL DEFAULT 0,"
           " gc_removed INTEGER NOT NULL DEFAULT 0,"
           " active_objects INTEGER NOT NULL DEFAULT 0,"
           " active_bytes INTEGER NOT NULL DEFAULT 0,"
           " committed_objects INTEGER NOT NULL DEFAULT 0,"
           " committed_bytes INTEGER NOT NULL DEFAULT 0,"
           " capability_count INTEGER NOT NULL DEFAULT 0);"
           "CREATE TABLE capabilities("
           " commitment BLOB PRIMARY KEY CHECK(length(commitment)=32),"
           " issuer BLOB NOT NULL CHECK(length(issuer)=32),"
           " resource BLOB NOT NULL CHECK(length(resource)=16),"
           " scopes INTEGER NOT NULL,"
           " expires_at INTEGER NOT NULL,"
           " byte_budget INTEGER NOT NULL CHECK(byte_budget>=0),"
           " put_budget INTEGER NOT NULL CHECK(put_budget>=0),"
           " get_budget INTEGER NOT NULL CHECK(get_budget>=0),"
           " revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN(0,1))) WITHOUT ROWID;"
           "CREATE INDEX caps_exp ON capabilities(expires_at);"
           "CREATE TABLE objects("
           " object_id BLOB PRIMARY KEY CHECK(length(object_id)=16),"
           " cap_commitment BLOB NOT NULL CHECK(length(cap_commitment)=32),"
           " wire_digest BLOB NOT NULL CHECK(length(wire_digest)=32),"
           " size INTEGER NOT NULL CHECK(size>0),"
           " accepted_at INTEGER NOT NULL,"
           " expires_at INTEGER NOT NULL,"
           " state INTEGER NOT NULL CHECK(state IN(0,1,2)),"
           " stage_name TEXT NOT NULL,"
           " auth_tag BLOB,"
           " node_signature BLOB) WITHOUT ROWID;"
           "CREATE INDEX objs_exp ON objects(expires_at) WHERE state=1;"
           "CREATE INDEX objs_deleting ON objects(object_id) WHERE state=2;");
  Query ins(db, "INSERT INTO node_meta(singleton,node_id,verify_key) VALUES(1,?,?)");
  ins.blob(1, id);
  ins.blob(2, verify_key);
  ins.done();
  exec_sql(db, "PRAGMA user_version=2;");
  tx.commit();
}

void reconcile_meta_counters_in_tx(sqlite3* db) {
  exec_sql(
      db,
      "UPDATE node_meta SET "
      " active_objects = (SELECT count(*) FROM objects),"
      " active_bytes = (SELECT coalesce(sum(size), 0) FROM objects),"
      " committed_objects = (SELECT count(*) FROM objects WHERE state = 1),"
      " committed_bytes = (SELECT coalesce(sum(size), 0) FROM objects WHERE state = 1),"
      " capability_count = (SELECT count(*) FROM capabilities) "
      "WHERE singleton = 1;");
}

void migrate_v1_to_v2(sqlite3* db) {
  Tx tx(db);
  exec_sql(db,
           "ALTER TABLE node_meta ADD COLUMN active_objects INTEGER NOT NULL DEFAULT 0;"
           "ALTER TABLE node_meta ADD COLUMN active_bytes INTEGER NOT NULL DEFAULT 0;"
           "ALTER TABLE node_meta ADD COLUMN committed_objects INTEGER NOT NULL DEFAULT 0;"
           "ALTER TABLE node_meta ADD COLUMN committed_bytes INTEGER NOT NULL DEFAULT 0;"
           "ALTER TABLE node_meta ADD COLUMN capability_count INTEGER NOT NULL DEFAULT 0;");
  reconcile_meta_counters_in_tx(db);
  exec_sql(db, "PRAGMA user_version=2;");
  tx.commit();
}

}  // namespace

bool verify_receipt(const Receipt& receipt, View node_verify_key) {
  try {
    auto vk = crypto::VerificationKey::import_raw(node_verify_key);
    const auto transcript = receipt_transcript(receipt);
    const View ctx{reinterpret_cast<const Byte*>(kReceiptContext), std::strlen(kReceiptContext)};
    return vk.verify(transcript, ctx, receipt.node_signature);
  } catch (...) {
    return false;
  }
}

struct Node::Impl {
  NodeId id{};
  Limits limits{};
  std::filesystem::path root;
  FdCloser lock_fd;
  DbHandle db;
  std::array<Byte, 32> receipt_key{};
  crypto::SigningKey signing_key;
  Bytes cached_verify_key;
  std::uint64_t now = 0;

  Impl(crypto::SigningKey sk) : signing_key(std::move(sk)) {}

  std::filesystem::path objects_dir() const { return root / "objects"; }
  std::filesystem::path staging_dir() const { return root / "staging"; }
  std::filesystem::path object_path(const ObjectId& object) const {
    return objects_dir() / hex(object);
  }

  void bump_reject_standalone() {
    try {
      Tx tx(db.get());
      exec_sql(db.get(), "UPDATE node_meta SET rejects = rejects + 1 WHERE singleton=1");
      tx.commit();
    } catch (...) {
    }
  }

  [[noreturn]] void deny(const char* why) {
    bump_reject_standalone();
    throw Denied(why);
  }

  [[noreturn]] void deny_in_tx(Tx& tx, const char* why) {
    exec_sql(db.get(), "UPDATE node_meta SET rejects = rejects + 1 WHERE singleton=1");
    tx.commit();
    throw Denied(why);
  }

  Digest receipt_mac(const Receipt& receipt) const {
    return hmac_sha256(View{receipt_key.data(), receipt_key.size()}, receipt_transcript(receipt));
  }

  crypto::Signature sign_receipt(const Receipt& receipt) const {
    const auto transcript = receipt_transcript(receipt);
    const View ctx{reinterpret_cast<const Byte*>(kReceiptContext), std::strlen(kReceiptContext)};
    return signing_key.sign(transcript, ctx);
  }

  struct StoredCap {
    Digest commitment{};
    std::uint8_t scopes = 0;
    std::uint64_t expires_at = 0;
    std::uint64_t byte_budget = 0;
    std::uint32_t put_budget = 0;
    std::uint32_t get_budget = 0;
  };

  // Read-only capability check (no write-lock needed). Sets *deny_reason on failure.
  std::optional<StoredCap> authenticate_cap_readonly(const Capability& presented,
                                                     Scope required_scope, const ObjectId& object,
                                                     const char** deny_reason) const {
    auto reject = [&](const char* why) -> std::optional<StoredCap> {
      if (deny_reason) *deny_reason = why;
      return std::nullopt;
    };
    if (CRYPTO_memcmp(presented.issuer.data(), id.data(), id.size()) != 0) {
      return reject("foreign capability issuer");
    }
    if (!same_resource(presented.resource, object)) {
      return reject("capability resource mismatch");
    }
    const Digest commitment = commit_token(presented.token);
    Query q(db.get(),
            "SELECT issuer,resource,scopes,expires_at,byte_budget,put_budget,get_budget,revoked "
            "FROM capabilities WHERE commitment=?");
    q.blob(1, commitment);
    if (!q.row()) {
      return reject("unknown capability");
    }
    const auto issuer_b = q.bytes(0);
    const auto res_b = q.bytes(1);
    const auto scopes = static_cast<std::uint8_t>(q.number(2));
    const auto expires_at = static_cast<std::uint64_t>(q.number(3));
    const auto byte_budget = static_cast<std::uint64_t>(q.number(4));
    const auto put_budget = static_cast<std::uint32_t>(q.number(5));
    const auto get_budget = static_cast<std::uint32_t>(q.number(6));
    const bool revoked = q.number(7) != 0;

    if (issuer_b.size() != 32 || CRYPTO_memcmp(issuer_b.data(), id.data(), 32) != 0) {
      return reject("capability issuer mismatch");
    }
    if (res_b.size() != 16 || CRYPTO_memcmp(res_b.data(), presented.resource.data(), 16) != 0) {
      return reject("capability resource mismatch");
    }
    if (scopes != presented.scopes || expires_at != presented.expires_at) {
      return reject("capability metadata mismatch");
    }
    if (revoked) {
      return reject("capability revoked");
    }
    if (now >= expires_at) {
      return reject("capability expired");
    }
    if (!has_scope(scopes, required_scope)) {
      return reject("capability scope denied");
    }
    return StoredCap{commitment, scopes, expires_at, byte_budget, put_budget, get_budget};
  }

  // Authenticates capability commitment, issuer, resource, revocation, expiry, and scope
  // inside an active DB transaction. Does NOT check admission budgets so exact-retry
  // recovery succeeds even at zero remaining budget.
  StoredCap authenticate_cap_in_tx(Tx& tx, const Capability& presented, Scope required_scope,
                                   const ObjectId& object) {
    const char* why = nullptr;
    auto cap = authenticate_cap_readonly(presented, required_scope, object, &why);
    if (!cap.has_value()) {
      deny_in_tx(tx, why ? why : "capability denied");
    }
    return *cap;
  }

  Receipt row_to_receipt(const ObjectId& object, const Query& q) const {
    Receipt r{};
    r.issuer = id;
    r.object = object;
    auto cc = q.bytes(0);
    auto wd = q.bytes(1);
    auto tag = q.bytes(5);
    auto sig = q.bytes(6);
    need(cc.size() == 32 && wd.size() == 32 && tag.size() == 32 && sig.size() == r.node_signature.size(),
         "corrupt receipt columns");
    std::copy_n(cc.begin(), 32, r.capability_commitment.begin());
    std::copy_n(wd.begin(), 32, r.wire_digest.begin());
    r.size = static_cast<std::uint64_t>(q.number(2));
    r.accepted_at = static_cast<std::uint64_t>(q.number(3));
    r.expires_at = static_cast<std::uint64_t>(q.number(4));
    std::copy_n(tag.begin(), 32, r.auth_tag.begin());
    std::copy_n(sig.begin(), r.node_signature.size(), r.node_signature.begin());
    const auto expect_mac = receipt_mac(r);
    need(CRYPTO_memcmp(expect_mac.data(), r.auth_tag.data(), 32) == 0,
         "receipt MAC verification failed");
    return r;
  }

  // The caller holds the SQLite writer lock from selection through unlink,
  // directory sync and quota release. A competing cleanup cannot unlink a
  // newly admitted object that happens to reuse the same identifier.
  std::uint32_t finish_deletions_in_tx(const ObjectId* only = nullptr) {
    std::vector<ObjectId> pending;
    {
      Query q(db.get(), only ? "SELECT object_id FROM objects WHERE state=2 AND object_id=?"
                             : "SELECT object_id FROM objects WHERE state=2");
      if (only) q.blob(1, *only);
      while (q.row()) {
        ObjectId oid{};
        auto bytes = q.bytes(0);
        need(bytes.size() == oid.size(), "invalid pending object id");
        std::copy(bytes.begin(), bytes.end(), oid.begin());
        pending.push_back(oid);
      }
    }
    if (pending.empty()) return 0;
    FdCloser dir(::open(objects_dir().c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    need(dir.fd >= 0, "open mailbox objects for deletion");
    std::uint32_t removed = 0;
    for (const auto& oid : pending) {
      if (::unlinkat(dir.fd, hex(oid).c_str(), 0) != 0 && errno != ENOENT) {
        if (only) fail("delete mailbox object file failed");
        continue;  // Retain both the row and its reservation for the next sweep.
      }
      fault("mailbox-after-delete-unlink");
      Query del(db.get(), "DELETE FROM objects WHERE state=2 AND object_id=? RETURNING size");
      del.blob(1, oid);
      need(del.row(), "missing pending object");
      const auto size = del.number(0);
      del.done();
      Query release(db.get(),
                    "UPDATE node_meta SET active_objects=active_objects-1, active_bytes=active_bytes-? "
                    "WHERE singleton=1 AND active_objects>0 AND active_bytes>=?");
      release.integer(1, size);
      release.integer(2, size);
      release.done();
      need(sqlite3_changes(db.get()) == 1, "mailbox deletion reservation mismatch");
      ++removed;
    }
    // Even ENOENT can follow a crash between the previous unlink and fsync.
    if (removed) need(::fsync(dir.fd) == 0, "sync mailbox object deletion");
    return removed;
  }

  // Exclusive-lock crash reconciliation. Only runs when LOCK_EX|LOCK_NB succeeds at startup,
  // guaranteeing we never touch another live writer's in-flight staged files.
  void recover_exclusive() {
    std::error_code ec;
    // 1. Reconcile unfinished staged and deleting DB rows atomically.
    {
      Tx tx(db.get());
      struct StagedRow {
        ObjectId object{};
        Digest cap{};
        std::uint64_t size = 0;
        std::string stage_name;
      };
      std::vector<StagedRow> staged;
      {
        Query q(db.get(),
                "SELECT object_id,cap_commitment,size,stage_name FROM objects WHERE state=0");
        while (q.row()) {
          StagedRow s{};
          auto ob = q.bytes(0);
          auto cb = q.bytes(1);
          if (ob.size() == 16 && cb.size() == 32) {
            std::copy_n(ob.begin(), 16, s.object.begin());
            std::copy_n(cb.begin(), 32, s.cap.begin());
            s.size = static_cast<std::uint64_t>(q.number(2));
            s.stage_name = std::string(q.text(3));
            staged.push_back(std::move(s));
          }
        }
      }
      for (const auto& s : staged) {
        const auto prefix = hex(s.object) + "-";
        need(s.stage_name.size() == prefix.size() + 16 + 4 && s.stage_name.starts_with(prefix) &&
                 s.stage_name.ends_with(".obj") &&
                 s.stage_name.substr(prefix.size(), 16).find_first_not_of("0123456789abcdef") ==
                     std::string::npos,
             "invalid mailbox stage name");
        if (!unlink_or_absent(staging_dir() / s.stage_name) ||
            !unlink_or_absent(object_path(s.object))) {
          continue;  // Keep the reservation and retry on the next exclusive reopen.
        }
        Query refund(db.get(),
                     "UPDATE capabilities SET put_budget = put_budget + 1, "
                     "byte_budget = byte_budget + ? WHERE commitment = ?");
        refund.integer(1, static_cast<std::int64_t>(s.size));
        refund.blob(2, s.cap);
        refund.done();
        Query del(db.get(), "DELETE FROM objects WHERE object_id=? AND state=0");
        del.blob(1, s.object);
        del.done();
      }

      if (!staged.empty()) {
        fsync_dir(staging_dir());
        fsync_dir(objects_dir());
      }
      reconcile_meta_counters_in_tx(db.get());
      finish_deletions_in_tx();
      tx.commit();
    }

    // 2. Sweep any remaining orphan files in staging/.
    if (std::filesystem::exists(staging_dir(), ec)) {
      for (const auto& entry : std::filesystem::directory_iterator(staging_dir(), ec)) {
        Query q(db.get(), "SELECT 1 FROM objects WHERE state=0 AND stage_name=?");
        q.text_arg(1, entry.path().filename().string());
        if (!q.row()) (void)unlink_or_absent(entry.path());
      }
    }

    // 3. Only sweep untracked files. Deleting rows still own their reservations.
    if (std::filesystem::exists(objects_dir(), ec)) {
      for (const auto& entry : std::filesystem::directory_iterator(objects_dir(), ec)) {
        if (!entry.is_regular_file(ec)) {
          continue;
        }
        ObjectId oid{};
        if (!parse_hex16(entry.path().filename().string(), &oid)) {
          std::filesystem::remove(entry.path(), ec);
          continue;
        }
        Query q(db.get(), "SELECT state FROM objects WHERE object_id=?");
        q.blob(1, oid);
        if (!q.row()) {
          std::filesystem::remove(entry.path(), ec);
        }
      }
      fsync_dir(objects_dir());
    }
  }
};

Node::Node(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Node::~Node() = default;
Node::Node(Node&&) noexcept = default;
Node& Node::operator=(Node&&) noexcept = default;

Node Node::provision(const std::filesystem::path& root, NodeId id, Limits limits) {
  need(!root.empty(), "mailbox root required");
  validate_limits(limits);
  reject_symlink(root);
  need(::mkdir(root.c_str(), 0700) == 0, "mailbox root already exists or cannot be created");
  need(::mkdir((root / "objects").c_str(), 0700) == 0, "create objects dir");
  need(::mkdir((root / "staging").c_str(), 0700) == 0, "create staging dir");

  FdCloser lock_fd(::open((root / ".lock").c_str(), O_RDWR | O_CREAT | O_NOFOLLOW, 0600));
  need(lock_fd.fd >= 0, "open mailbox lock");
  need(::flock(lock_fd.fd, LOCK_EX) == 0, "acquire exclusive lock");

  auto receipt_key = random_bytes<32>();
  write_exclusive_file(root / "receipt.key", View{receipt_key.data(), receipt_key.size()});
  auto signing_key = crypto::SigningKey::generate();
  auto seed = signing_key.export_seed();
  write_exclusive_file(root / "node.key", seed.view());
  auto vk = signing_key.export_public();

  auto db = open_mailbox_db(root / "mailbox.db", true);
  init_schema(db.get(), id, vk);
  fsync_dir(root);

  need(::flock(lock_fd.fd, LOCK_SH) == 0, "downgrade mailbox lock");

  auto impl = std::make_unique<Impl>(std::move(signing_key));
  impl->id = id;
  impl->limits = limits;
  impl->root = root;
  impl->lock_fd = std::move(lock_fd);
  impl->db = std::move(db);
  impl->receipt_key = receipt_key;
  impl->cached_verify_key = std::move(vk);
  return Node{std::move(impl)};
}

Node Node::reopen(const std::filesystem::path& root, NodeId id, Limits limits) {
  validate_limits(limits);
  need(!root.empty(), "mailbox root required");
  reject_symlink(root);
  reject_symlink(root / "objects");
  reject_symlink(root / "staging");
  need(std::filesystem::exists(root / "mailbox.db"), "mailbox db missing");

  FdCloser lock_fd(::open((root / ".lock").c_str(), O_RDWR | O_CREAT | O_NOFOLLOW, 0600));
  need(lock_fd.fd >= 0, "open mailbox lock");
  bool exclusive_recovery = (::flock(lock_fd.fd, LOCK_EX | LOCK_NB) == 0);
  if (!exclusive_recovery) {
    need(errno == EWOULDBLOCK, "flock error");
    need(::flock(lock_fd.fd, LOCK_SH) == 0, "acquire shared mailbox lock");
  }

  auto key_blob = read_file_bounded(root / "receipt.key", 64);
  need(key_blob.size() == 32, "receipt key size");
  auto seed_blob = read_file_bounded(root / "node.key", 64);
  auto signing_key = crypto::SigningKey::import_seed(seed_blob);
  auto vk = signing_key.export_public();

  auto db = open_mailbox_db(root / "mailbox.db", false);
  need(pragma_int(db.get(), "PRAGMA application_id") == kAppId, "mailbox db app id mismatch");
  const int uv = pragma_int(db.get(), "PRAGMA user_version");
  if (uv == 1) {
    migrate_v1_to_v2(db.get());
  } else {
    need(uv == kSchemaVersion, "mailbox db schema mismatch");
  }

  {
    Query meta(db.get(), "SELECT node_id,verify_key FROM node_meta WHERE singleton=1");
    need(meta.row(), "node_meta missing");
    auto stored_id = meta.bytes(0);
    auto stored_vk = meta.bytes(1);
    need(stored_id.size() == 32 && CRYPTO_memcmp(stored_id.data(), id.data(), 32) == 0,
         "node id mismatch");
    need(stored_vk.size() == vk.size() &&
             CRYPTO_memcmp(stored_vk.data(), vk.data(), vk.size()) == 0,
         "node verify key mismatch");
  }

  auto impl = std::make_unique<Impl>(std::move(signing_key));
  impl->id = id;
  impl->limits = limits;
  impl->root = root;
  impl->lock_fd = std::move(lock_fd);
  impl->db = std::move(db);
  std::copy_n(key_blob.begin(), 32, impl->receipt_key.begin());
  impl->cached_verify_key = std::move(vk);

  if (exclusive_recovery) {
    impl->recover_exclusive();
    need(::flock(impl->lock_fd.fd, LOCK_SH) == 0, "downgrade mailbox lock");
  }
  return Node{std::move(impl)};
}

const NodeId& Node::id() const noexcept { return impl_->id; }
Bytes Node::verify_key() const { return impl_->cached_verify_key; }
void Node::set_clock(std::uint64_t now) noexcept { impl_->now = now; }

Capability Node::issue(ResourceId resource, std::uint8_t scopes, std::uint64_t ttl,
                       std::uint64_t byte_budget, std::uint32_t put_budget,
                       std::uint32_t get_budget) {
  need(scopes != 0 && ttl > 0 && ttl <= impl_->limits.max_ttl_seconds,
       "invalid capability parameters");
  need(impl_->now <= UINT64_MAX - ttl, "ttl overflow");
  need(byte_budget <= static_cast<std::uint64_t>(INT64_MAX), "byte budget overflow");

  Capability cap{};
  cap.token = random_bytes<32>();
  cap.issuer = impl_->id;
  cap.resource = resource;
  cap.scopes = scopes;
  cap.expires_at = impl_->now + ttl;
  cap.byte_budget = byte_budget;
  cap.put_budget = put_budget;
  cap.get_budget = get_budget;

  const Digest commitment = commit_token(cap.token);

  Tx tx(impl_->db.get());
  Query cnt(impl_->db.get(), "SELECT capability_count FROM node_meta WHERE singleton=1");
  need(cnt.row(), "cap count");
  if (static_cast<std::uint64_t>(cnt.number(0)) >= impl_->limits.max_capabilities) {
    impl_->deny_in_tx(tx, "capability quota");
  }
  Query ins(impl_->db.get(),
            "INSERT INTO capabilities"
            "(commitment,issuer,resource,scopes,expires_at,byte_budget,put_budget,get_budget,revoked) "
            "VALUES(?,?,?,?,?,?,?,?,0)");
  ins.blob(1, commitment);
  ins.blob(2, cap.issuer);
  ins.blob(3, cap.resource);
  ins.integer(4, cap.scopes);
  ins.integer(5, static_cast<std::int64_t>(cap.expires_at));
  ins.integer(6, static_cast<std::int64_t>(cap.byte_budget));
  ins.integer(7, cap.put_budget);
  ins.integer(8, cap.get_budget);
  ins.done();
  exec_sql(impl_->db.get(),
           "UPDATE node_meta SET capability_count = capability_count + 1 WHERE singleton=1");
  tx.commit();
  return cap;
}

bool Node::revoke(const Digest& capability_commitment) {
  Tx tx(impl_->db.get());
  Query upd(impl_->db.get(), "UPDATE capabilities SET revoked=1 WHERE commitment=? AND revoked=0");
  upd.blob(1, capability_commitment);
  upd.done();
  const bool changed = sqlite3_changes(impl_->db.get()) > 0;
  tx.commit();
  return changed;
}

Receipt Node::put(const Capability& cap, const ObjectId& object, View wire) {
  if (wire.empty() || wire.size() > impl_->limits.max_object_bytes) {
    impl_->deny("object size");
  }
  const Digest digest = crypto::sha256(wire);
  std::string stage_name;
  Digest cap_commitment{};
  std::uint64_t accepted_at = impl_->now;
  const std::uint64_t retention_ttl =
      std::min(impl_->limits.default_ttl_seconds, impl_->limits.max_ttl_seconds);
  need(impl_->now <= UINT64_MAX - retention_ttl, "retention ttl overflow");
  const std::uint64_t obj_expires_at = impl_->now + retention_ttl;

  // Phase 1: Authenticate capability; recover accepted exact-byte retry without spending
  // admission budget; otherwise atomically reserve O(1) quotas + budget and insert staged row.
  std::optional<Receipt> retry_candidate;
  {
    Tx tx(impl_->db.get());
    const auto live = impl_->authenticate_cap_in_tx(tx, cap, Scope::put, object);
    cap_commitment = live.commitment;

    Query existing(impl_->db.get(),
                   "SELECT cap_commitment,wire_digest,size,accepted_at,expires_at,auth_tag,"
                   "node_signature,state FROM objects WHERE object_id=?");
    existing.blob(1, object);
    if (existing.row()) {
      const int state = static_cast<int>(existing.number(7));
      if (state != kStateCommitted) {
        impl_->deny_in_tx(tx, "object in flight or deleting");
      }
      const auto stored_digest = existing.bytes(1);
      const auto stored_size = static_cast<std::uint64_t>(existing.number(2));
      const auto stored_exp = static_cast<std::uint64_t>(existing.number(4));
      if (stored_digest.size() != 32 ||
          CRYPTO_memcmp(stored_digest.data(), digest.data(), 32) != 0 ||
          stored_size != wire.size()) {
        impl_->deny_in_tx(tx, "object conflict");
      }
      if (impl_->now >= stored_exp) {
        impl_->deny_in_tx(tx, "object expired");
      }
      retry_candidate = impl_->row_to_receipt(object, existing);
      tx.commit();  // Release write lock before disk integrity verification.
    } else {
      // New admission: check capability budgets + O(1) global node store quotas.
      if (live.put_budget == 0) {
        impl_->deny_in_tx(tx, "put budget exhausted");
      }
      if (wire.size() > live.byte_budget) {
        impl_->deny_in_tx(tx, "byte budget exhausted");
      }
      Query quota(impl_->db.get(),
                  "SELECT active_objects, active_bytes FROM node_meta WHERE singleton=1");
      need(quota.row(), "quota query");
      const auto cur_objects = static_cast<std::uint64_t>(quota.number(0));
      const auto cur_bytes = static_cast<std::uint64_t>(quota.number(1));
      if (cur_objects >= impl_->limits.max_objects) {
        impl_->deny_in_tx(tx, "object quota");
      }
      if (cur_bytes > impl_->limits.max_store_bytes ||
          wire.size() > impl_->limits.max_store_bytes - cur_bytes) {
        impl_->deny_in_tx(tx, "store quota");
      }

      Query deduct(impl_->db.get(),
                   "UPDATE capabilities SET put_budget = put_budget - 1, "
                   "byte_budget = byte_budget - ? "
                   "WHERE commitment = ? AND put_budget >= 1 AND byte_budget >= ?");
      deduct.integer(1, static_cast<std::int64_t>(wire.size()));
      deduct.blob(2, cap_commitment);
      deduct.integer(3, static_cast<std::int64_t>(wire.size()));
      deduct.done();
      need(sqlite3_changes(impl_->db.get()) == 1, "budget deduction race");

      stage_name = hex(object) + "-" + hex(random_bytes<8>()) + ".obj";
      Query ins(impl_->db.get(),
                "INSERT INTO objects"
                "(object_id,cap_commitment,wire_digest,size,accepted_at,expires_at,state,stage_name) "
                "VALUES(?,?,?,?,?,?,0,?)");
      ins.blob(1, object);
      ins.blob(2, cap_commitment);
      ins.blob(3, digest);
      ins.integer(4, static_cast<std::int64_t>(wire.size()));
      ins.integer(5, static_cast<std::int64_t>(accepted_at));
      ins.integer(6, static_cast<std::int64_t>(obj_expires_at));
      ins.text_arg(7, stage_name);
      ins.done();

      Query reserve(impl_->db.get(),
                    "UPDATE node_meta SET active_objects = active_objects + 1, "
                    "active_bytes = active_bytes + ? WHERE singleton=1");
      reserve.integer(1, static_cast<std::int64_t>(wire.size()));
      reserve.done();
      tx.commit();
    }
  }
  if (retry_candidate.has_value()) {
    // Verify on-disk integrity outside the SQLite write lock.
    if (!verify_object_file_integrity(impl_->object_path(object), retry_candidate->size, digest)) {
      throw std::runtime_error("durable object missing or corrupt on retry");
    }
    Tx tx(impl_->db.get());
    Query chk(impl_->db.get(), "SELECT state FROM objects WHERE object_id=?");
    chk.blob(1, object);
    if (!chk.row() || chk.number(0) != kStateCommitted) {
      impl_->deny_in_tx(tx, "object deleted during retry");
    }
    exec_sql(impl_->db.get(), "UPDATE node_meta SET retries = retries + 1 WHERE singleton=1");
    tx.commit();
    return *retry_candidate;
  }
  fault("mailbox-after-stage-db");

  // Phase 2: Durable exclusive staging + immutable object publication on disk.
  const auto staged_path = impl_->staging_dir() / stage_name;
  const auto final_path = impl_->object_path(object);
  bool published = false;
  try {
    write_exclusive_file(staged_path, wire);
    fault("mailbox-after-stage-file");
    need(::rename(staged_path.c_str(), final_path.c_str()) == 0, "publish mailbox object");
    published = true;
    fsync_dir(impl_->objects_dir());
  } catch (...) {
    // Leave the staged row charged if cleanup or publication durability is uncertain.
    if (published || !unlink_or_absent(staged_path)) throw;
    fsync_dir(impl_->staging_dir());
    try {
      Tx rtx(impl_->db.get());
      Query del(impl_->db.get(), "DELETE FROM objects WHERE object_id=? AND state=0");
      del.blob(1, object);
      del.done();
      if (sqlite3_changes(impl_->db.get()) == 1) {
        Query refund(impl_->db.get(),
                     "UPDATE capabilities SET put_budget = put_budget + 1, "
                     "byte_budget = byte_budget + ? WHERE commitment = ?");
        refund.integer(1, static_cast<std::int64_t>(wire.size()));
        refund.blob(2, cap_commitment);
        refund.done();
        Query unres(impl_->db.get(),
                    "UPDATE node_meta SET active_objects = active_objects - 1, "
                    "active_bytes = active_bytes - ? WHERE singleton=1");
        unres.integer(1, static_cast<std::int64_t>(wire.size()));
        unres.done();
      }
      rtx.commit();
    } catch (...) {
    }
    throw;
  }
  fault("mailbox-after-publish-file");

  // Phase 3: Compute authenticated local MAC + remotely verifiable ML-DSA-65 receipt and commit.
  Receipt receipt{};
  receipt.issuer = impl_->id;
  receipt.object = object;
  receipt.capability_commitment = cap_commitment;
  receipt.wire_digest = digest;
  receipt.size = wire.size();
  receipt.accepted_at = accepted_at;
  receipt.expires_at = obj_expires_at;
  receipt.auth_tag = impl_->receipt_mac(receipt);
  receipt.node_signature = impl_->sign_receipt(receipt);

  {
    Tx tx(impl_->db.get());
    Query upd(impl_->db.get(),
              "UPDATE objects SET state=1, auth_tag=?, node_signature=? "
              "WHERE object_id=? AND state=0");
    upd.blob(1, receipt.auth_tag);
    upd.blob(2, receipt.node_signature);
    upd.blob(3, object);
    upd.done();
    need(sqlite3_changes(impl_->db.get()) == 1, "commit receipt transition");
    Query meta_commit(impl_->db.get(),
                      "UPDATE node_meta SET puts_accepted = puts_accepted + 1, "
                      "committed_objects = committed_objects + 1, "
                      "committed_bytes = committed_bytes + ? WHERE singleton=1");
    meta_commit.integer(1, static_cast<std::int64_t>(wire.size()));
    meta_commit.done();
    tx.commit();
  }
  fault("mailbox-after-commit");
  return receipt;
}

Bytes Node::get(const Capability& cap, const ObjectId& object) {
  Digest expected_digest{};
  std::uint64_t expected_size = 0;

  // Phase 1: Read-only lookup (never holds SQLite write lock across disk I/O + SHA-256).
  {
    Tx rtx(impl_->db.get(), false);
    const char* deny_why = nullptr;
    const auto live = impl_->authenticate_cap_readonly(cap, Scope::get, object, &deny_why);
    if (!live.has_value()) {
      rtx.commit();
      impl_->deny(deny_why ? deny_why : "capability denied");
    }
    if (live->get_budget == 0) {
      rtx.commit();
      impl_->deny("get budget exhausted");
    }
    Query q(impl_->db.get(),
            "SELECT cap_commitment,wire_digest,size,accepted_at,expires_at,auth_tag,"
            "node_signature,state FROM objects WHERE object_id=?");
    q.blob(1, object);
    if (!q.row() || q.number(7) != kStateCommitted) {
      rtx.commit();
      impl_->deny("missing object");
    }
    const Receipt r = impl_->row_to_receipt(object, q);
    if (impl_->now >= r.expires_at) {
      rtx.commit();
      impl_->deny("object expired");
    }
    expected_digest = r.wire_digest;
    expected_size = r.size;
    rtx.commit();
  }

  // Phase 2: Read and integrity-verify immutable ciphertext file outside SQLite write lock.
  const auto path = impl_->object_path(object);
  if (!std::filesystem::exists(path)) {
    throw std::runtime_error("durable object file missing");
  }
  auto wire = read_file_bounded(path, impl_->limits.max_object_bytes);
  need(wire.size() == expected_size, "durable object size mismatch");
  const auto actual = crypto::sha256(wire);
  need(CRYPTO_memcmp(actual.data(), expected_digest.data(), 32) == 0, "durable digest mismatch");

  // Phase 3: Linearizable atomic budget deduction & revocation/state re-check.
  {
    Tx tx(impl_->db.get());
    const auto live = impl_->authenticate_cap_in_tx(tx, cap, Scope::get, object);
    if (live.get_budget == 0) {
      impl_->deny_in_tx(tx, "get budget exhausted");
    }
    Query chk(impl_->db.get(), "SELECT state, expires_at FROM objects WHERE object_id=?");
    chk.blob(1, object);
    if (!chk.row() || chk.number(0) != kStateCommitted) {
      impl_->deny_in_tx(tx, "missing object");
    }
    if (impl_->now >= static_cast<std::uint64_t>(chk.number(1))) {
      impl_->deny_in_tx(tx, "object expired");
    }
    Query deduct(impl_->db.get(),
                 "UPDATE capabilities SET get_budget = get_budget - 1 "
                 "WHERE commitment = ? AND get_budget >= 1");
    deduct.blob(1, live.commitment);
    deduct.done();
    if (sqlite3_changes(impl_->db.get()) != 1) {
      impl_->deny_in_tx(tx, "get budget exhausted");
    }
    exec_sql(impl_->db.get(), "UPDATE node_meta SET gets_served = gets_served + 1 WHERE singleton=1");
    tx.commit();
  }
  return wire;
}

void Node::remove(const Capability& cap, const ObjectId& object) {
  // Phase 1: Mark deleting inside SQLite so get()/receipt() immediately stop serving.
  {
    Tx tx(impl_->db.get());
    (void)impl_->authenticate_cap_in_tx(tx, cap, Scope::remove, object);
    Query qsz(impl_->db.get(), "SELECT size FROM objects WHERE object_id=? AND state=1");
    qsz.blob(1, object);
    if (!qsz.row()) {
      impl_->deny_in_tx(tx, "missing object");
    }
    const auto obj_size = qsz.number(0);
    Query mark(impl_->db.get(),
               "UPDATE objects SET state=2 WHERE object_id=? AND state=1");
    mark.blob(1, object);
    mark.done();
    if (sqlite3_changes(impl_->db.get()) != 1) {
      impl_->deny_in_tx(tx, "missing object");
    }
    Query dec(impl_->db.get(),
              "UPDATE node_meta SET committed_objects = committed_objects - 1, "
              "committed_bytes = committed_bytes - ? WHERE singleton=1");
    dec.integer(1, obj_size);
    dec.done();
    tx.commit();
  }
  fault("mailbox-after-delete-mark");

  Tx tx(impl_->db.get());
  impl_->finish_deletions_in_tx(&object);
  tx.commit();
}

std::optional<Receipt> Node::receipt(const Capability& cap, const ObjectId& object) {
  const auto scope = has_scope(cap.scopes, Scope::receipt) ? Scope::receipt : Scope::get;
  std::optional<Receipt> found;
  {
    Tx rtx(impl_->db.get(), false);
    const char* deny_why = nullptr;
    if (!impl_->authenticate_cap_readonly(cap, scope, object, &deny_why).has_value()) {
      rtx.commit();
      impl_->deny(deny_why ? deny_why : "capability denied");
    }
    Query q(impl_->db.get(),
            "SELECT cap_commitment,wire_digest,size,accepted_at,expires_at,auth_tag,"
            "node_signature,state FROM objects WHERE object_id=?");
    q.blob(1, object);
    if (!q.row() || q.number(7) != kStateCommitted) {
      rtx.commit();
      return std::nullopt;
    }
    Receipt r = impl_->row_to_receipt(object, q);
    if (impl_->now >= r.expires_at) {
      rtx.commit();
      return std::nullopt;
    }
    found = std::move(r);
    rtx.commit();
  }
  // Never return a valid receipt if the underlying durable object is missing or tampered!
  need(verify_object_file_integrity(impl_->object_path(object), found->size, found->wire_digest),
       "durable object missing or corrupt");
  return found;
}

std::uint32_t Node::gc_expired() {
  std::uint32_t removed = 0;


  // Phase 1: Drop expired capabilities and mark expired committed objects as deleting.
  {
    Tx tx(impl_->db.get());
    Query del_caps(impl_->db.get(), "DELETE FROM capabilities WHERE expires_at <= ?");
    del_caps.integer(1, static_cast<std::int64_t>(impl_->now));
    del_caps.done();
    const auto caps_deleted = static_cast<std::uint32_t>(sqlite3_changes(impl_->db.get()));
    removed += caps_deleted;
    if (caps_deleted > 0) {
      Query dc(impl_->db.get(),
               "UPDATE node_meta SET capability_count = capability_count - ? WHERE singleton=1");
      dc.integer(1, static_cast<std::int64_t>(caps_deleted));
      dc.done();
    }

    Query mark(impl_->db.get(),
               "UPDATE objects SET state=2 WHERE state=1 AND expires_at<=? RETURNING size");
    mark.integer(1, static_cast<std::int64_t>(impl_->now));
    std::int64_t count = 0, bytes = 0;
    while (mark.row()) {
      ++count;
      bytes += mark.number(0);
    }
    if (count) {
      Query dec(impl_->db.get(),
                "UPDATE node_meta SET committed_objects=committed_objects-?, "
                "committed_bytes=committed_bytes-? WHERE singleton=1");
      dec.integer(1, count);
      dec.integer(2, bytes);
      dec.done();
    }
    tx.commit();
  }

  // Include failed or interrupted deletions from earlier passes.
  Tx tx(impl_->db.get());
  removed += impl_->finish_deletions_in_tx();
  if (removed) {
    Query bump(impl_->db.get(), "UPDATE node_meta SET gc_removed=gc_removed+? WHERE singleton=1");
    bump.integer(1, removed);
    bump.done();
  }
  tx.commit();
  return removed;
}

OperatorView Node::visibility() const {
  OperatorView out{};
  out.node = impl_->id;
  Tx tx(impl_->db.get(), false);
  Query meta(impl_->db.get(),
             "SELECT puts_accepted,gets_served,rejects,retries,gc_removed,"
             "committed_objects,committed_bytes "
             "FROM node_meta WHERE singleton=1");
  if (meta.row()) {
    out.puts_accepted = static_cast<std::uint32_t>(meta.number(0));
    out.gets_served = static_cast<std::uint32_t>(meta.number(1));
    out.rejects = static_cast<std::uint32_t>(meta.number(2));
    out.retries = static_cast<std::uint32_t>(meta.number(3));
    out.gc_removed = static_cast<std::uint32_t>(meta.number(4));
    out.objects = static_cast<std::uint32_t>(meta.number(5));
    out.stored_bytes = static_cast<std::uint64_t>(meta.number(6));
  }
  tx.commit();
  return out;
}

}  // namespace sealed::mailbox
