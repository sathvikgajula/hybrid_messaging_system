#include "sealed/vault.hpp"
#include <algorithm>
#include <cstring>
#include <limits>
#include <mutex>
#include <source_location>
#include <stdexcept>
#include <string_view>
#include <sys/stat.h>
#include <sqlite3.h>
#ifdef SEALED_VAULT_TEST_FAULTS
#include <cstdlib>
#endif

namespace sealed::storage {
namespace {
using crypto::Byte;
using crypto::Secret;
constexpr std::size_t record_limit = 1024 * 1024;
constexpr std::size_t max_label_bytes = 256;
void need(bool b, const char* why) { if (!b) throw std::runtime_error(why); }
void ok(int rc, std::source_location at = std::source_location::current()) {
    if (rc != SQLITE_OK) throw std::runtime_error(std::string("vault: ") + sqlite3_errstr(rc) +
        " at " + at.function_name() + ":" + std::to_string(at.line()));
}
void fault([[maybe_unused]] const char* point) {
#ifdef SEALED_VAULT_TEST_FAULTS
    const char* at = std::getenv("SEALED_TEST_CRASH_AT");
    if (at && std::string_view(at) == point) std::_Exit(71);
#endif
}
void new_dir(const std::filesystem::path& path) {
    // POSIX development target. mkdir is exclusive and private at creation.
    need(::mkdir(path.c_str(), 0700) == 0, "new private vault directory required");
}
struct Close { void operator()(sqlite3* p) const noexcept { sqlite3_close_v2(p); } };
using DB = std::unique_ptr<sqlite3, Close>;
struct Finalize { void operator()(sqlite3_stmt* p) const noexcept { sqlite3_finalize(p); } };
struct Query {
    std::unique_ptr<sqlite3_stmt, Finalize> stmt;
    Query(sqlite3* db, const char* sql) {
        sqlite3_stmt* p{};
        int rc = sqlite3_prepare_v2(db, sql, -1, &p, nullptr);
        stmt.reset(p); ok(rc);
    }
    void blob(int i, View b) {
        static constexpr Byte empty{};
        ok(sqlite3_bind_blob64(stmt.get(), i, b.empty() ? &empty : b.data(), b.size(), SQLITE_TRANSIENT));
    }
    void text_arg(int i, std::string_view s) {
        ok(sqlite3_bind_text64(stmt.get(), i, s.empty() ? "" : s.data(), s.size(), SQLITE_TRANSIENT, SQLITE_UTF8));
    }
    void integer(int i, std::int64_t n) { ok(sqlite3_bind_int64(stmt.get(), i, n)); }
    bool row() {
        int rc = sqlite3_step(stmt.get());
        if (rc == SQLITE_DONE) return false;
        need(rc == SQLITE_ROW, "vault query failed"); return true;
    }
    void done() { need(!row(), "unexpected result"); }
    std::int64_t number(int i = 0) const {
        need(sqlite3_column_type(stmt.get(), i) == SQLITE_INTEGER, "invalid stored integer");
        return sqlite3_column_int64(stmt.get(), i);
    }
    View bytes(int i = 0) const {
        need(sqlite3_column_type(stmt.get(), i) == SQLITE_BLOB, "invalid stored blob");
        auto* p = static_cast<const Byte*>(sqlite3_column_blob(stmt.get(), i));
        auto n = sqlite3_column_bytes(stmt.get(), i);
        need(n >= 0 && static_cast<std::size_t>(n) <= record_limit && (!n || p), "invalid stored length");
        return {p, static_cast<std::size_t>(n)};
    }
    std::string_view text(int i = 0) const {
        auto* p = sqlite3_column_text(stmt.get(), i);
        need(p, "invalid database setting");
        return {reinterpret_cast<const char*>(p), static_cast<std::size_t>(sqlite3_column_bytes(stmt.get(), i))};
    }
};
void exec(sqlite3* db, const char* sql) { ok(sqlite3_exec(db, sql, nullptr, nullptr, nullptr)); }
struct Tx {
    sqlite3* db;
    explicit Tx(sqlite3* p, bool write = true) : db(p) { exec(p, write ? "BEGIN IMMEDIATE" : "BEGIN"); }
    ~Tx() { if (db) sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr); }
    void commit() { exec(db, "COMMIT"); db = nullptr; }
    Tx(const Tx&) = delete;
};
Secret copy_secret(View b) { Secret out(b.size()); std::ranges::copy(b, out.writable().begin()); return out; }
DB connect(const std::filesystem::path& path, View key, bool create, bool use_wal = true) {
    need(key.size() == 32, "expected independent 256-bit vault key");
    sqlite3* raw{};
    int rc = sqlite3_open_v2(path.c_str(), &raw, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_NOFOLLOW |
                          (create ? SQLITE_OPEN_CREATE : 0), nullptr);
    DB db(raw); ok(rc);
    if (create) {
        ::chmod(path.c_str(), 0600);
    }
    // SQLCipher interprets arbitrary bytes as a passphrase; the documented
    // raw-key form avoids applying an implicit PBKDF2 to the random master key.
    Secret material(67); auto b = material.writable(); b[0] = 'x'; b[1] = '\''; b[66] = '\'';
    constexpr char digits[] = "0123456789abcdef";
    for (std::size_t i = 0; i < 32; ++i) { b[2 + i * 2] = digits[key[i] >> 4]; b[3 + i * 2] = digits[key[i] & 15]; }
    ok(sqlite3_key(raw, b.data(), 67));
    Query version(raw, "PRAGMA cipher_version");
    need(version.row() && version.text().starts_with("4.21.0 ") && !version.row(), "unsupported SQLCipher runtime");
    sqlite3_limit(raw, SQLITE_LIMIT_LENGTH, 4 * record_limit);
    ok(sqlite3_busy_timeout(raw, 2500));
    exec(raw, "PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; PRAGMA synchronous=FULL;");
    // Read page 1 using the key before changing the journal mode.
    Query schema(raw, "SELECT count(*) FROM sqlite_schema");
    need(schema.row() && schema.number() >= 0 && !schema.row(), "unreadable schema");
    if (use_wal) {
        Query wal(raw, "PRAGMA journal_mode=WAL");
        need(wal.row() && wal.text() == "wal" && !wal.row(), "encrypted WAL required");
    }
    Query cap(raw, "PRAGMA max_page_count=65536");
    need(cap.row() && cap.number() == 65536, "vault exceeds development database limit");
    return db;
}
constexpr int active_role = 0x53564131, history_role = 0x53564831, backup_role = 0x53564231;
int setting(sqlite3* db, const char* sql) { Query q(db, sql); need(q.row(), "missing setting"); return int(q.number()); }
void initialize(sqlite3* db, int role, View pair) {
    Tx tx(db);
    exec(db, "CREATE TABLE vault_pair(id BLOB NOT NULL CHECK(length(id)=32));");
    Query add(db, "INSERT INTO vault_pair VALUES(?)"); add.blob(1, pair); add.done();
    if (role == active_role) {
        exec(db, "PRAGMA application_id=0x53564131;"
          "CREATE TABLE streams(id BLOB PRIMARY KEY, rev INTEGER NOT NULL, state BLOB NOT NULL) WITHOUT ROWID;"
          "CREATE TABLE outbox(op BLOB PRIMARY KEY, wire BLOB NOT NULL) WITHOUT ROWID;"
          "CREATE TABLE received(op BLOB PRIMARY KEY, stream BLOB NOT NULL, wire_hash BLOB NOT NULL,"
          " payload BLOB, ack INTEGER NOT NULL CHECK(ack IN(0,1)), CHECK((payload IS NULL)=ack)) WITHOUT ROWID;");
    } else {
        exec(db, role == history_role ? "PRAGMA application_id=0x53564831" : "PRAGMA application_id=0x53564231");
        exec(db, "CREATE TABLE history(op BLOB PRIMARY KEY,stream BLOB NOT NULL,wire_hash BLOB NOT NULL,"
                " payload BLOB NOT NULL) WITHOUT ROWID;");
    }
    exec(db, "PRAGMA user_version=1"); tx.commit();
}
crypto::Bytes validate(sqlite3* db, int role) {
    need(setting(db, "PRAGMA application_id") == role && setting(db, "PRAGMA user_version") == 1, "vault role or version mismatch");
    Query q(db, "SELECT id FROM vault_pair"); need(q.row() && q.bytes().size() == 32, "invalid vault pair");
    auto b = q.bytes(); crypto::Bytes result(b.begin(), b.end()); need(!q.row(), "ambiguous vault pair"); return result;
}
void migrate(sqlite3* db, int role) {
    // v1 -> v2 adds handoff/delivered tracking.
    // v2 -> v3 adds encrypted account_meta, contacts, and import_journal tables to active.db.
    // Never adopt an unknown database or future schema version.
    Tx tx(db);
    need(setting(db, "PRAGMA application_id") == role, "unexpected vault role");
    int version = setting(db, "PRAGMA user_version");
    if (version == 1) {
        validate(db, role);
        if (role == active_role) {
            exec(db, "CREATE INDEX IF NOT EXISTS handoffs ON received(op) WHERE ack=0;"
                "CREATE TABLE IF NOT EXISTS delivered(op BLOB PRIMARY KEY) WITHOUT ROWID;");
        }
        exec(db, "PRAGMA user_version=2");
        version = 2;
    }
    if (version == 2) {
        if (role == active_role) {
            exec(db,
                "CREATE TABLE IF NOT EXISTS account_meta("
                " singleton INTEGER PRIMARY KEY CHECK(singleton=1),"
                " account_id BLOB NOT NULL CHECK(length(account_id)=32),"
                " device_id BLOB NOT NULL CHECK(length(device_id)=32),"
                " label TEXT NOT NULL);"
                "CREATE TABLE IF NOT EXISTS contacts("
                " peer BLOB PRIMARY KEY CHECK(length(peer)=32),"
                " label TEXT NOT NULL,"
                " trust INTEGER NOT NULL CHECK(trust IN(0,1))) WITHOUT ROWID;"
                "CREATE TABLE IF NOT EXISTS import_journal("
                " import_id BLOB PRIMARY KEY CHECK(length(import_id)=16),"
                " source_sha256 BLOB NOT NULL CHECK(length(source_sha256)=32),"
                " state INTEGER NOT NULL CHECK(state IN(0,1)),"
                " imported_rows INTEGER NOT NULL CHECK(imported_rows>=0)) WITHOUT ROWID;");
        }
        exec(db, "PRAGMA user_version=3");
        version = 3;
    }
    need(version == 3, "unsupported vault schema");
    tx.commit();
}
crypto::Bytes pair_id(sqlite3* db) {
    Query q(db, "SELECT id FROM vault_pair"); need(q.row() && q.bytes().size() == 32, "missing vault identity");
    auto b = q.bytes(); crypto::Bytes out(b.begin(), b.end()); need(!q.row(), "ambiguous vault identity"); return out;
}
void bounded(View b) { need(!b.empty() && b.size() <= record_limit, "invalid record length"); }
void bounded_label(std::string_view label) { need(label.size() <= max_label_bytes, "label too long"); }
void advance(sqlite3* db, const Id& stream, std::int64_t rev, View state) {
    need(rev >= 0 && rev < std::numeric_limits<std::int64_t>::max(), "invalid revision");
    Query q(db, rev == 0 ? "INSERT INTO streams(rev,state,id) VALUES(?,?,?)" :
                       "UPDATE streams SET rev=?, state=? WHERE id=? AND rev=?");
    q.integer(1, rev + 1); q.blob(2, state); q.blob(3, stream); if (rev) q.integer(4, rev); q.done();
    need(sqlite3_changes(db) == 1, "stale protocol revision");
}
void capacity(sqlite3* db, const Limits& limits, std::size_t added, bool outgoing) {
    Query q(db, outgoing ? "SELECT count(*),coalesce(sum(length(wire)),0) FROM outbox" :
                        "SELECT count(*),coalesce(sum(length(payload)),0) FROM received WHERE ack=0");
    need(q.row() && q.number() < limits.pending_count && q.number(1) >= 0 &&
        static_cast<std::uint64_t>(q.number(1)) + added <= limits.pending_bytes, "queue full");
}

std::uint32_t import_history_rows_locked(sqlite3* h, const std::filesystem::path& backup_directory, View backup_key) {
    need(backup_key.size() == 32, "invalid backup key");
    need(std::filesystem::exists(backup_directory / "history-backup.db"), "history backup db missing");
    need(!std::filesystem::exists(backup_directory / "active.db"), "active db forbidden in backup");
    auto src = connect(backup_directory / "history-backup.db", backup_key, false, false);
    need(setting(src.get(), "PRAGMA application_id") == backup_role, "backup role");
    Query complete(src.get(), "SELECT version FROM snapshot_complete");
    need(complete.row() && complete.number() == 1 && !complete.row(), "incomplete snapshot");
    Tx write(h);
    std::uint32_t imported = 0;
    Query rows(src.get(), "SELECT op,stream,wire_hash,payload FROM history");
    while (rows.row()) {
        Query existing(h, "SELECT stream,wire_hash,payload FROM history WHERE op=?");
        existing.blob(1, rows.bytes(0));
        if (existing.row()) {
            need(std::ranges::equal(existing.bytes(0), rows.bytes(1)) &&
                     std::ranges::equal(existing.bytes(1), rows.bytes(2)) &&
                     std::ranges::equal(existing.bytes(2), rows.bytes(3)),
                 "history import conflict");
            need(!existing.row(), "duplicate history op");
            continue;
        }
        Query add(h, "INSERT INTO history VALUES(?,?,?,?)");
        for (int i = 0; i < 4; ++i) add.blob(i + 1, rows.bytes(i));
        add.done();
        ++imported;
    }
    write.commit();
    return imported;
}
}  // namespace

struct Vault::Impl {
    DB active, history;
    Limits limits;
    std::mutex mutex;
    Impl(const std::filesystem::path& root, View ak, View hk, Limits l, bool create) : limits(l) {
        need(ak.size() == 32 && hk.size() == 32 && CRYPTO_memcmp(ak.data(), hk.data(), 32) != 0, "distinct vault keys required");
        need(l.pending_count && l.pending_count <= 4096 && l.pending_bytes && l.pending_bytes <= 64 * 1024 * 1024, "invalid queue limits");
        if (create) new_dir(root);
        active = connect(root / "active.db", ak, create);
        history = connect(root / "history.db", hk, create);
        if (create) {
            auto pair = crypto::random_secret(32);
            initialize(active.get(), active_role, pair.view()); initialize(history.get(), history_role, pair.view());
        }
        need(pair_id(active.get()) == pair_id(history.get()), "mismatched vaults");
        migrate(active.get(), active_role); migrate(history.get(), history_role);
    }
};

Vault::Vault(std::unique_ptr<Impl> db) : db_(std::move(db)) {}
Vault Vault::create(const std::filesystem::path& p, View a, View h, Limits l) { return Vault(std::make_unique<Impl>(p, a, h, l, true)); }
Vault Vault::reopen(const std::filesystem::path& p, View a, View h, Limits l) { return Vault(std::make_unique<Impl>(p, a, h, l, false)); }
Vault::~Vault() = default;
Vault::Vault(Vault&&) noexcept = default;
Vault& Vault::operator=(Vault&&) noexcept = default;

std::optional<State> Vault::state(const Id& stream) {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(), "SELECT rev,state FROM streams WHERE id=?"); q.blob(1, stream);
    if (!q.row()) return {};
    return State{q.number(), copy_secret(q.bytes(1))};
}

void Vault::init_account_meta(const AccountMeta& meta) {
    bounded_label(meta.label);
    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    Tx tx(a);
    Query q(a, "INSERT INTO account_meta(singleton,account_id,device_id,label) VALUES(1,?,?,?)");
    q.blob(1, meta.account_id);
    q.blob(2, meta.device_id);
    q.text_arg(3, meta.label);
    q.done();
    tx.commit();
}

std::optional<AccountMeta> Vault::account_meta() {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(), "SELECT account_id,device_id,label FROM account_meta WHERE singleton=1");
    if (!q.row()) return std::nullopt;
    AccountMeta out{};
    auto aid = q.bytes(0);
    auto did = q.bytes(1);
    need(aid.size() == 32 && did.size() == 32, "invalid account meta ids");
    std::ranges::copy(aid, out.account_id.begin());
    std::ranges::copy(did, out.device_id.begin());
    out.label = std::string(q.text(2));
    need(!q.row(), "ambiguous account meta");
    return out;
}

void Vault::set_account_label(std::string_view label) {
    bounded_label(label);
    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    Tx tx(a);
    Query q(a, "UPDATE account_meta SET label=? WHERE singleton=1");
    q.text_arg(1, label);
    q.done();
    need(sqlite3_changes(a) == 1, "account meta missing");
    tx.commit();
}

void Vault::upsert_contact(const ContactRecord& contact) {
    bounded_label(contact.label);
    need(contact.trust == 0 || contact.trust == 1, "invalid trust value");
    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    Tx tx(a);
    Query q(a, "INSERT INTO contacts(peer,label,trust) VALUES(?,?,?) "
               "ON CONFLICT(peer) DO UPDATE SET label=excluded.label, trust=excluded.trust");
    q.blob(1, contact.peer);
    q.text_arg(2, contact.label);
    q.integer(3, contact.trust);
    q.done();
    tx.commit();
}

void Vault::remove_contact(const std::array<crypto::Byte, 32>& peer) {
    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    Tx tx(a);
    Query q(a, "DELETE FROM contacts WHERE peer=?");
    q.blob(1, peer);
    q.done();
    tx.commit();
}

std::vector<ContactRecord> Vault::contacts() {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(), "SELECT peer,label,trust FROM contacts ORDER BY label ASC, peer ASC");
    std::vector<ContactRecord> out;
    while (q.row()) {
        ContactRecord c{};
        auto p = q.bytes(0);
        need(p.size() == 32, "invalid peer id length");
        std::ranges::copy(p, c.peer.begin());
        c.label = std::string(q.text(1));
        const auto t = q.number(2);
        need(t == 0 || t == 1, "invalid trust stored");
        c.trust = static_cast<std::uint8_t>(t);
        out.push_back(std::move(c));
    }
    return out;
}

void Vault::enqueue(const Id& op, const Id& stream, std::int64_t expected, View state, View wire) {
    bounded(state); bounded(wire);
    std::lock_guard lock(db_->mutex); auto* a = db_->active.get(); Tx tx(a);
    capacity(a, db_->limits, wire.size(), true);
    Query tomb(a, "SELECT 1 FROM delivered WHERE op=?"); tomb.blob(1, op); need(!tomb.row(), "operation already delivered");
    advance(a, stream, expected, state); fault("outgoing-before-insert");
    Query q(a, "INSERT INTO outbox VALUES(?,?)"); q.blob(1, op); q.blob(2, wire); q.done();
    tx.commit(); fault("outgoing-after-commit");
}

std::optional<crypto::Bytes> Vault::queued(const Id& op) {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(), "SELECT wire FROM outbox WHERE op=?"); q.blob(1, op);
    if (!q.row()) return {};
    auto b = q.bytes(); return crypto::Bytes(b.begin(), b.end());
}

void Vault::confirm_delivered(const Id& op) {
    std::lock_guard lock(db_->mutex); auto* a = db_->active.get(); Tx tx(a);
    Query save(a, "INSERT INTO delivered SELECT op FROM outbox WHERE op=?"); save.blob(1, op); save.done();
    if (!sqlite3_changes(a)) {
        Query prior(a, "SELECT 1 FROM delivered WHERE op=?"); prior.blob(1, op); need(prior.row(), "unknown outbound operation");
    }
    Query q(a, "DELETE FROM outbox WHERE op=?"); q.blob(1, op); q.done(); tx.commit();
}

std::optional<Id> Vault::pending_outgoing() {
    std::lock_guard lock(db_->mutex); Query q(db_->active.get(), "SELECT op FROM outbox ORDER BY op LIMIT 1");
    if (!q.row()) return {};
    Id id{}; auto b = q.bytes(); need(b.size() == id.size(), "invalid operation ID"); std::ranges::copy(b, id.begin()); return id;
}

void Vault::stage_verified(const Id& op, const Id& stream, std::int64_t expected, View state, View wire, View record) {
    bounded(state); bounded(wire); bounded(record);
    auto digest = crypto::sha384(wire);
    std::lock_guard lock(db_->mutex); auto* a = db_->active.get(); Tx tx(a);
    Query prior(a, "SELECT stream,wire_hash FROM received WHERE op=?"); prior.blob(1, op);
    if (prior.row()) {
        need(std::ranges::equal(prior.bytes(), stream) && std::ranges::equal(prior.bytes(1), digest), "conflicting replay");
        return; // authenticated duplicate never advances state again
    }
    capacity(a, db_->limits, record.size(), false);
    advance(a, stream, expected, state); fault("incoming-before-handoff");
    Query q(a, "INSERT INTO received VALUES(?,?,?,?,0)"); q.blob(1, op); q.blob(2, stream); q.blob(3, digest); q.blob(4, record);
    q.done(); tx.commit(); fault("handoff-durable");
}

void Vault::complete_received(const Id& op) {
    std::lock_guard lock(db_->mutex); auto* a = db_->active.get(); auto* h = db_->history.get();
    // One lock order for competing processes. Two independent commits, not a
    // cross-WAL transaction. A history commit may outlive the active rollback.
    Tx active(a);
    Query r(a, "SELECT stream,wire_hash,payload,ack FROM received WHERE op=?"); r.blob(1, op); need(r.row(), "unknown inbound operation");
    bool acknowledged = r.number(3) == 1;
    Tx history(h);
    Query existing(h, "SELECT stream,wire_hash,payload FROM history WHERE op=?"); existing.blob(1, op);
    if (existing.row()) {
        need(std::ranges::equal(existing.bytes(), r.bytes()) && std::ranges::equal(existing.bytes(1), r.bytes(1)) &&
            (acknowledged || std::ranges::equal(existing.bytes(2), r.bytes(2))), "history conflict");
    } else {
        need(!acknowledged, "acknowledged history missing");
        Query add(h, "INSERT INTO history VALUES(?,?,?,?)"); add.blob(1, op); add.blob(2, r.bytes()); add.blob(3, r.bytes(1));
        add.blob(4, r.bytes(2)); add.done();
    }
    history.commit(); fault("history-durable");
    if (!acknowledged) {
        Query done(a, "UPDATE received SET payload=NULL,ack=1 WHERE op=?"); done.blob(1, op); done.done();
    }
    active.commit(); fault("ack-durable");
}

std::optional<Id> Vault::pending_received() {
    std::lock_guard lock(db_->mutex); Query q(db_->active.get(), "SELECT op FROM received WHERE ack=0 ORDER BY op LIMIT 1");
    if (!q.row()) return {};
    Id id{}; auto b = q.bytes(); need(b.size() == id.size(), "invalid operation ID"); std::ranges::copy(b, id.begin()); return id;
}

std::optional<Secret> Vault::history(const Id& op) {
    std::lock_guard lock(db_->mutex); Query q(db_->history.get(), "SELECT payload FROM history WHERE op=?"); q.blob(1, op);
    if (!q.row()) return {};
    return copy_secret(q.bytes());
}

void Vault::backup_history(const std::filesystem::path& dest, View key) {
    need(key.size() == 32, "invalid backup key"); new_dir(dest);
    std::lock_guard lock(db_->mutex); auto* h = db_->history.get(); Tx snapshot(h, false);
    auto out = connect(dest / "history-backup.db", key, true, false);
    auto pair = pair_id(h); initialize(out.get(), backup_role, pair);
    Tx write(out.get());
    Query rows(h, "SELECT op,stream,wire_hash,payload FROM history");
    while (rows.row()) {
        Query copy(out.get(), "INSERT INTO history VALUES(?,?,?,?)");
        for (int i = 0; i < 4; ++i) copy.blob(i + 1, rows.bytes(i));
        copy.done();
    }
    exec(out.get(), "CREATE TABLE snapshot_complete(version INTEGER NOT NULL); INSERT INTO snapshot_complete VALUES(1);");
    write.commit(); snapshot.commit();
}

std::uint32_t Vault::import_history_backup(const std::filesystem::path& backup_directory, View backup_key) {
    std::lock_guard lock(db_->mutex);
    return import_history_rows_locked(db_->history.get(), backup_directory, backup_key);
}

std::uint32_t Vault::import_history_with_fresh_trust(const std::filesystem::path& backup_directory,
                                                     View backup_key,
                                                     const std::array<crypto::Byte, 16>& import_id,
                                                     const std::array<crypto::Byte, 32>& source_sha256) {
    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    auto* h = db_->history.get();

    // Validate the backup can be opened and is complete BEFORE mutating active.db trust state.
    {
        need(backup_key.size() == 32, "invalid backup key");
        need(std::filesystem::exists(backup_directory / "history-backup.db"), "history backup db missing");
        need(!std::filesystem::exists(backup_directory / "active.db"), "active db forbidden in backup");
        auto probe = connect(backup_directory / "history-backup.db", backup_key, false, false);
        need(setting(probe.get(), "PRAGMA application_id") == backup_role, "backup role");
        Query complete(probe.get(), "SELECT version FROM snapshot_complete");
        need(complete.row() && complete.number() == 1 && !complete.row(), "incomplete snapshot");
    }

    // Phase 1 (active.db): atomically record pending import and strip all local contact trust
    // BEFORE a single row is written to history.db. Any crash after Phase 1 leaves contacts
    // safely unverified and records state=0 so retry resumes cleanly.
    {
        Tx tx(a);
        Query prior(a, "SELECT source_sha256,state,imported_rows FROM import_journal WHERE import_id=?");
        prior.blob(1, import_id);
        if (prior.row()) {
            need(std::ranges::equal(prior.bytes(0), source_sha256), "import provenance conflict");
            if (prior.number(1) == 1) {
                tx.commit();
                return 0;  // idempotent replay of an already-committed import
            }
            // Recovering an interrupted import (state == 0): ensure trust remains cleared.
            exec(a, "UPDATE contacts SET trust=0");
        } else {
            Query ins(a, "INSERT INTO import_journal(import_id,source_sha256,state,imported_rows) VALUES(?,?,0,0)");
            ins.blob(1, import_id);
            ins.blob(2, source_sha256);
            ins.done();
            exec(a, "UPDATE contacts SET trust=0");
        }
        tx.commit();
    }
    fault("import-after-phase1");

    // Phase 2 (history.db): idempotently import rows; fail closed on conflicting ops.
    const std::uint32_t imported = import_history_rows_locked(h, backup_directory, backup_key);
    fault("import-after-phase2");

    // Phase 3 (active.db): mark import committed with provenance.
    {
        Tx tx(a);
        Query fin(a, "UPDATE import_journal SET state=1, imported_rows=? WHERE import_id=? AND source_sha256=?");
        fin.integer(1, imported);
        fin.blob(2, import_id);
        fin.blob(3, source_sha256);
        fin.done();
        need(sqlite3_changes(a) == 1, "import journal update failed");
        tx.commit();
    }
    fault("import-after-phase3");
    return imported;
}

std::vector<ImportRecord> Vault::import_provenance() {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(), "SELECT import_id,source_sha256,state,imported_rows FROM import_journal ORDER BY import_id ASC");
    std::vector<ImportRecord> out;
    while (q.row()) {
        ImportRecord r{};
        auto id = q.bytes(0);
        auto digest = q.bytes(1);
        need(id.size() == 16 && digest.size() == 32, "invalid import provenance row");
        std::ranges::copy(id, r.import_id.begin());
        std::ranges::copy(digest, r.source_sha256.begin());
        r.complete = q.number(2) == 1;
        r.imported_rows = static_cast<std::uint32_t>(q.number(3));
        out.push_back(r);
    }
    return out;
}

bool Vault::has_incomplete_import() {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(), "SELECT count(*) FROM import_journal WHERE state=0");
    return q.row() && q.number() > 0;
}

}  // namespace sealed::storage
