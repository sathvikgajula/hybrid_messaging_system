#include "sealed/vault.hpp"
#include "sealed/dispatch_capacity.h"
#include <algorithm>
#include <chrono>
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
    if (version == 3) {
        if (role == active_role) {
            exec(db,
                "CREATE TABLE IF NOT EXISTS identity_keys("
                " singleton INTEGER PRIMARY KEY CHECK(singleton=1),"
                " root_seed BLOB CHECK(root_seed IS NULL OR length(root_seed)=32),"
                " root_vk BLOB NOT NULL CHECK(length(root_vk)=1952),"
                " device_seed BLOB NOT NULL CHECK(length(device_seed)=32),"
                " device_vk BLOB NOT NULL CHECK(length(device_vk)=1952));"
                "CREATE TABLE IF NOT EXISTS devices("
                " device_id BLOB PRIMARY KEY CHECK(length(device_id)=32),"
                " verify_key BLOB NOT NULL CHECK(length(verify_key)=1952),"
                " label TEXT NOT NULL,"
                " role INTEGER NOT NULL CHECK(role IN(0,1)),"
                " status INTEGER NOT NULL CHECK(status IN(0,1)),"
                " issued_at_s INTEGER NOT NULL,"
                " revoked_at_s INTEGER NOT NULL,"
                " cert_sig BLOB NOT NULL CHECK(length(cert_sig)=3309)) WITHOUT ROWID;"
                "CREATE TABLE IF NOT EXISTS link_offers("
                " offer_id BLOB PRIMARY KEY CHECK(length(offer_id)=32),"
                " issuer_device_id BLOB NOT NULL CHECK(length(issuer_device_id)=32),"
                " issued_at_s INTEGER NOT NULL,"
                " expires_at_s INTEGER NOT NULL,"
                " status INTEGER NOT NULL CHECK(status IN(0,1,2))) WITHOUT ROWID;"
                "CREATE TABLE IF NOT EXISTS link_provenance("
                " singleton INTEGER PRIMARY KEY CHECK(singleton=1),"
                " issuer_device_id BLOB NOT NULL CHECK(length(issuer_device_id)=32),"
                " offer_id BLOB NOT NULL CHECK(length(offer_id)=32),"
                " issued_at_s INTEGER NOT NULL,"
                " expires_at_s INTEGER NOT NULL);");
        }
        exec(db, "PRAGMA user_version=4");
        version = 4;
    }
    if (version == 4) {
        if (role == active_role) {
            exec(db,
                "CREATE TABLE IF NOT EXISTS pending_link("
                " singleton INTEGER PRIMARY KEY CHECK(singleton=1),"
                " request_id BLOB NOT NULL CHECK(length(request_id)=32),"
                " device_id BLOB NOT NULL CHECK(length(device_id)=32),"
                " device_seed BLOB NOT NULL CHECK(length(device_seed)=32),"
                " device_vk BLOB NOT NULL CHECK(length(device_vk)=1952),"
                " label TEXT NOT NULL,"
                " created_at_s INTEGER NOT NULL,"
                " expires_at_s INTEGER NOT NULL);"
                "CREATE TABLE IF NOT EXISTS link_requests("
                " request_id BLOB PRIMARY KEY CHECK(length(request_id)=32),"
                " device_id BLOB NOT NULL CHECK(length(device_id)=32),"
                " device_vk BLOB NOT NULL CHECK(length(device_vk)=1952),"
                " label TEXT NOT NULL,"
                " purpose INTEGER NOT NULL CHECK(purpose IN(1,2)),"
                " status INTEGER NOT NULL CHECK(status IN(1,2)),"
                " issued_at_s INTEGER NOT NULL,"
                " expires_at_s INTEGER NOT NULL,"
                " credential_blob BLOB NOT NULL) WITHOUT ROWID;"
                "CREATE TABLE IF NOT EXISTS pending_rotation("
                " singleton INTEGER PRIMARY KEY CHECK(singleton=1),"
                " request_id BLOB NOT NULL CHECK(length(request_id)=32),"
                " old_device_id BLOB NOT NULL CHECK(length(old_device_id)=32),"
                " new_device_id BLOB NOT NULL CHECK(length(new_device_id)=32),"
                " new_device_seed BLOB NOT NULL CHECK(length(new_device_seed)=32),"
                " new_device_vk BLOB NOT NULL CHECK(length(new_device_vk)=1952),"
                " created_at_s INTEGER NOT NULL,"
                " expires_at_s INTEGER NOT NULL);"
                "CREATE TABLE IF NOT EXISTS device_credentials("
                " device_id BLOB PRIMARY KEY CHECK(length(device_id)=32),"
                " prev_device_id BLOB NOT NULL CHECK(length(prev_device_id)=32),"
                " purpose INTEGER NOT NULL CHECK(purpose IN(0,1,2)),"
                " expires_at_s INTEGER NOT NULL,"
                " credential_blob BLOB NOT NULL) WITHOUT ROWID;"
                "CREATE TABLE IF NOT EXISTS device_revocations("
                " device_id BLOB PRIMARY KEY CHECK(length(device_id)=32),"
                " revoked_at_s INTEGER NOT NULL,"
                " revocation_blob BLOB NOT NULL) WITHOUT ROWID;");
        }
        exec(db, "PRAGMA user_version=5");
        version = 5;
    }
    if (version == 5) {
        if (role == active_role) {
            exec(db,
                "CREATE TABLE IF NOT EXISTS privacy_settings("
                " singleton INTEGER PRIMARY KEY CHECK(singleton=1),"
                " retention_days INTEGER NOT NULL CHECK(retention_days BETWEEN 1 AND 30),"
                " auto_lock_minutes INTEGER NOT NULL CHECK(auto_lock_minutes BETWEEN 1 AND 1440),"
                " hide_previews INTEGER NOT NULL CHECK(hide_previews IN(0,1)),"
                " no_clobber INTEGER NOT NULL CHECK(no_clobber IN(0,1)));"
                "CREATE TABLE IF NOT EXISTS network_endpoints("
                " role TEXT PRIMARY KEY CHECK(role IN('authority','witness','mailbox')),"
                " h2_port INTEGER NOT NULL CHECK(h2_port BETWEEN 0 AND 65535),"
                " h3_port INTEGER NOT NULL CHECK(h3_port BETWEEN 0 AND 65535),"
                " ca_cert_path TEXT NOT NULL,"
                " spki_pin_hex TEXT NOT NULL CHECK(length(spki_pin_hex)=64)) WITHOUT ROWID;");
        }
        exec(db, "PRAGMA user_version=6");
        version = 6;
    }
    if (version == 6) {
        if (role == active_role) {
            exec(db,
                "CREATE TABLE IF NOT EXISTS d2b_prekeys("
                " singleton INTEGER PRIMARY KEY CHECK(singleton=1),"
                " store_blob BLOB NOT NULL);"
                "CREATE TABLE IF NOT EXISTS d2b_peer_roots("
                " peer_device_id BLOB PRIMARY KEY CHECK(length(peer_device_id)=32),"
                " account_id BLOB NOT NULL CHECK(length(account_id)=32),"
                " root_vk BLOB NOT NULL CHECK(length(root_vk)=1952)) WITHOUT ROWID;"
                "CREATE TABLE IF NOT EXISTS d2b_sessions("
                " peer_device_id BLOB PRIMARY KEY CHECK(length(peer_device_id)=32),"
                " session_id BLOB NOT NULL CHECK(length(session_id)=32),"
                " state_blob BLOB NOT NULL,"
                " revision INTEGER NOT NULL CHECK(revision>=1)) WITHOUT ROWID;"
                "CREATE INDEX IF NOT EXISTS d2b_sessions_sid ON d2b_sessions(session_id);"
                "CREATE TABLE IF NOT EXISTS d2b_messages("
                " seq INTEGER PRIMARY KEY AUTOINCREMENT,"
                " msg_id BLOB NOT NULL UNIQUE CHECK(length(msg_id)=16),"
                " peer_device_id BLOB NOT NULL CHECK(length(peer_device_id)=32),"
                " direction INTEGER NOT NULL CHECK(direction IN(0,1)),"
                " epoch INTEGER NOT NULL CHECK(epoch>=0),"
                " msg_index INTEGER NOT NULL CHECK(msg_index>=0),"
                " status INTEGER NOT NULL CHECK(status IN(0,1,2)),"
                " timestamp_s INTEGER NOT NULL,"
                " body BLOB NOT NULL,"
                " wire_blob BLOB NOT NULL);"
                "CREATE INDEX IF NOT EXISTS d2b_messages_peer ON d2b_messages(peer_device_id, seq);"
                "CREATE TABLE IF NOT EXISTS d2b_peer_revocations("
                " device_id BLOB PRIMARY KEY CHECK(length(device_id)=32),"
                " rev_blob BLOB NOT NULL) WITHOUT ROWID;");
        }
        exec(db, "PRAGMA user_version=7");
        version = 7;
    }
    if (version == 7) {
        if (role == active_role) {
            // A v7 mark could predate a root replacement. Require a new comparison.
            exec(db, "CREATE TABLE IF NOT EXISTS d2b_peer_conflicts("
                     " peer_device_id BLOB PRIMARY KEY CHECK(length(peer_device_id)=32)"
                     " REFERENCES d2b_peer_roots(peer_device_id)) WITHOUT ROWID;"
                     "UPDATE contacts SET trust=0 WHERE peer IN (SELECT peer_device_id FROM d2b_peer_roots);");
        }
        exec(db, "PRAGMA user_version=8");
        version = 8;
    }
    if (version == 8) {
        // Receipts stay in the destination history store. Backups only copy history rows.
        if (role == history_role) {
            exec(db, "CREATE TABLE history_import_receipts("
                     " import_id BLOB PRIMARY KEY CHECK(length(import_id)=16),"
                     " source_sha256 BLOB NOT NULL CHECK(length(source_sha256)=32),"
                     " imported_rows INTEGER NOT NULL CHECK(imported_rows BETWEEN 0 AND 4294967295)"
                     ") WITHOUT ROWID;");
        }
        exec(db, "PRAGMA user_version=9");
        version = 9;
    }
    if (version == 9) {
        // No backfill. A retained unconfirmed wire alone cannot distinguish a
        // lost handoff from an earlier cancellation, export or successful PUT.
        if (role == active_role) {
            exec(db, "CREATE TABLE d2b_dispatch("
                     " wire_hash BLOB PRIMARY KEY CHECK(length(wire_hash)=48),"
                     " peer BLOB NOT NULL CHECK(length(peer)=32),"
                     " message_seq INTEGER UNIQUE REFERENCES d2b_messages(seq),"
                     " session_id BLOB CHECK(length(session_id)=32),"
                     " receipt BLOB CHECK(receipt IS NULL OR state=0),"
                     " queue_seq INTEGER CHECK(queue_seq>=0),"
                     // 0 pending handoff, 1 queued, 2 retired, 3 cancelled.
                     " state INTEGER NOT NULL CHECK(state IN(0,1,2,3)),"
                     " CHECK(state!=0 OR (message_seq IS NOT NULL AND queue_seq IS NULL)),"
                     " CHECK(state!=1 OR queue_seq IS NOT NULL),"
                     " UNIQUE(peer,queue_seq)) WITHOUT ROWID;"
                     "CREATE INDEX d2b_pending ON d2b_dispatch(peer,message_seq) WHERE state=0;");
            fault("dispatch-before-upgrade-commit");
        }
        exec(db, "PRAGMA user_version=10");
        version = 10;
    }
    if (version == 10) {
        if (role == active_role) {
            exec(db, "CREATE TABLE d2b_inbox("
                     " peer BLOB PRIMARY KEY CHECK(length(peer)=32),"
                     " next_seq INTEGER NOT NULL CHECK(next_seq>=0)) WITHOUT ROWID;"
                     "CREATE TABLE d2b_inbox_gaps("
                     " peer BLOB NOT NULL REFERENCES d2b_inbox(peer),"
                     " seq INTEGER NOT NULL CHECK(seq>=0), PRIMARY KEY(peer,seq)) WITHOUT ROWID;");
            fault("inbox-before-upgrade-commit");
        }
        exec(db, "PRAGMA user_version=11");
        version = 11;
    }
    if (version == 11) {
        if (role == active_role) {
            exec(db, "CREATE TABLE d2b_drains("
                     " peer BLOB PRIMARY KEY REFERENCES d2b_sessions(peer_device_id),"
                     " sid BLOB NOT NULL UNIQUE CHECK(length(sid)=32),"
                     " state BLOB NOT NULL CHECK(length(state) BETWEEN 1 AND 2048),"
                     " issued INTEGER NOT NULL CHECK(issued>0),"
                     " observed INTEGER NOT NULL CHECK(observed>=issued AND observed-issued<300),"
                     " revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 33)) WITHOUT ROWID;");
            fault("drain-before-upgrade-commit");
        }
        exec(db, "PRAGMA user_version=12");
        version = 12;
    }
    need(version == 12, "unsupported vault schema");
    // Also install on existing v11 stores. Polling must not scan retired history.
    if (role == active_role)
        exec(db, "CREATE INDEX IF NOT EXISTS d2b_queued ON d2b_dispatch(peer,queue_seq) WHERE state=1");
    tx.commit();
}
crypto::Bytes pair_id(sqlite3* db) {
    Query q(db, "SELECT id FROM vault_pair"); need(q.row() && q.bytes().size() == 32, "missing vault identity");
    auto b = q.bytes(); crypto::Bytes out(b.begin(), b.end()); need(!q.row(), "ambiguous vault identity"); return out;
}
void bounded(View b) { need(!b.empty() && b.size() <= record_limit, "invalid record length"); }
bool has_peer_conflict(sqlite3* db, View peer) {
    Query q(db, "SELECT 1 FROM d2b_peer_conflicts WHERE peer_device_id=?");
    q.blob(1, peer);
    return q.row();
}
void discard_drain(sqlite3* db, View peer) {
    Query q(db, "DELETE FROM d2b_drains WHERE peer=?");
    q.blob(1, peer);
    q.done();
}
[[noreturn]] void refuse_peer_change(sqlite3* a, Tx& tx, View peer) {
    Query conflict(a, "INSERT INTO d2b_peer_conflicts(peer_device_id) VALUES(?) ON CONFLICT DO NOTHING");
    conflict.blob(1, peer);
    conflict.done();
    discard_drain(a, peer);
    Query clear(a, "UPDATE contacts SET trust=0 WHERE peer=?");
    clear.blob(1, peer);
    clear.done();
    fault("peer-conflict-before-commit");
    tx.commit();  // The warning must survive the error returned to the caller.
    throw std::runtime_error("Peer key changed. Original key retained. Compare all 60 digits before sending.");
}
// No sliding expiry. A backward clock observation invalidates the record.
void prune_drains(sqlite3* db, std::int64_t now) {
    Query q(db, "DELETE FROM d2b_drains WHERE ?>=issued+300 OR ?<observed OR revision>=33");
    q.integer(1, now);
    q.integer(2, now);
    q.done();
}
void consume_drain(sqlite3* db, View peer, View sid, std::int64_t revision, std::int64_t now,
                   std::optional<View> replacement) {
    Query q(db, "UPDATE d2b_drains SET state=COALESCE(?,state),revision=revision+1,observed=? "
                "WHERE peer=? AND sid=? AND revision=? AND observed<=? AND ?-issued<300 AND revision<33");
    if (replacement) q.blob(1, *replacement);
    q.integer(2, now);
    q.blob(3, peer);
    q.blob(4, sid);
    q.integer(5, revision);
    q.integer(6, now);
    q.integer(7, now);
    q.done();
    need(sqlite3_changes(db) == 1, "retired receive state changed or expired");
    if (revision == 32) discard_drain(db, peer);
}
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

struct ImportCounts {
    std::uint32_t added;
    std::uint32_t recorded;
};

DB open_history_source(const std::filesystem::path& backup_directory, View backup_key) {
    need(backup_key.size() == 32, "invalid backup key");
    need(std::filesystem::exists(backup_directory / "history-backup.db"), "history backup db missing");
    need(!std::filesystem::exists(backup_directory / "active.db"), "active db forbidden in backup");
    auto src = connect(backup_directory / "history-backup.db", backup_key, false, false);
    exec(src.get(), "PRAGMA query_only=ON");
    return src;
}

void validate_history_source(sqlite3* src) {
    (void)validate(src, backup_role);
    Query complete(src, "SELECT version FROM snapshot_complete");
    need(complete.row() && complete.number() == 1 && !complete.row(), "incomplete snapshot");
}

std::uint32_t import_count(std::int64_t count) {
    need(count >= 0 && count <= std::numeric_limits<std::uint32_t>::max(), "invalid import count");
    return static_cast<std::uint32_t>(count);
}

ImportCounts import_history_rows_locked(sqlite3* h, sqlite3* src, const ImportRecord* journal = nullptr) {
    const bool replay = journal && journal->complete;
    Tx history(h, !replay);
    std::optional<std::uint32_t> saved;
    if (journal) {
        Query prior(h, "SELECT source_sha256,imported_rows FROM history_import_receipts WHERE import_id=?");
        prior.blob(1, journal->import_id);
        if (prior.row()) {
            need(std::ranges::equal(prior.bytes(0), journal->source_sha256), "history receipt conflict");
            saved = import_count(prior.number(1));
            need(!replay || *saved == journal->imported_rows, "history receipt count conflict");
        }
        // A completed import from before schema 9 may not have a receipt.
        // Keep its original count, including zero. Never create a new receipt.
        if (replay) saved = journal->imported_rows;
    }
    std::uint32_t imported = 0;
    std::uint64_t archive_rows = 0;
    Query rows(src, "SELECT op,stream,wire_hash,payload FROM history");
    Query existing(h, "SELECT stream,wire_hash,payload FROM history WHERE op=?");
    while (rows.row()) {
        ++archive_rows;
        need(rows.bytes(0).size() == Id{}.size() && rows.bytes(1).size() == Id{}.size() &&
                 rows.bytes(2).size() == 48, "invalid history backup row");
        bounded(rows.bytes(3));
        ok(sqlite3_reset(existing.stmt.get()));
        existing.blob(1, rows.bytes(0));
        if (existing.row()) {
            need(std::ranges::equal(existing.bytes(0), rows.bytes(1)) &&
                     std::ranges::equal(existing.bytes(1), rows.bytes(2)) &&
                     std::ranges::equal(existing.bytes(2), rows.bytes(3)),
                 "history import conflict");
            need(!existing.row(), "duplicate history op");
            continue;
        }
        need(!replay, "completed import is missing local history");
        need(!saved, "history incomplete after import receipt");
        need(imported < std::numeric_limits<std::uint32_t>::max(), "too many history records");
        Query add(h, "INSERT INTO history VALUES(?,?,?,?)");
        for (int i = 0; i < 4; ++i) add.blob(i + 1, rows.bytes(i));
        add.done();
        ++imported;
    }
    // Rows already present at the first import did not count as insertions.
    need(!saved || *saved <= archive_rows, "history import count exceeds archive size");
    // Keep the first insert count across a crash between the two store commits.
    if (journal && !saved) {
        Query receipt(h, "INSERT INTO history_import_receipts(import_id,source_sha256,imported_rows)"
                         " VALUES(?,?,?)");
        receipt.blob(1, journal->import_id);
        receipt.blob(2, journal->source_sha256);
        receipt.integer(3, imported);
        receipt.done();
        fault("import-before-history-commit");
    }
    history.commit();
    return {imported, saved.value_or(imported)};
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
        // Reject a future schema in either store before upgrading the other.
        for (auto* db : {active.get(), history.get()}) {
            const int version = setting(db, "PRAGMA user_version");
            need(version >= 1 && version <= 12, "unsupported vault schema");
        }
        migrate(active.get(), active_role); migrate(history.get(), history_role);
        const auto now = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        Tx sweep(active.get());
        prune_drains(active.get(), now);
        Query seen(active.get(), "UPDATE d2b_drains SET observed=? WHERE observed<?");
        seen.integer(1, now);
        seen.integer(2, now);
        seen.done();
        sweep.commit();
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

void Vault::set_account_device_id(const std::array<crypto::Byte, 32>& device_id) {
    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    Tx tx(a);
    Query q(a, "UPDATE account_meta SET device_id=? WHERE singleton=1");
    q.blob(1, device_id);
    q.done();
    need(sqlite3_changes(a) == 1, "account meta missing");
    tx.commit();
}

void Vault::store_identity_keys(std::optional<View> root_seed, View root_vk,
                                View device_seed, View device_vk) {
    need(!root_seed.has_value() || root_seed->size() == 32, "invalid root seed length");
    need(root_vk.size() == 1952 && device_seed.size() == 32 && device_vk.size() == 1952,
         "invalid ML-DSA-65 identity key lengths");
    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    Tx tx(a);
    Query q(a, "INSERT INTO identity_keys(singleton,root_seed,root_vk,device_seed,device_vk) VALUES(1,?,?,?,?) "
               "ON CONFLICT(singleton) DO UPDATE SET root_seed=excluded.root_seed, root_vk=excluded.root_vk,"
               " device_seed=excluded.device_seed, device_vk=excluded.device_vk");
    if (root_seed.has_value()) {
        q.blob(1, *root_seed);
    } else {
        ok(sqlite3_bind_null(q.stmt.get(), 1));
    }
    q.blob(2, root_vk);
    q.blob(3, device_seed);
    q.blob(4, device_vk);
    q.done();
    tx.commit();
}

std::optional<IdentityKeys> Vault::identity_keys() {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(),
            "SELECT root_seed,root_vk,device_seed,device_vk FROM identity_keys WHERE singleton=1");
    if (!q.row()) return std::nullopt;
    IdentityKeys out{};
    if (sqlite3_column_type(q.stmt.get(), 0) != SQLITE_NULL) {
        auto rs = q.bytes(0);
        need(rs.size() == 32, "invalid stored root seed");
        out.root_seed = copy_secret(rs);
    }
    auto rvk = q.bytes(1);
    auto ds = q.bytes(2);
    auto dvk = q.bytes(3);
    need(rvk.size() == 1952 && ds.size() == 32 && dvk.size() == 1952, "invalid stored identity keys");
    out.root_vk.assign(rvk.begin(), rvk.end());
    out.device_seed = copy_secret(ds);
    out.device_vk.assign(dvk.begin(), dvk.end());
    need(!q.row(), "ambiguous identity keys");
    return out;
}

void Vault::upsert_device(const DeviceRecord& device) {
    bounded_label(device.label);
    need(device.verify_key.size() == 1952 && device.cert_sig.size() == 3309, "invalid device record lengths");
    need(device.role <= 1 && device.status <= 1, "invalid device role/status");
    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    Tx tx(a);
    Query q(a, "INSERT INTO devices(device_id,verify_key,label,role,status,issued_at_s,revoked_at_s,cert_sig) "
               "VALUES(?,?,?,?,?,?,?,?) "
               "ON CONFLICT(device_id) DO UPDATE SET verify_key=excluded.verify_key, label=excluded.label,"
               " role=excluded.role, status=excluded.status, issued_at_s=excluded.issued_at_s,"
               " revoked_at_s=excluded.revoked_at_s, cert_sig=excluded.cert_sig");
    q.blob(1, device.device_id);
    q.blob(2, device.verify_key);
    q.text_arg(3, device.label);
    q.integer(4, device.role);
    q.integer(5, device.status);
    q.integer(6, device.issued_at_s);
    q.integer(7, device.revoked_at_s);
    q.blob(8, device.cert_sig);
    q.done();
    tx.commit();
}

void Vault::revoke_device(const std::array<crypto::Byte, 32>& device_id, std::int64_t revoked_at_s) {
    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    Tx tx(a);
    Query q(a, "UPDATE devices SET status=1, revoked_at_s=? WHERE device_id=? AND status=0");
    q.integer(1, revoked_at_s);
    q.blob(2, device_id);
    q.done();
    need(sqlite3_changes(a) == 1, "device not found or already revoked");
    tx.commit();
}

std::vector<DeviceRecord> Vault::devices() {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(),
            "SELECT device_id,verify_key,label,role,status,issued_at_s,revoked_at_s,cert_sig "
            "FROM devices ORDER BY issued_at_s ASC, device_id ASC");
    std::vector<DeviceRecord> out;
    while (q.row()) {
        DeviceRecord d{};
        auto id = q.bytes(0);
        auto vk = q.bytes(1);
        auto sig = q.bytes(7);
        need(id.size() == 32 && vk.size() == 1952 && sig.size() == 3309, "invalid stored device");
        std::ranges::copy(id, d.device_id.begin());
        d.verify_key.assign(vk.begin(), vk.end());
        d.label = std::string(q.text(2));
        d.role = static_cast<std::uint8_t>(q.number(3));
        d.status = static_cast<std::uint8_t>(q.number(4));
        d.issued_at_s = q.number(5);
        d.revoked_at_s = q.number(6);
        d.cert_sig.assign(sig.begin(), sig.end());
        out.push_back(std::move(d));
    }
    return out;
}

void Vault::record_link_offer(const LinkOfferRecord& offer) {
    need(offer.status <= 2, "invalid offer status");
    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    Tx tx(a);
    Query q(a, "INSERT INTO link_offers(offer_id,issuer_device_id,issued_at_s,expires_at_s,status) VALUES(?,?,?,?,?)");
    q.blob(1, offer.offer_id);
    q.blob(2, offer.issuer_device_id);
    q.integer(3, offer.issued_at_s);
    q.integer(4, offer.expires_at_s);
    q.integer(5, offer.status);
    q.done();
    tx.commit();
}

void Vault::set_link_offer_status(const std::array<crypto::Byte, 32>& offer_id, std::uint8_t status) {
    need(status <= 2, "invalid offer status");
    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    Tx tx(a);
    Query q(a, "UPDATE link_offers SET status=? WHERE offer_id=?");
    q.integer(1, status);
    q.blob(2, offer_id);
    q.done();
    need(sqlite3_changes(a) == 1, "link offer not found");
    tx.commit();
}

std::optional<LinkOfferRecord> Vault::link_offer(const std::array<crypto::Byte, 32>& offer_id) {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(),
            "SELECT offer_id,issuer_device_id,issued_at_s,expires_at_s,status FROM link_offers WHERE offer_id=?");
    q.blob(1, offer_id);
    if (!q.row()) return std::nullopt;
    LinkOfferRecord r{};
    auto oid = q.bytes(0);
    auto iid = q.bytes(1);
    need(oid.size() == 32 && iid.size() == 32, "invalid stored link offer");
    std::ranges::copy(oid, r.offer_id.begin());
    std::ranges::copy(iid, r.issuer_device_id.begin());
    r.issued_at_s = q.number(2);
    r.expires_at_s = q.number(3);
    r.status = static_cast<std::uint8_t>(q.number(4));
    return r;
}

std::vector<LinkOfferRecord> Vault::link_offers() {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(),
            "SELECT offer_id,issuer_device_id,issued_at_s,expires_at_s,status "
            "FROM link_offers ORDER BY issued_at_s ASC, offer_id ASC");
    std::vector<LinkOfferRecord> out;
    while (q.row()) {
        LinkOfferRecord r{};
        auto oid = q.bytes(0);
        auto iid = q.bytes(1);
        need(oid.size() == 32 && iid.size() == 32, "invalid stored link offer");
        std::ranges::copy(oid, r.offer_id.begin());
        std::ranges::copy(iid, r.issuer_device_id.begin());
        r.issued_at_s = q.number(2);
        r.expires_at_s = q.number(3);
        r.status = static_cast<std::uint8_t>(q.number(4));
        out.push_back(r);
    }
    return out;
}

void Vault::store_link_provenance(const LinkProvenanceRecord& prov) {
    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    Tx tx(a);
    Query q(a, "INSERT INTO link_provenance(singleton,issuer_device_id,offer_id,issued_at_s,expires_at_s) "
               "VALUES(1,?,?,?,?)");
    q.blob(1, prov.issuer_device_id);
    q.blob(2, prov.offer_id);
    q.integer(3, prov.issued_at_s);
    q.integer(4, prov.expires_at_s);
    q.done();
    tx.commit();
}

std::optional<LinkProvenanceRecord> Vault::link_provenance() {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(),
            "SELECT issuer_device_id,offer_id,issued_at_s,expires_at_s FROM link_provenance WHERE singleton=1");
    if (!q.row()) return std::nullopt;
    LinkProvenanceRecord p{};
    auto iid = q.bytes(0);
    auto oid = q.bytes(1);
    need(iid.size() == 32 && oid.size() == 32, "invalid stored link provenance");
    std::ranges::copy(iid, p.issuer_device_id.begin());
    std::ranges::copy(oid, p.offer_id.begin());
    p.issued_at_s = q.number(2);
    p.expires_at_s = q.number(3);
    return p;
}

void Vault::store_pending_link(const PendingLinkRecord& rec) {
    bounded_label(rec.label);
    need(rec.device_seed.view().size() == 32 && rec.device_vk.size() == 1952, "invalid pending link keys");
    need(rec.expires_at_s > rec.created_at_s, "invalid pending link ttl");
    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    Tx tx(a);
    Query q(a, "INSERT INTO pending_link(singleton,request_id,device_id,device_seed,device_vk,label,created_at_s,expires_at_s) "
               "VALUES(1,?,?,?,?,?,?,?)");
    q.blob(1, rec.request_id);
    q.blob(2, rec.device_id);
    q.blob(3, rec.device_seed.view());
    q.blob(4, rec.device_vk);
    q.text_arg(5, rec.label);
    q.integer(6, rec.created_at_s);
    q.integer(7, rec.expires_at_s);
    q.done();
    tx.commit();
}

std::optional<PendingLinkRecord> Vault::pending_link() {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(),
            "SELECT request_id,device_id,device_seed,device_vk,label,created_at_s,expires_at_s "
            "FROM pending_link WHERE singleton=1");
    if (!q.row()) return std::nullopt;
    PendingLinkRecord r{};
    auto rid = q.bytes(0);
    auto did = q.bytes(1);
    auto ds = q.bytes(2);
    auto dvk = q.bytes(3);
    need(rid.size() == 32 && did.size() == 32 && ds.size() == 32 && dvk.size() == 1952,
         "invalid stored pending link");
    std::ranges::copy(rid, r.request_id.begin());
    std::ranges::copy(did, r.device_id.begin());
    r.device_seed = copy_secret(ds);
    r.device_vk.assign(dvk.begin(), dvk.end());
    r.label = std::string(q.text(4));
    r.created_at_s = q.number(5);
    r.expires_at_s = q.number(6);
    return r;
}

crypto::Bytes Vault::approve_link_request_atomic(const LinkRequestApproval& req,
                                                 const DeviceRecord& dev,
                                                 const DeviceCredentialRecord& cred,
                                                 std::uint32_t max_active_devices) {
    bounded_label(req.label);
    bounded_label(dev.label);
    need(req.device_vk.size() == 1952 && dev.verify_key.size() == 1952 && dev.cert_sig.size() == 3309,
         "invalid approval key/sig lengths");
    need(req.device_id == dev.device_id && dev.device_id == cred.device_id, "approval device_id mismatch");
    need(req.purpose == 1 || req.purpose == 2, "invalid approval purpose");
    need(!req.credential_blob.empty() && req.credential_blob.size() <= 16384, "invalid credential blob");
    need(max_active_devices >= 1 && max_active_devices <= 256, "invalid max_active_devices");

    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    Tx tx(a);

    // 1. Check idempotent retry / conflict on request_id.
    Query prior(a, "SELECT device_id,device_vk,label,purpose,status,credential_blob "
                   "FROM link_requests WHERE request_id=?");
    prior.blob(1, req.request_id);
    if (prior.row()) {
        need(prior.number(4) == 1, "link request was revoked");
        need(std::ranges::equal(prior.bytes(0), req.device_id) &&
                 std::ranges::equal(prior.bytes(1), req.device_vk) &&
                 prior.text(2) == req.label &&
                 prior.number(3) == req.purpose,
             "conflicting reuse of link request_id");
        auto existing_blob = prior.bytes(5);
        crypto::Bytes out(existing_blob.begin(), existing_blob.end());
        tx.commit();
        return out;
    }

    // 2. Reject duplicate device_id (active or revoked).
    Query dup(a, "SELECT 1 FROM devices WHERE device_id=?");
    dup.blob(1, dev.device_id);
    need(!dup.row(), "device_id already enrolled or revoked");

    // 3. For rotation (purpose==2), verify prev_device_id is currently active and revoke it atomically.
    if (req.purpose == 2) {
        Query prev(a, "SELECT status FROM devices WHERE device_id=?");
        prev.blob(1, cred.prev_device_id);
        need(prev.row() && prev.number(0) == 0, "previous device not active for rotation");
        Query rev(a, "UPDATE devices SET status=1, revoked_at_s=? WHERE device_id=? AND status=0");
        rev.integer(1, req.issued_at_s);
        rev.blob(2, cred.prev_device_id);
        rev.done();
        need(sqlite3_changes(a) == 1, "failed revoking previous device during rotation approval");
    } else {
        // Enforce active device admission cap inside BEGIN IMMEDIATE (prevents concurrent bypass).
        Query cnt(a, "SELECT count(*) FROM devices WHERE status=0");
        need(cnt.row() && static_cast<std::uint64_t>(cnt.number(0)) < max_active_devices,
             "active device admission limit reached");
    }

    // 4. Enroll device, credential, and consumed request_id atomically.
    Query ins_dev(a, "INSERT INTO devices(device_id,verify_key,label,role,status,issued_at_s,revoked_at_s,cert_sig) "
                     "VALUES(?,?,?,?,?,?,?,?)");
    ins_dev.blob(1, dev.device_id);
    ins_dev.blob(2, dev.verify_key);
    ins_dev.text_arg(3, dev.label);
    ins_dev.integer(4, dev.role);
    ins_dev.integer(5, dev.status);
    ins_dev.integer(6, dev.issued_at_s);
    ins_dev.integer(7, dev.revoked_at_s);
    ins_dev.blob(8, dev.cert_sig);
    ins_dev.done();

    Query ins_cred(a, "INSERT INTO device_credentials(device_id,prev_device_id,purpose,expires_at_s,credential_blob) "
                      "VALUES(?,?,?,?,?)");
    ins_cred.blob(1, cred.device_id);
    ins_cred.blob(2, cred.prev_device_id);
    ins_cred.integer(3, cred.purpose);
    ins_cred.integer(4, cred.expires_at_s);
    ins_cred.blob(5, cred.credential_blob);
    ins_cred.done();

    Query ins_req(a, "INSERT INTO link_requests(request_id,device_id,device_vk,label,purpose,status,issued_at_s,expires_at_s,credential_blob) "
                     "VALUES(?,?,?,?,?,1,?,?,?)");
    ins_req.blob(1, req.request_id);
    ins_req.blob(2, req.device_id);
    ins_req.blob(3, req.device_vk);
    ins_req.text_arg(4, req.label);
    ins_req.integer(5, req.purpose);
    ins_req.integer(6, req.issued_at_s);
    ins_req.integer(7, req.expires_at_s);
    ins_req.blob(8, req.credential_blob);
    ins_req.done();

    fault("approve-before-commit");
    tx.commit();
    fault("approve-after-commit");
    return req.credential_blob;
}

void Vault::finalize_pending_device_link_atomic(const AccountMeta& meta, View root_vk,
                                                const DeviceRecord& dev,
                                                const DeviceCredentialRecord& cred,
                                                const LinkProvenanceRecord& prov) {
    bounded_label(meta.label);
    bounded_label(dev.label);
    need(root_vk.size() == 1952 && dev.verify_key.size() == 1952 && dev.cert_sig.size() == 3309,
         "invalid finalize link key/sig lengths");
    need(meta.device_id == dev.device_id && dev.device_id == cred.device_id, "finalize device_id mismatch");

    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    Tx tx(a);

    // Idempotent retry if already finalized with exact same account/device/request.
    Query existing_meta(a, "SELECT account_id,device_id FROM account_meta WHERE singleton=1");
    if (existing_meta.row()) {
        Query existing_prov(a, "SELECT offer_id,issuer_device_id FROM link_provenance WHERE singleton=1");
        need(existing_prov.row(), "account already initialized without link provenance");
        need(std::ranges::equal(existing_meta.bytes(0), meta.account_id) &&
                 std::ranges::equal(existing_meta.bytes(1), meta.device_id) &&
                 std::ranges::equal(existing_prov.bytes(0), prov.offer_id) &&
                 std::ranges::equal(existing_prov.bytes(1), prov.issuer_device_id),
             "device already linked to a different credential");
        tx.commit();
        return;
    }

    // Must have matching pending_link row generated locally by this device.
    Query pend(a, "SELECT request_id,device_id,device_seed,device_vk FROM pending_link WHERE singleton=1");
    need(pend.row(), "no pending device-link request");
    need(std::ranges::equal(pend.bytes(0), prov.offer_id) &&
             std::ranges::equal(pend.bytes(1), meta.device_id) &&
             std::ranges::equal(pend.bytes(3), dev.verify_key),
         "credential does not match this device's pending link request/key");
    auto dev_seed = copy_secret(pend.bytes(2));

    Query ins_meta(a, "INSERT INTO account_meta(singleton,account_id,device_id,label) VALUES(1,?,?,?)");
    ins_meta.blob(1, meta.account_id);
    ins_meta.blob(2, meta.device_id);
    ins_meta.text_arg(3, meta.label);
    ins_meta.done();

    Query ins_keys(a, "INSERT INTO identity_keys(singleton,root_seed,root_vk,device_seed,device_vk) VALUES(1,NULL,?,?,?)");
    ins_keys.blob(1, root_vk);
    ins_keys.blob(2, dev_seed.view());
    ins_keys.blob(3, dev.verify_key);
    ins_keys.done();

    Query ins_dev(a, "INSERT INTO devices(device_id,verify_key,label,role,status,issued_at_s,revoked_at_s,cert_sig) "
                     "VALUES(?,?,?,?,?,?,?,?)");
    ins_dev.blob(1, dev.device_id);
    ins_dev.blob(2, dev.verify_key);
    ins_dev.text_arg(3, dev.label);
    ins_dev.integer(4, dev.role);
    ins_dev.integer(5, dev.status);
    ins_dev.integer(6, dev.issued_at_s);
    ins_dev.integer(7, dev.revoked_at_s);
    ins_dev.blob(8, dev.cert_sig);
    ins_dev.done();

    Query ins_cred(a, "INSERT INTO device_credentials(device_id,prev_device_id,purpose,expires_at_s,credential_blob) "
                      "VALUES(?,?,?,?,?)");
    ins_cred.blob(1, cred.device_id);
    ins_cred.blob(2, cred.prev_device_id);
    ins_cred.integer(3, cred.purpose);
    ins_cred.integer(4, cred.expires_at_s);
    ins_cred.blob(5, cred.credential_blob);
    ins_cred.done();

    Query ins_prov(a, "INSERT INTO link_provenance(singleton,issuer_device_id,offer_id,issued_at_s,expires_at_s) "
                      "VALUES(1,?,?,?,?)");
    ins_prov.blob(1, prov.issuer_device_id);
    ins_prov.blob(2, prov.offer_id);
    ins_prov.integer(3, prov.issued_at_s);
    ins_prov.integer(4, prov.expires_at_s);
    ins_prov.done();

    exec(a, "DELETE FROM pending_link WHERE singleton=1");

    fault("finalize-link-before-commit");
    tx.commit();
    fault("finalize-link-after-commit");
}

void Vault::atomic_rotate_device(const std::array<crypto::Byte, 32>& old_device_id,
                                 const DeviceRecord& new_dev,
                                 const DeviceCredentialRecord& new_cred,
                                 std::optional<View> root_seed, View root_vk,
                                 View new_device_seed, std::int64_t now_s,
                                 bool clear_pending_rotation) {
    bounded_label(new_dev.label);
    need(!root_seed.has_value() || root_seed->size() == 32, "invalid root seed length");
    need(root_vk.size() == 1952 && new_device_seed.size() == 32 &&
             new_dev.verify_key.size() == 1952 && new_dev.cert_sig.size() == 3309,
         "invalid rotate key/sig lengths");
    need(new_dev.device_id == new_cred.device_id && new_cred.prev_device_id == old_device_id,
         "rotate credential chain mismatch");
    need(old_device_id != new_dev.device_id, "new device_id must differ from old");

    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    Tx tx(a);

    Query cur(a, "SELECT device_id FROM account_meta WHERE singleton=1");
    need(cur.row() && std::ranges::equal(cur.bytes(0), old_device_id),
         "stale active device_id during rotation");

    Query rev(a, "UPDATE devices SET status=1, revoked_at_s=? WHERE device_id=? AND status=0");
    rev.integer(1, now_s);
    rev.blob(2, old_device_id);
    rev.done();
    need(sqlite3_changes(a) == 1, "active old device record missing during rotation");

    Query ins_dev(a, "INSERT INTO devices(device_id,verify_key,label,role,status,issued_at_s,revoked_at_s,cert_sig) "
                     "VALUES(?,?,?,?,?,?,?,?)");
    ins_dev.blob(1, new_dev.device_id);
    ins_dev.blob(2, new_dev.verify_key);
    ins_dev.text_arg(3, new_dev.label);
    ins_dev.integer(4, new_dev.role);
    ins_dev.integer(5, new_dev.status);
    ins_dev.integer(6, new_dev.issued_at_s);
    ins_dev.integer(7, new_dev.revoked_at_s);
    ins_dev.blob(8, new_dev.cert_sig);
    ins_dev.done();

    Query ins_cred(a, "INSERT INTO device_credentials(device_id,prev_device_id,purpose,expires_at_s,credential_blob) "
                      "VALUES(?,?,?,?,?)");
    ins_cred.blob(1, new_cred.device_id);
    ins_cred.blob(2, new_cred.prev_device_id);
    ins_cred.integer(3, new_cred.purpose);
    ins_cred.integer(4, new_cred.expires_at_s);
    ins_cred.blob(5, new_cred.credential_blob);
    ins_cred.done();

    Query upd_keys(a, "UPDATE identity_keys SET root_seed=?, root_vk=?, device_seed=?, device_vk=? WHERE singleton=1");
    if (root_seed.has_value()) {
        upd_keys.blob(1, *root_seed);
    } else {
        ok(sqlite3_bind_null(upd_keys.stmt.get(), 1));
    }
    upd_keys.blob(2, root_vk);
    upd_keys.blob(3, new_device_seed);
    upd_keys.blob(4, new_dev.verify_key);
    upd_keys.done();
    need(sqlite3_changes(a) == 1, "identity_keys missing during rotation");

    Query upd_meta(a, "UPDATE account_meta SET device_id=? WHERE singleton=1");
    upd_meta.blob(1, new_dev.device_id);
    upd_meta.done();
    need(sqlite3_changes(a) == 1, "account_meta missing during rotation");

    if (clear_pending_rotation) {
        exec(a, "DELETE FROM pending_rotation WHERE singleton=1");
    }

    fault("rotate-before-commit");
    tx.commit();
    fault("rotate-after-commit");
}

void Vault::store_pending_rotation(const PendingRotationRecord& rec) {
    need(rec.new_device_seed.view().size() == 32 && rec.new_device_vk.size() == 1952,
         "invalid pending rotation keys");
    need(rec.expires_at_s > rec.created_at_s, "invalid pending rotation ttl");
    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    Tx tx(a);
    Query q(a, "INSERT INTO pending_rotation(singleton,request_id,old_device_id,new_device_id,new_device_seed,new_device_vk,created_at_s,expires_at_s) "
               "VALUES(1,?,?,?,?,?,?,?) "
               "ON CONFLICT(singleton) DO UPDATE SET request_id=excluded.request_id, old_device_id=excluded.old_device_id,"
               " new_device_id=excluded.new_device_id, new_device_seed=excluded.new_device_seed,"
               " new_device_vk=excluded.new_device_vk, created_at_s=excluded.created_at_s, expires_at_s=excluded.expires_at_s");
    q.blob(1, rec.request_id);
    q.blob(2, rec.old_device_id);
    q.blob(3, rec.new_device_id);
    q.blob(4, rec.new_device_seed.view());
    q.blob(5, rec.new_device_vk);
    q.integer(6, rec.created_at_s);
    q.integer(7, rec.expires_at_s);
    q.done();
    tx.commit();
}

std::optional<PendingRotationRecord> Vault::pending_rotation() {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(),
            "SELECT request_id,old_device_id,new_device_id,new_device_seed,new_device_vk,created_at_s,expires_at_s "
            "FROM pending_rotation WHERE singleton=1");
    if (!q.row()) return std::nullopt;
    PendingRotationRecord r{};
    auto rid = q.bytes(0);
    auto odid = q.bytes(1);
    auto ndid = q.bytes(2);
    auto ns = q.bytes(3);
    auto nvk = q.bytes(4);
    need(rid.size() == 32 && odid.size() == 32 && ndid.size() == 32 && ns.size() == 32 && nvk.size() == 1952,
         "invalid stored pending rotation");
    std::ranges::copy(rid, r.request_id.begin());
    std::ranges::copy(odid, r.old_device_id.begin());
    std::ranges::copy(ndid, r.new_device_id.begin());
    r.new_device_seed = copy_secret(ns);
    r.new_device_vk.assign(nvk.begin(), nvk.end());
    r.created_at_s = q.number(5);
    r.expires_at_s = q.number(6);
    return r;
}

void Vault::clear_pending_rotation() {
    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    Tx tx(a);
    exec(a, "DELETE FROM pending_rotation WHERE singleton=1");
    tx.commit();
}

void Vault::store_device_credential(const DeviceCredentialRecord& cred) {
    need(!cred.credential_blob.empty() && cred.credential_blob.size() <= 16384, "invalid credential blob");
    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    Tx tx(a);
    Query q(a, "INSERT INTO device_credentials(device_id,prev_device_id,purpose,expires_at_s,credential_blob) "
               "VALUES(?,?,?,?,?) "
               "ON CONFLICT(device_id) DO UPDATE SET prev_device_id=excluded.prev_device_id,"
               " purpose=excluded.purpose, expires_at_s=excluded.expires_at_s, credential_blob=excluded.credential_blob");
    q.blob(1, cred.device_id);
    q.blob(2, cred.prev_device_id);
    q.integer(3, cred.purpose);
    q.integer(4, cred.expires_at_s);
    q.blob(5, cred.credential_blob);
    q.done();
    tx.commit();
}

std::optional<DeviceCredentialRecord> Vault::device_credential(const std::array<crypto::Byte, 32>& device_id) {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(),
            "SELECT device_id,prev_device_id,purpose,expires_at_s,credential_blob FROM device_credentials WHERE device_id=?");
    q.blob(1, device_id);
    if (!q.row()) return std::nullopt;
    DeviceCredentialRecord r{};
    auto did = q.bytes(0);
    auto pid = q.bytes(1);
    auto blob = q.bytes(4);
    need(did.size() == 32 && pid.size() == 32, "invalid stored credential ids");
    std::ranges::copy(did, r.device_id.begin());
    std::ranges::copy(pid, r.prev_device_id.begin());
    r.purpose = static_cast<std::uint8_t>(q.number(2));
    r.expires_at_s = q.number(3);
    r.credential_blob.assign(blob.begin(), blob.end());
    return r;
}

void Vault::revoke_device_with_cert(const std::array<crypto::Byte, 32>& device_id,
                                    std::int64_t revoked_at_s, View revocation_blob) {
    need(!revocation_blob.empty() && revocation_blob.size() <= 16384, "invalid revocation blob");
    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    Tx tx(a);
    Query rev(a, "UPDATE devices SET status=1, revoked_at_s=? WHERE device_id=? AND status=0");
    rev.integer(1, revoked_at_s);
    rev.blob(2, device_id);
    rev.done();
    need(sqlite3_changes(a) == 1, "device not found or already revoked");
    Query ins(a, "INSERT INTO device_revocations(device_id,revoked_at_s,revocation_blob) VALUES(?,?,?) "
                 "ON CONFLICT(device_id) DO UPDATE SET revoked_at_s=excluded.revoked_at_s, revocation_blob=excluded.revocation_blob");
    ins.blob(1, device_id);
    ins.integer(2, revoked_at_s);
    ins.blob(3, revocation_blob);
    ins.done();
    tx.commit();
}

std::optional<DeviceRevocationRecord> Vault::device_revocation(const std::array<crypto::Byte, 32>& device_id) {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(),
            "SELECT device_id,revoked_at_s,revocation_blob FROM device_revocations WHERE device_id=?");
    q.blob(1, device_id);
    if (!q.row()) return std::nullopt;
    DeviceRevocationRecord r{};
    auto did = q.bytes(0);
    auto blob = q.bytes(2);
    need(did.size() == 32, "invalid stored revocation id");
    std::ranges::copy(did, r.device_id.begin());
    r.revoked_at_s = q.number(1);
    r.revocation_blob.assign(blob.begin(), blob.end());
    return r;
}

void Vault::upsert_contact(const ContactRecord& contact, std::optional<PairingObservation> pairing) {
    bounded_label(contact.label);
    need(contact.trust == 0 || contact.trust == 1, "invalid trust value");
    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    Tx tx(a);
    if (pairing) {
        need(contact.trust == 0, "pairing cannot grant trust");
        bool changed = false;
        {
            Query prior(a, "SELECT account_id,root_vk FROM d2b_peer_roots WHERE peer_device_id=?");
            prior.blob(1, contact.peer);
            changed = prior.row() && (!std::ranges::equal(prior.bytes(0), pairing->account_id) ||
                                     crypto::sha256(prior.bytes(1)) != pairing->root_vk_sha256);
        }
        if (changed) refuse_peer_change(a, tx, contact.peer);
    }
    if (contact.trust != 0) {
        Query pinned(a, "SELECT 1 FROM d2b_peer_roots WHERE peer_device_id=?");
        pinned.blob(1, contact.peer);
        need(!pinned.row(), "pinned peers require full safety number comparison");
    }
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
    Query q(db_->active.get(), "SELECT peer,label,trust,EXISTS("
                               "SELECT 1 FROM d2b_peer_conflicts WHERE peer_device_id=contacts.peer),"
                               "EXISTS(SELECT 1 FROM d2b_peer_roots WHERE peer_device_id=contacts.peer) "
                               "FROM contacts ORDER BY label ASC, peer ASC");
    std::vector<ContactRecord> out;
    while (q.row()) {
        ContactRecord c{};
        auto p = q.bytes(0);
        need(p.size() == 32, "invalid peer id length");
        std::ranges::copy(p, c.peer.begin());
        c.label = std::string(q.text(1));
        const auto t = q.number(2);
        need(t == 0 || t == 1, "invalid trust stored");
        c.key_changed = q.number(3) != 0;
        c.identity_pinned = q.number(4) != 0;
        c.trust = c.key_changed ? 0 : static_cast<std::uint8_t>(t);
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

std::vector<HistoryEntry> Vault::list_history(std::size_t limit) {
    const std::size_t capped = std::min<std::size_t>(limit, 1000);
    std::lock_guard lock(db_->mutex);
    Query q(db_->history.get(), "SELECT op,stream,payload FROM history ORDER BY op ASC LIMIT ?");
    q.integer(1, static_cast<std::int64_t>(capped));
    std::vector<HistoryEntry> out;
    while (q.row()) {
        auto op_b = q.bytes(0);
        auto st_b = q.bytes(1);
        need(op_b.size() == 16 && st_b.size() == 16, "invalid history id length");
        HistoryEntry e{};
        std::ranges::copy(op_b, e.op.begin());
        std::ranges::copy(st_b, e.stream.begin());
        e.payload = copy_secret(q.bytes(2));
        out.push_back(std::move(e));
    }
    return out;
}

std::vector<HistoryEntry> Vault::search_history(std::string_view needle, std::size_t limit) {
    const std::size_t capped = std::min<std::size_t>(limit, 1000);
    std::lock_guard lock(db_->mutex);
    Query q(db_->history.get(), "SELECT op,stream,payload FROM history ORDER BY op ASC");
    std::vector<HistoryEntry> out;
    while (q.row() && out.size() < capped) {
        auto payload_b = q.bytes(2);
        std::string_view sv(reinterpret_cast<const char*>(payload_b.data()), payload_b.size());
        if (needle.empty() || sv.find(needle) != std::string_view::npos) {
            auto op_b = q.bytes(0);
            auto st_b = q.bytes(1);
            need(op_b.size() == 16 && st_b.size() == 16, "invalid history id length");
            HistoryEntry e{};
            std::ranges::copy(op_b, e.op.begin());
            std::ranges::copy(st_b, e.stream.begin());
            e.payload = copy_secret(payload_b);
            out.push_back(std::move(e));
        }
    }
    return out;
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
    auto src = open_history_source(backup_directory, backup_key);
    Tx snapshot(src.get(), false);
    validate_history_source(src.get());
    const auto result = import_history_rows_locked(db_->history.get(), src.get());
    snapshot.commit();
    return result.added;
}

std::uint32_t Vault::import_history_with_fresh_trust(const std::filesystem::path& backup_directory,
                                                     View backup_key,
                                                     const std::array<crypto::Byte, 16>& import_id,
                                                     const std::array<crypto::Byte, 32>& source_sha256) {
    return import_history_report(backup_directory, backup_key, import_id, source_sha256).rows_added;
}

HistoryImportResult Vault::import_history_report(const std::filesystem::path& backup_directory,
                                                View backup_key, const Id& import_id,
                                                const std::array<crypto::Byte, 32>& source_sha256) {
    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    auto* h = db_->history.get();

    // Validate and read the same source snapshot, including across phase 1.
    auto src = open_history_source(backup_directory, backup_key);
    Tx snapshot(src.get(), false);
    validate_history_source(src.get());
    ImportRecord journal{.import_id = import_id, .source_sha256 = source_sha256};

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
                journal.complete = true;
                journal.imported_rows = import_count(prior.number(2));
            } else {
                need(prior.number(1) == 0, "invalid import state");
                // An interrupted import must still clear trust on retry.
                exec(a, "UPDATE contacts SET trust=0");
            }
        } else {
            Query ins(a, "INSERT INTO import_journal(import_id,source_sha256,state,imported_rows) VALUES(?,?,0,0)");
            ins.blob(1, import_id);
            ins.blob(2, source_sha256);
            ins.done();
            exec(a, "UPDATE contacts SET trust=0");
        }
        tx.commit();
    }
    if (!journal.complete) fault("import-after-phase1");

    // Phase 2 (history.db): idempotently import rows; fail closed on conflicting ops.
    const auto counts = import_history_rows_locked(h, src.get(), &journal);
    snapshot.commit();
    if (journal.complete) return {.rows_added = 0, .already_complete = true};
    fault("import-after-phase2");

    // Phase 3 (active.db): mark import committed with provenance.
    {
        Tx tx(a);
        // A concurrent importer may already have finalized the same receipt.
        Query fin(a, "UPDATE import_journal SET state=1, imported_rows=? WHERE import_id=?"
                     " AND source_sha256=? AND (state=0 OR imported_rows=?)");
        fin.integer(1, counts.recorded);
        fin.blob(2, import_id);
        fin.blob(3, source_sha256);
        fin.integer(4, counts.recorded);
        fin.done();
        need(sqlite3_changes(a) == 1, "import journal update failed");
        tx.commit();
    }
    fault("import-after-phase3");
    return {.rows_added = counts.added, .already_complete = false};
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
        r.imported_rows = import_count(q.number(3));
        out.push_back(r);
    }
    return out;
}

bool Vault::has_incomplete_import() {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(), "SELECT count(*) FROM import_journal WHERE state=0");
    return q.row() && q.number() > 0;
}

void Vault::set_privacy_settings(const PrivacySettingsRecord& settings) {
    need(settings.retention_days >= 1 && settings.retention_days <= 30,
         "retention_days must be in [1, 30]");
    need(settings.auto_lock_minutes >= 1 && settings.auto_lock_minutes <= 1440,
         "auto_lock_minutes must be in [1, 1440]");
    std::lock_guard lock(db_->mutex);
    Tx tx(db_->active.get());
    Query q(db_->active.get(),
            "INSERT INTO privacy_settings(singleton,retention_days,auto_lock_minutes,hide_previews,no_clobber) "
            "VALUES(1,?,?,?,?) "
            "ON CONFLICT(singleton) DO UPDATE SET "
            "retention_days=excluded.retention_days,"
            "auto_lock_minutes=excluded.auto_lock_minutes,"
            "hide_previews=excluded.hide_previews,"
            "no_clobber=excluded.no_clobber");
    q.integer(1, settings.retention_days);
    q.integer(2, settings.auto_lock_minutes);
    q.integer(3, settings.hide_previews_when_locked ? 1 : 0);
    q.integer(4, settings.no_clobber_downloads ? 1 : 0);
    q.done();
    tx.commit();
}

PrivacySettingsRecord Vault::privacy_settings() {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(),
            "SELECT retention_days,auto_lock_minutes,hide_previews,no_clobber "
            "FROM privacy_settings WHERE singleton=1");
    PrivacySettingsRecord out{};
    if (q.row()) {
        out.retention_days = static_cast<std::uint32_t>(q.number(0));
        out.auto_lock_minutes = static_cast<std::uint32_t>(q.number(1));
        out.hide_previews_when_locked = q.number(2) != 0;
        out.no_clobber_downloads = q.number(3) != 0;
    }
    return out;
}

void Vault::upsert_network_endpoint(const NetworkEndpointRecord& endpoint) {
    need(endpoint.role == "authority" || endpoint.role == "witness" || endpoint.role == "mailbox",
         "network endpoint role must be authority, witness, or mailbox");
    need(endpoint.spki_pin_hex.size() == 64, "spki_pin_hex must be 64 hex chars");
    for (char c : endpoint.spki_pin_hex) {
        const bool is_hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        need(is_hex, "spki_pin_hex contains non-hex character");
    }
    need(endpoint.ca_cert_path.size() <= 4096, "ca_cert_path too long");
    std::lock_guard lock(db_->mutex);
    Tx tx(db_->active.get());
    Query q(db_->active.get(),
            "INSERT INTO network_endpoints(role,h2_port,h3_port,ca_cert_path,spki_pin_hex) "
            "VALUES(?,?,?,?,?) "
            "ON CONFLICT(role) DO UPDATE SET "
            "h2_port=excluded.h2_port,h3_port=excluded.h3_port,"
            "ca_cert_path=excluded.ca_cert_path,spki_pin_hex=excluded.spki_pin_hex");
    q.text_arg(1, endpoint.role);
    q.integer(2, endpoint.h2_port);
    q.integer(3, endpoint.h3_port);
    q.text_arg(4, endpoint.ca_cert_path);
    q.text_arg(5, endpoint.spki_pin_hex);
    q.done();
    tx.commit();
}

void Vault::remove_network_endpoint(std::string_view role) {
    std::lock_guard lock(db_->mutex);
    Tx tx(db_->active.get());
    Query q(db_->active.get(), "DELETE FROM network_endpoints WHERE role=?");
    q.text_arg(1, role);
    q.done();
    tx.commit();
}

std::vector<NetworkEndpointRecord> Vault::network_endpoints() {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(),
            "SELECT role,h2_port,h3_port,ca_cert_path,spki_pin_hex "
            "FROM network_endpoints ORDER BY role ASC");
    std::vector<NetworkEndpointRecord> out;
    while (q.row()) {
        NetworkEndpointRecord rec{};
        rec.role = std::string(q.text(0));
        rec.h2_port = static_cast<std::uint16_t>(q.number(1));
        rec.h3_port = static_cast<std::uint16_t>(q.number(2));
        rec.ca_cert_path = std::string(q.text(3));
        rec.spki_pin_hex = std::string(q.text(4));
        out.push_back(std::move(rec));
    }
    return out;
}

static void check_previous_prekeys(sqlite3* db, std::optional<View> previous) {
    Query q(db, "SELECT store_blob FROM d2b_prekeys WHERE singleton=1");
    need(q.row() == previous.has_value() && (!previous || crypto::ct_equal(q.bytes(), *previous)),
         "stale prekey store");
}

void Vault::store_d2b_prekeys(View slks1_blob, std::optional<View> previous) {
    bounded(slks1_blob);
    std::lock_guard lock(db_->mutex);
    Tx tx(db_->active.get());
    check_previous_prekeys(db_->active.get(), previous);
    Query q(db_->active.get(),
            "INSERT INTO d2b_prekeys(singleton,store_blob) VALUES(1,?) "
            "ON CONFLICT(singleton) DO UPDATE SET store_blob=excluded.store_blob");
    q.blob(1, slks1_blob);
    q.done();
    tx.commit();
}

std::optional<crypto::Secret> Vault::load_d2b_prekeys() {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(), "SELECT store_blob FROM d2b_prekeys WHERE singleton=1");
    if (!q.row()) return std::nullopt;
    auto b = q.bytes(0);
    crypto::Secret out(b.size());
    std::copy(b.begin(), b.end(), out.writable().begin());
    return out;
}

void Vault::pin_d2b_peer_root(const D2bPeerRootRecord& rec, std::string_view label) {
    need(rec.root_vk.size() == 1952, "d2b peer root_vk must be 1952 bytes");
    bounded_label(label);
    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    Tx tx(a);
    bool known = false;
    bool changed = false;
    {
        Query prior(a, "SELECT account_id,root_vk FROM d2b_peer_roots WHERE peer_device_id=?");
        prior.blob(1, rec.peer_device_id);
        known = prior.row();
        changed = known && (!std::ranges::equal(prior.bytes(0), rec.account_id) ||
                            !std::ranges::equal(prior.bytes(1), rec.root_vk));
    }
    if (changed) refuse_peer_change(a, tx, rec.peer_device_id);
    if (!known) {
        Query pin(a, "INSERT INTO d2b_peer_roots(peer_device_id,account_id,root_vk) VALUES(?,?,?)");
        pin.blob(1, rec.peer_device_id);
        pin.blob(2, rec.account_id);
        pin.blob(3, rec.root_vk);
        pin.done();
        fault("peer-pin-before-contact");
    }
    // A refresh preserves the user's label and trust. A new pin never inherits a label's trust.
    Query contact(a, known ? "INSERT INTO contacts(peer,label,trust) VALUES(?,?,0) ON CONFLICT DO NOTHING"
                           : "INSERT INTO contacts(peer,label,trust) VALUES(?,?,0) "
                             "ON CONFLICT(peer) DO UPDATE SET label=excluded.label,trust=0");
    contact.blob(1, rec.peer_device_id);
    contact.text_arg(2, label);
    contact.done();
    tx.commit();
}

bool Vault::peer_key_changed(const std::array<crypto::Byte, 32>& peer) {
    std::lock_guard lock(db_->mutex);
    return has_peer_conflict(db_->active.get(), peer);
}

void Vault::confirm_d2b_peer_root(const std::array<crypto::Byte, 32>& peer, bool saw_conflict) {
    std::lock_guard lock(db_->mutex);
    auto* a = db_->active.get();
    Tx tx(a);
    need(has_peer_conflict(a, peer) == saw_conflict, "peer key status changed, repeat comparison");
    Query mark(a, "UPDATE contacts SET trust=1 WHERE peer=? AND peer IN "
                  "(SELECT peer_device_id FROM d2b_peer_roots)");
    mark.blob(1, peer);
    mark.done();
    need(sqlite3_changes(a) == 1, "missing pinned contact");
    Query clear(a, "DELETE FROM d2b_peer_conflicts WHERE peer_device_id=?");
    clear.blob(1, peer);
    clear.done();
    fault("peer-confirm-before-commit");
    tx.commit();
}

std::optional<D2bPeerRootRecord> Vault::d2b_peer_root(const std::array<crypto::Byte, 32>& peer_device_id) {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(),
            "SELECT account_id,root_vk FROM d2b_peer_roots WHERE peer_device_id=?");
    q.blob(1, peer_device_id);
    if (!q.row()) return std::nullopt;
    D2bPeerRootRecord out{};
    out.peer_device_id = peer_device_id;
    auto acct = q.bytes(0);
    auto rvk = q.bytes(1);
    need(acct.size() == 32 && rvk.size() == 1952, "corrupt d2b_peer_roots row");
    std::copy_n(acct.begin(), 32, out.account_id.begin());
    out.root_vk.assign(rvk.begin(), rvk.end());
    return out;
}

std::vector<D2bPeerRootRecord> Vault::d2b_peer_roots() {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(), "SELECT peer_device_id,account_id,root_vk FROM d2b_peer_roots");
    std::vector<D2bPeerRootRecord> out;
    while (q.row()) {
        D2bPeerRootRecord r{};
        auto pd = q.bytes(0);
        auto acct = q.bytes(1);
        auto rvk = q.bytes(2);
        need(pd.size() == 32 && acct.size() == 32 && rvk.size() == 1952, "corrupt d2b_peer_roots row");
        std::copy_n(pd.begin(), 32, r.peer_device_id.begin());
        std::copy_n(acct.begin(), 32, r.account_id.begin());
        r.root_vk.assign(rvk.begin(), rvk.end());
        out.push_back(std::move(r));
    }
    return out;
}

std::optional<InboxProgress> Vault::inbox_progress(const DispatchPeer& peer) {
    std::lock_guard lock(db_->mutex);
    Tx tx(db_->active.get(), false);
    Query q(db_->active.get(), "SELECT next_seq FROM d2b_inbox WHERE peer=?");
    q.blob(1, peer);
    if (!q.row()) return std::nullopt;
    need(q.number() >= 0, "invalid mailbox cursor");
    InboxProgress result{};
    result.next = static_cast<std::uint64_t>(q.number());
    Query gaps(db_->active.get(), "SELECT seq FROM d2b_inbox_gaps WHERE peer=? ORDER BY seq");
    gaps.blob(1, peer);
    while (gaps.row()) {
        need(result.gaps.size() < InboxProgress::max_gaps && gaps.number() >= 0 &&
             static_cast<std::uint64_t>(gaps.number()) < result.next, "invalid mailbox gap");
        result.gaps.push_back(static_cast<std::uint64_t>(gaps.number()));
    }
    tx.commit();
    return result;
}

// Only called inside the verified message or ACK's write transaction.
// A second poller with a stale cursor must reload before it can commit.
static void accept_inbox_slot(sqlite3* db, const Vault::DispatchPeer& peer, const InboxSlot& slot) {
    need(peer == slot.peer && slot.next <= InboxProgress::limit && slot.seq < InboxProgress::limit,
         "invalid mailbox slot");
    Query cursor(db, "SELECT next_seq FROM d2b_inbox WHERE peer=?");
    cursor.blob(1, peer);
    const bool known = cursor.row();
    need(!known || cursor.number() == static_cast<std::int64_t>(slot.next), "stale mailbox cursor");
    if (slot.seq < slot.next) {
        need(known, "unknown mailbox gap");
        Query consume(db, "DELETE FROM d2b_inbox_gaps WHERE peer=? AND seq=?");
        consume.blob(1, peer);
        consume.integer(2, static_cast<std::int64_t>(slot.seq));
        consume.done();
        need(sqlite3_changes(db) == 1, "mailbox slot already processed");
        return;
    }
    const auto skipped = slot.seq - slot.next;
    need(skipped <= InboxProgress::max_probe, "mailbox probe too far ahead");
    if (skipped) {
        Query count(db, "SELECT count(*) FROM d2b_inbox_gaps WHERE peer=?");
        count.blob(1, peer);
        need(count.row() && count.number() <= static_cast<std::int64_t>(InboxProgress::max_gaps - skipped),
             "too many pending mailbox gaps");
    }
    Query save(db, "INSERT INTO d2b_inbox(peer,next_seq) VALUES(?,?) "
                   "ON CONFLICT(peer) DO UPDATE SET next_seq=excluded.next_seq");
    save.blob(1, peer);
    save.integer(2, static_cast<std::int64_t>(slot.seq + 1));
    save.done();
    for (auto seq = slot.next; seq < slot.seq; ++seq) {
        Query gap(db, "INSERT INTO d2b_inbox_gaps(peer,seq) VALUES(?,?)");
        gap.blob(1, peer);
        gap.integer(2, static_cast<std::int64_t>(seq));
        gap.done();
    }
}

void Vault::store_d2b_session_atomic(const D2bSessionRecord& session,
                                     const D2bMessageRecord* msg,
                                     std::optional<View> updated_prekeys_blob,
                                     std::optional<InboxSlot> slot,
                                     std::optional<View> previous_prekeys,
                                     const D2bSessionRecord* retired, bool init_is_retired) {
    bounded(session.state_blob.view());
    need(session.revision >= 1, "session revision must be >= 1");
    std::lock_guard lock(db_->mutex);
    Tx tx(db_->active.get());
    // A competing send or receive must not overwrite a newer session while
    // leaving its committed inbox cursor or retained receipt behind.
    need(!init_is_retired || retired, "missing retired setup");
    if (session.draining) {
        need(msg && msg->direction == 1 && msg->status == 2 && !retired && !updated_prekeys_blob,
             "invalid retired session operation");
        consume_drain(db_->active.get(), session.peer_device_id, session.session_id,
                      session.revision - 1, msg->timestamp_s, session.state_blob.view());
    } else {
        Query revision(db_->active.get(), "SELECT revision FROM d2b_sessions WHERE peer_device_id=?");
        revision.blob(1, session.peer_device_id);
        need((revision.row() ? revision.number() : 0) == session.revision - 1, "stale direct session");
    }
    if (slot) {
        need(msg && msg->direction == 1 && msg->status == 2, "invalid mailbox receive");
        accept_inbox_slot(db_->active.get(), session.peer_device_id, *slot);
    }
    if (msg) {
        need(msg->peer_device_id == session.peer_device_id, "message peer differs from session peer");
        // A raw external ACK has no durable dispatch hold. Reject its receive
        // before commit so the caller can retry the same wire after comparison.
        // Mailbox receipts can commit safely because the queue holds them.
        if (msg->direction == 0 || msg->pending_receipt.empty()) {
            need(!has_peer_conflict(db_->active.get(), session.peer_device_id),
                 "peer key changed, compare original safety number before sending");
        }
    }
    if (updated_prekeys_blob.has_value()) {
        check_previous_prekeys(db_->active.get(), previous_prekeys);
        bounded(*updated_prekeys_blob);
        Query pq(db_->active.get(),
                 "INSERT INTO d2b_prekeys(singleton,store_blob) VALUES(1,?) "
                 "ON CONFLICT(singleton) DO UPDATE SET store_blob=excluded.store_blob");
        pq.blob(1, *updated_prekeys_blob);
        pq.done();
    }
    if (!session.draining) {
        Query sq(db_->active.get(),
                 "INSERT INTO d2b_sessions(peer_device_id,session_id,state_blob,revision) VALUES(?,?,?,?) "
                 "ON CONFLICT(peer_device_id) DO UPDATE SET "
                 "session_id=excluded.session_id,state_blob=excluded.state_blob,revision=excluded.revision");
        sq.blob(1, session.peer_device_id);
        sq.blob(2, session.session_id);
        sq.blob(3, session.state_blob.view());
        sq.integer(4, session.revision);
        sq.done();
    }
    if (updated_prekeys_blob || !msg) discard_drain(db_->active.get(), session.peer_device_id);
    if (retired) {
        auto* db = db_->active.get();
        need(updated_prekeys_blob && msg && msg->direction == 1 && msg->status == 2 &&
             retired->peer_device_id == session.peer_device_id && retired->session_id != session.session_id &&
             retired->draining && !has_peer_conflict(db, session.peer_device_id),
             "invalid retired session binding");
        Query revoked(db, "SELECT 1 FROM d2b_peer_revocations WHERE device_id=?");
        revoked.blob(1, session.peer_device_id);
        need(!revoked.row(), "revoked peer");
        prune_drains(db, msg->timestamp_s);
        // Never displace a live peer's window. A full cache rolls back the entire setup.
        Query count(db, "SELECT count(*) FROM d2b_drains");
        need(count.row() && count.number() < 64, "retired receive cache full");
        Query insert(db, "INSERT INTO d2b_drains(peer,sid,state,issued,observed,revision) VALUES(?,?,?,?,?,1)");
        insert.blob(1, retired->peer_device_id);
        insert.blob(2, retired->session_id);
        insert.blob(3, retired->state_blob.view());
        insert.integer(4, msg->timestamp_s);
        insert.integer(5, msg->timestamp_s);
        insert.done();
        fault("drain-before-setup-commit");
    }
    if (msg != nullptr) {
        Query mq(db_->active.get(),
                 "INSERT INTO d2b_messages(msg_id,peer_device_id,direction,epoch,msg_index,status,timestamp_s,body,wire_blob) "
                 "VALUES(?,?,?,?,?,?,?,?,?)");
        mq.blob(1, msg->msg_id);
        mq.blob(2, msg->peer_device_id);
        mq.integer(3, msg->direction);
        mq.integer(4, static_cast<std::int64_t>(msg->epoch));
        mq.integer(5, static_cast<std::int64_t>(msg->msg_index));
        mq.integer(6, msg->status);
        mq.integer(7, msg->timestamp_s);
        mq.blob(8, msg->body.view());
        mq.blob(9, msg->wire_blob);
        mq.done();
        if (msg->direction == 0 || !msg->pending_receipt.empty()) {
            const bool receipt = msg->direction == 1;
            const auto& wire = receipt ? msg->pending_receipt : msg->wire_blob;
            need((receipt ? msg->status == 2 : msg->status == 0) && !wire.empty(),
                 "invalid outbox handoff");
            // Externally delivered messages retain their ACK identity but are
            // never candidates for mailbox recovery.
            Query handoff(db_->active.get(),
                          "INSERT INTO d2b_dispatch(wire_hash,peer,message_seq,session_id,state,receipt) "
                          "VALUES(?,?,last_insert_rowid(),?,?,?)");
            handoff.blob(1, crypto::sha384(wire));
            handoff.blob(2, msg->peer_device_id);
            handoff.blob(3, init_is_retired ? retired->session_id : session.session_id);
            handoff.integer(4, receipt || msg->recover_to_outbox ? 0 : 2);
            if (receipt) handoff.blob(5, wire);
            handoff.done();
            fault("dispatch-before-send-commit");
        }
    }
    if (session.draining) fault("drain-before-message-commit");
    tx.commit();
    if (session.draining) fault("drain-after-message-commit");
}

std::optional<D2bSessionRecord> Vault::load_d2b_session(const std::array<crypto::Byte, 32>& peer_device_id) {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(),
            "SELECT session_id,state_blob,revision FROM d2b_sessions WHERE peer_device_id=?");
    q.blob(1, peer_device_id);
    if (!q.row()) return std::nullopt;
    D2bSessionRecord out{};
    out.peer_device_id = peer_device_id;
    auto sid = q.bytes(0);
    auto st = q.bytes(1);
    need(sid.size() == 32, "corrupt d2b_sessions session_id");
    std::copy_n(sid.begin(), 32, out.session_id.begin());
    out.state_blob = crypto::Secret(st.size());
    std::copy(st.begin(), st.end(), out.state_blob.writable().begin());
    out.revision = q.number(2);
    return out;
}

std::optional<D2bSessionRecord> Vault::load_d2b_session_by_id(const std::array<crypto::Byte, 32>& session_id,
                                                             std::int64_t now_s) {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(),
            "SELECT peer_device_id,state_blob,revision FROM d2b_sessions WHERE session_id=?");
    q.blob(1, session_id);
    D2bSessionRecord out{};
    out.session_id = session_id;
    if (!q.row()) {
        auto* db = db_->active.get();
        Tx tx(db);
        prune_drains(db, now_s);
        Query r(db, "SELECT peer,state,revision FROM d2b_drains WHERE sid=?");
        r.blob(1, session_id);
        if (!r.row()) { tx.commit(); return std::nullopt; }
        need(r.bytes().size() == 32, "invalid retired peer");
        std::ranges::copy(r.bytes(), out.peer_device_id.begin());
        out.state_blob = copy_secret(r.bytes(1));
        out.revision = r.number(2);
        out.draining = true;
        Query seen(db, "UPDATE d2b_drains SET observed=? WHERE sid=?");
        seen.integer(1, now_s);
        seen.blob(2, session_id);
        seen.done();
        tx.commit();
        return out;
    }
    auto pd = q.bytes(0);
    auto st = q.bytes(1);
    need(pd.size() == 32, "corrupt d2b_sessions peer_device_id");
    std::copy_n(pd.begin(), 32, out.peer_device_id.begin());
    out.state_blob = crypto::Secret(st.size());
    std::copy(st.begin(), st.end(), out.state_blob.writable().begin());
    out.revision = q.number(2);
    return out;
}

std::vector<D2bSessionRecord> Vault::list_d2b_sessions() {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(), "SELECT peer_device_id,session_id,state_blob,revision FROM d2b_sessions");
    std::vector<D2bSessionRecord> out;
    while (q.row()) {
        D2bSessionRecord r{};
        auto pd = q.bytes(0);
        auto sid = q.bytes(1);
        auto st = q.bytes(2);
        need(pd.size() == 32 && sid.size() == 32, "corrupt d2b_sessions row");
        std::copy_n(pd.begin(), 32, r.peer_device_id.begin());
        std::copy_n(sid.begin(), 32, r.session_id.begin());
        r.state_blob = crypto::Secret(st.size());
        std::copy(st.begin(), st.end(), r.state_blob.writable().begin());
        r.revision = q.number(3);
        out.push_back(std::move(r));
    }
    return out;
}

bool Vault::mark_d2b_message_acked(const std::array<crypto::Byte, 32>& peer_device_id,
                                   const std::array<crypto::Byte, 32>& session_id,
                                   std::uint64_t epoch, std::uint64_t msg_index,
                                   std::optional<InboxSlot> slot, std::int64_t drain_revision,
                                   std::int64_t now_s) {
    std::lock_guard lock(db_->mutex);
    Tx tx(db_->active.get());
    if (!drain_revision) {
        // Verification may have raced a crossing. Require a fresh lookup to
        // apply a receipt under the retired session's expiry and event budget.
        Query active(db_->active.get(), "SELECT 1 FROM d2b_sessions WHERE peer_device_id=? AND session_id=?");
        active.blob(1, peer_device_id);
        active.blob(2, session_id);
        if (!active.row()) {
            need(!slot && !now_s, "receipt session changed");
            return false;
        }
    }
    if (slot) accept_inbox_slot(db_->active.get(), peer_device_id, *slot);
    Query retire(db_->active.get(),
                 "UPDATE d2b_dispatch SET state=2 WHERE state IN(0,1) AND message_seq IN "
                 "(SELECT seq FROM d2b_messages WHERE peer_device_id=? AND direction=0 "
                 "AND epoch=? AND msg_index=? AND status=0) AND session_id=?");
    retire.blob(1, peer_device_id);
    retire.integer(2, static_cast<std::int64_t>(epoch));
    retire.integer(3, static_cast<std::int64_t>(msg_index));
    retire.blob(4, session_id);
    retire.done();
    Query q(db_->active.get(),
            "UPDATE d2b_messages SET status=1, wire_blob=X'' "
            "WHERE peer_device_id=? AND direction=0 AND epoch=? AND msg_index=? AND status=0 "
            "AND EXISTS(SELECT 1 FROM d2b_dispatch WHERE message_seq=seq AND session_id=?)");
    q.blob(1, peer_device_id);
    q.blob(4, session_id);
    q.integer(2, static_cast<std::int64_t>(epoch));
    q.integer(3, static_cast<std::int64_t>(msg_index));
    q.done();
    const bool updated = sqlite3_changes(db_->active.get()) > 0;
    if (drain_revision) {
        need(updated, "unmatched or repeated retired receipt");
        consume_drain(db_->active.get(), peer_device_id, session_id, drain_revision, now_s, std::nullopt);
        fault("drain-before-ack-commit");
    }
    if (slot) {
        need(updated, "unmatched or repeated mailbox receipt");
        fault("inbox-before-ack-commit");
    }
    tx.commit();
    return updated;
}

std::uint64_t Vault::next_outbox_seq(const DispatchPeer& peer) {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(), "SELECT IFNULL(MAX(queue_seq),-1) FROM d2b_dispatch WHERE peer=?");
    q.blob(1, peer);
    need(q.row() && q.number() < std::numeric_limits<std::int64_t>::max(), "outbox sequence exhausted");
    return static_cast<std::uint64_t>(q.number() + 1);
}

std::vector<D2bHandoff> Vault::pending_handoffs(const DispatchPeer& peer) {
    std::lock_guard lock(db_->mutex);
    // Successful handoffs leave the partial index. Never page through history
    // bodies or skip an unprocessed row when a queue fills mid-batch.
    Query q(db_->active.get(),
            "SELECT m.msg_id,COALESCE(d.receipt,m.wire_blob) FROM d2b_dispatch d JOIN d2b_messages m "
            "ON m.seq=d.message_seq WHERE d.peer=? AND d.state=0 AND m.peer_device_id=d.peer "
            "ORDER BY d.message_seq LIMIT 8");
    q.blob(1, peer);
    std::vector<D2bHandoff> out;
    while (q.row()) {
        auto& item = out.emplace_back();
        const auto id = q.bytes(0), wire = q.bytes(1);
        need(id.size() == item.msg_id.size() && !wire.empty(), "invalid handoff");
        std::ranges::copy(id, item.msg_id.begin());
        item.wire.assign(wire.begin(), wire.end());
    }
    return out;
}

std::optional<Id> Vault::pending_handoff_id(const DispatchPeer& peer, View wire) {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(),
            "SELECT m.msg_id,COALESCE(d.receipt,m.wire_blob) FROM d2b_dispatch d JOIN d2b_messages m "
            "ON m.seq=d.message_seq WHERE d.wire_hash=? AND d.peer=? AND d.state=0 "
            "AND m.peer_device_id=d.peer");
    q.blob(1, crypto::sha384(wire));
    q.blob(2, peer);
    if (!q.row()) return std::nullopt;
    Id id{};
    need(q.bytes(0).size() == id.size() && crypto::ct_equal(q.bytes(1), wire), "handoff mismatch");
    std::ranges::copy(q.bytes(0), id.begin());
    return id;
}

void Vault::bind_outbox(const DispatchPeer& peer, std::uint64_t seq, View wire, bool auxiliary) {
    need(seq <= std::numeric_limits<std::int64_t>::max(), "outbox sequence exhausted");
    std::lock_guard lock(db_->mutex);
    Tx tx(db_->active.get());
    // Desktop receipts are linked to the incoming conversation row. A
    // directly supplied receipt can only obtain a fresh, unused binding.
    Query q(db_->active.get(),
            "UPDATE d2b_dispatch SET queue_seq=?,state=1,receipt=NULL WHERE wire_hash=? AND peer=? "
            "AND state=0 AND EXISTS(SELECT 1 FROM d2b_messages WHERE seq=message_seq AND peer_device_id=peer "
            "AND COALESCE(receipt,wire_blob)=? AND ((direction=0 AND status=0) OR (direction=1 AND status=2)))");
    q.integer(1, static_cast<std::int64_t>(seq));
    q.blob(2, crypto::sha384(wire));
    q.blob(3, peer);
    q.blob(4, wire);
    q.done();
    if (auxiliary && sqlite3_changes(db_->active.get()) == 0) {
        Query ack(db_->active.get(), "INSERT INTO d2b_dispatch(queue_seq,wire_hash,peer,state) VALUES(?,?,?,1)");
        ack.integer(1, static_cast<std::int64_t>(seq));
        ack.blob(2, crypto::sha384(wire));
        ack.blob(3, peer);
        ack.done();
    }
    need(sqlite3_changes(db_->active.get()) == 1, "outbox handoff unavailable");
    tx.commit();
}

void Vault::require_outbox_files(const std::vector<OutboxFile>& files) {
    std::lock_guard lock(db_->mutex);
    // Queue filenames sort by peer then zero-padded sequence. Walk the two
    // ordered sets once. Extra files may await handoff repair or local review.
    Query q(db_->active.get(),
            "SELECT peer,queue_seq,wire_hash FROM d2b_dispatch INDEXED BY d2b_queued "
            "WHERE state=1 ORDER BY peer,queue_seq");
    auto file = files.begin();
    while (q.row()) {
        const auto peer = q.bytes(0);
        const auto seq = static_cast<std::uint64_t>(q.number(1));
        while (file != files.end() && (file->seq != seq || !crypto::ct_equal(file->peer, peer))) ++file;
        need(file != files.end() && crypto::ct_equal(crypto::sha384(file->wire), q.bytes(2)),
             "Outbox status unavailable");
        ++file;
    }
}

std::optional<std::uint64_t> Vault::recorded_outbox_seq(const DispatchPeer& peer, View wire) {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(), "SELECT peer,state,queue_seq FROM d2b_dispatch WHERE wire_hash=?");
    q.blob(1, crypto::sha384(wire));
    if (!q.row()) return std::nullopt;
    need(crypto::ct_equal(q.bytes(0), peer), "conflicting outbox peer");
    if (q.number(1) == 0) return std::nullopt;
    // Terminal decisions without an original sequence cannot be staged.
    return static_cast<std::uint64_t>(q.number(2));
}

OutboxState Vault::outbox_state(const DispatchPeer& peer, std::uint64_t seq, View wire) {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(), "SELECT state,queue_seq,peer FROM d2b_dispatch WHERE wire_hash=?");
    q.blob(1, crypto::sha384(wire));
    if (!q.row()) return OutboxState::held;
    need(crypto::ct_equal(q.bytes(2), peer), "conflicting outbox peer");
    if (q.number(0) == 2 || q.number(0) == 3) return OutboxState::retired;
    need(q.number(0) == 1 && static_cast<std::uint64_t>(q.number(1)) == seq,
         "incomplete or conflicting outbox handoff");
    return OutboxState::queued;
}

bool Vault::retire_outbox(const DispatchPeer& peer, View wire, bool cancelled,
                          std::optional<std::uint64_t> expected_slot) {
    std::lock_guard lock(db_->mutex);
    Tx tx(db_->active.get());
    // Persist before unlink. Keep the terminal decision even after an ACK
    // erases the conversation's wire, or the local dispatch file disappears.
    const auto hash = crypto::sha384(wire);
    if (expected_slot) {
        // Terminal rows are absent from the active queue scan. Check both
        // directions of the original binding before authorizing cleanup.
        need(*expected_slot <= std::numeric_limits<std::int64_t>::max(), "invalid outbox slot");
        Query conflict(db_->active.get(),
                       "SELECT 1 FROM d2b_dispatch WHERE (peer=?1 AND queue_seq=?2 AND wire_hash<>?3) "
                       "OR (wire_hash=?3 AND queue_seq<>?2)");
        conflict.blob(1, peer);
        conflict.integer(2, static_cast<std::int64_t>(*expected_slot));
        conflict.blob(3, hash);
        need(!conflict.row(), "outbox slot conflict");
    }
    Query q(db_->active.get(), cancelled
        ? "INSERT INTO d2b_dispatch(wire_hash,peer,state) VALUES(?,?,3) "
          "ON CONFLICT(wire_hash) DO UPDATE SET state=3,receipt=NULL WHERE peer=excluded.peer AND state IN(0,1)"
        : "UPDATE d2b_dispatch SET state=2,receipt=NULL WHERE wire_hash=? AND peer=? AND state IN(0,1)");
    q.blob(1, hash);
    q.blob(2, peer);
    q.done();
    const bool changed = sqlite3_changes(db_->active.get()) == 1;
    if (!changed) {
        // An ACK can win during a PUT or before a stale Cancel. Only a
        // matching terminal row authorizes cleanup without a new decision.
        Query prior(db_->active.get(), "SELECT state FROM d2b_dispatch WHERE wire_hash=? AND peer=?");
        prior.blob(1, hash);
        prior.blob(2, peer);
        need(prior.row() && (prior.number(0) == 2 || (cancelled && prior.number(0) == 3)),
             "outbox retirement conflict");
    }
    tx.commit();
    if (cancelled && changed) fault("dispatch-after-cancel-commit");
    return changed;
}

std::vector<Id> Vault::acknowledged_d2b_ids(const std::vector<Id>& candidates) {
    std::lock_guard lock(db_->mutex);
    Tx tx(db_->active.get(), false);
    // Indexed lookups in one snapshot, independent of history display limits.
    // Only verified outgoing ACKs clear the saved wire and set status to 1.
    Query q(db_->active.get(),
            "SELECT direction,status,length(wire_blob) FROM d2b_messages WHERE msg_id=?");
    std::vector<Id> confirmed;
    for (const auto& id : candidates) {
        q.blob(1, id);
        if (q.row() && sealed_dispatch_acknowledged(q.number(0), q.number(1), q.number(2)))
            confirmed.push_back(id);
        ok(sqlite3_reset(q.stmt.get()));
    }
    tx.commit();
    return confirmed;
}

std::vector<D2bMessageRecord> Vault::list_d2b_messages(const std::array<crypto::Byte, 32>& peer_device_id,
                                                       std::size_t limit, MessageWindow window) {
    std::lock_guard lock(db_->mutex);
    need(limit <= static_cast<std::size_t>(std::numeric_limits<std::int64_t>::max()), "invalid message limit");
    // Use the peer/sequence index to select the newest commits, including
    // delayed deliveries. Display reads never need the saved encrypted wire.
    const bool recent = window == MessageWindow::recent_conversation;
    Query q(db_->active.get(), recent
          ? "SELECT m.msg_id,m.direction,m.epoch,m.msg_index,m.status,m.timestamp_s,m.body,"
            "COALESCE(d.state,-1),d.queue_seq FROM d2b_messages m "
            "LEFT JOIN d2b_dispatch d ON m.direction=0 AND d.message_seq=m.seq AND d.peer=m.peer_device_id "
            "WHERE m.peer_device_id=? ORDER BY m.seq DESC LIMIT ?"
          : "SELECT msg_id,direction,epoch,msg_index,status,timestamp_s,body,wire_blob "
            "FROM d2b_messages WHERE peer_device_id=? ORDER BY seq ASC LIMIT ?");
    q.blob(1, peer_device_id);
    q.integer(2, static_cast<std::int64_t>(limit));
    std::vector<D2bMessageRecord> out;
    while (q.row()) {
        D2bMessageRecord m{};
        auto mid = q.bytes(0);
        need(mid.size() == 16, "corrupt d2b_messages msg_id");
        std::copy_n(mid.begin(), 16, m.msg_id.begin());
        m.peer_device_id = peer_device_id;
        m.direction = static_cast<std::uint8_t>(q.number(1));
        m.epoch = static_cast<std::uint64_t>(q.number(2));
        m.msg_index = static_cast<std::uint64_t>(q.number(3));
        m.status = static_cast<std::uint8_t>(q.number(4));
        m.timestamp_s = q.number(5);
        auto body = q.bytes(6);
        m.body = crypto::Secret(body.size());
        std::copy(body.begin(), body.end(), m.body.writable().begin());
        if (!recent) {
            auto wb = q.bytes(7);
            m.wire_blob.assign(wb.begin(), wb.end());
        } else {
            // A legacy row may lack dispatch evidence. Incoming messages
            // may have an outgoing receipt, which belongs to the other lane.
            using State = MessageDispatch::State;
            switch (q.number(7)) {
                case -1: break;
                case 0: m.dispatch.state = State::pending; break;
                case 1: m.dispatch = {State::bound, static_cast<std::uint64_t>(q.number(8))}; break;
                case 2: m.dispatch.state = State::retired; break;
                case 3: m.dispatch.state = State::cancelled; break;
                default: throw std::runtime_error("invalid dispatch state");
            }
        }
        out.push_back(std::move(m));
    }
    if (recent) std::reverse(out.begin(), out.end());
    return out;
}

void Vault::store_d2b_peer_revocation(const D2bRevocationRecord& rec) {
    bounded(rec.rev_blob);
    std::lock_guard lock(db_->mutex);
    Tx tx(db_->active.get());
    Query q(db_->active.get(),
            "INSERT INTO d2b_peer_revocations(device_id,rev_blob) VALUES(?,?) "
            "ON CONFLICT(device_id) DO UPDATE SET rev_blob=excluded.rev_blob");
    q.blob(1, rec.device_id);
    q.blob(2, rec.rev_blob);
    q.done();
    discard_drain(db_->active.get(), rec.device_id);
    tx.commit();
}

std::vector<D2bRevocationRecord> Vault::list_d2b_peer_revocations() {
    std::lock_guard lock(db_->mutex);
    Query q(db_->active.get(), "SELECT device_id,rev_blob FROM d2b_peer_revocations");
    std::vector<D2bRevocationRecord> out;
    while (q.row()) {
        D2bRevocationRecord r{};
        auto did = q.bytes(0);
        auto rb = q.bytes(1);
        need(did.size() == 32, "corrupt d2b_peer_revocations row");
        std::copy_n(did.begin(), 32, r.device_id.begin());
        r.rev_blob.assign(rb.begin(), rb.end());
        out.push_back(std::move(r));
    }
    return out;
}

}  // namespace sealed::storage
