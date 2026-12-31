// Synthetic test process only; no commands accept real identities or secrets.
#include "sealed/vault.hpp"
#include <algorithm>
#include <chrono>
#include <iostream>
#include <sqlite3.h>

namespace {
using namespace sealed::storage;
using namespace sealed::crypto;
namespace fs=std::filesystem;
View bytes(std::string_view s) { return {reinterpret_cast<const Byte*>(s.data()),s.size()}; }
const View state_marker=bytes("synthetic-vault-state-never-on-disk-in-clear");
const View wire=bytes("synthetic-exact-wire-image-test-only-00000001");
const View record=bytes("synthetic-local-history-never-on-disk-in-clear");
const Id op{1}, stream{2}, incoming{3}, sender{4}, other{5};
void check(bool b) { if (!b) throw std::runtime_error("fixture mismatch"); }
// Used only to independently inspect synthetic snapshots/schema migrations.
struct Inspector {
    sqlite3* db{};
    Inspector(const fs::path& path,int key) {
        check(sqlite3_open_v2(path.c_str(),&db,SQLITE_OPEN_READWRITE|SQLITE_OPEN_NOFOLLOW,nullptr)==SQLITE_OK);
        std::string hex="x'";
        for(int i=0;i<32;++i) hex+=key==3?"03":key==2?"02":"01";
        hex+="'";
        check(sqlite3_key(db,hex.data(),static_cast<int>(hex.size()))==SQLITE_OK);
    }
    ~Inspector(){sqlite3_close(db);}
    int number(const char* sql) {
        sqlite3_stmt* q{}; check(sqlite3_prepare_v2(db,sql,-1,&q,nullptr)==SQLITE_OK);
        const auto rc=sqlite3_step(q); auto n=sqlite3_column_int(q,0); sqlite3_finalize(q);
        check(rc==SQLITE_ROW); return n;
    }
};
int run(std::string_view action,const fs::path& dir) {
    Bytes a(32,1),h(32,2),b(32,3);
    if(action=="init"){ Vault::create(dir,a,h); return 0; }
    if(action=="same-key"){ Vault::create(dir,a,a); return 0; }
    if(action=="wrong-key") { Vault::reopen(dir,b,h); return 0; }
    if(action=="v11-without-queue-index") {
        Inspector active(dir/"active.db",1);
        check(active.number("PRAGMA user_version")==12);
        check(sqlite3_exec(active.db,"BEGIN; DROP INDEX d2b_queued; DROP TABLE d2b_drains; PRAGMA user_version=11; COMMIT;",nullptr,nullptr,nullptr)==SQLITE_OK);
        return 0;
    }
    if(action=="v1-fixture" || action=="future-fixture") {
        Inspector i(dir/"active.db",1);
        check(sqlite3_exec(i.db,action=="future-fixture"?"PRAGMA user_version=999":
              "BEGIN; DROP TABLE d2b_drains; DROP TABLE d2b_inbox_gaps; DROP TABLE d2b_inbox; DROP TABLE d2b_dispatch; DROP INDEX handoffs; DROP TABLE delivered; PRAGMA user_version=1; COMMIT;",nullptr,nullptr,nullptr)==SQLITE_OK);
        return 0;
    }
    if(action=="v7-fixture") {
        Inspector i(dir/"active.db",1);
        check(i.number("SELECT count(*) FROM contacts WHERE trust=1")==1);
        check(sqlite3_exec(i.db,"BEGIN; DROP TABLE d2b_drains; DROP TABLE d2b_inbox_gaps; DROP TABLE d2b_inbox; DROP TABLE d2b_dispatch; DROP TABLE d2b_peer_conflicts; PRAGMA user_version=7; COMMIT;",
                           nullptr,nullptr,nullptr)==SQLITE_OK);
        return 0;
    }
    if(action=="v8-fixture") {
        Inspector active(dir/"active.db",1), history(dir/"history.db",2);
        check(sqlite3_exec(history.db,"BEGIN; DROP TABLE history_import_receipts; PRAGMA user_version=8; COMMIT;",
                           nullptr,nullptr,nullptr)==SQLITE_OK);
        check(sqlite3_exec(active.db,"DROP TABLE d2b_drains; DROP TABLE d2b_inbox_gaps; DROP TABLE d2b_inbox; DROP TABLE d2b_dispatch; PRAGMA user_version=8",nullptr,nullptr,nullptr)==SQLITE_OK);
        return 0;
    }
    if(action=="v9-fixture" || action=="check-v9") {
        Inspector active(dir/"active.db",1), history(dir/"history.db",2);
        if(action=="v9-fixture") {
            check(sqlite3_exec(active.db,"DROP TABLE d2b_drains; DROP TABLE d2b_inbox_gaps; DROP TABLE d2b_inbox; DROP TABLE d2b_dispatch; PRAGMA user_version=9",nullptr,nullptr,nullptr)==SQLITE_OK);
            check(sqlite3_exec(history.db,"PRAGMA user_version=9",nullptr,nullptr,nullptr)==SQLITE_OK);
        }
        check(active.number("PRAGMA user_version")==9 && history.number("PRAGMA user_version")==9);
        check(active.number("SELECT count(*) FROM sqlite_schema WHERE name='d2b_dispatch'")==0);
        check(active.number("SELECT count(*) FROM d2b_messages WHERE status=0")==1);
        return 0;
    }
    if(action=="v10-fixture" || action=="check-v10") {
        Inspector active(dir/"active.db",1), history(dir/"history.db",2);
        if(action=="v10-fixture") {
            check(sqlite3_exec(active.db,"DROP TABLE d2b_drains; DROP TABLE d2b_inbox_gaps; DROP TABLE d2b_inbox; PRAGMA user_version=10",
                               nullptr,nullptr,nullptr)==SQLITE_OK);
            check(sqlite3_exec(history.db,"PRAGMA user_version=10",nullptr,nullptr,nullptr)==SQLITE_OK);
        }
        check(active.number("PRAGMA user_version")==10 && history.number("PRAGMA user_version")==10);
        check(active.number("SELECT count(*) FROM sqlite_schema WHERE name='d2b_inbox'")==0);
        check(active.number("SELECT count(*) FROM d2b_dispatch WHERE state=0")==1);
        return 0;
    }
    if(action=="future-backup" || action=="invalid-history") {
        Inspector backup(dir/"snapshot"/"history-backup.db",3);
        check(sqlite3_exec(backup.db,action=="future-backup"?"PRAGMA user_version=999":
                           "UPDATE history SET wire_hash=zeroblob(47)",nullptr,nullptr,nullptr)==SQLITE_OK);
        return 0;
    }
    if(action=="damage-import-count") {
        Inspector active(dir/"active.db",1);
        check(sqlite3_exec(active.db,"UPDATE import_journal SET imported_rows=2",
                           nullptr,nullptr,nullptr)==SQLITE_OK && sqlite3_changes(active.db)==1);
        return 0;
    }
    if(action=="seed-many-history") {
        Inspector history(dir/"history.db",2);
        check(sqlite3_exec(history.db,
            "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<252)"
            " INSERT INTO history(op,stream,wire_hash,payload)"
            " SELECT CAST(printf('%016d',i) AS BLOB),zeroblob(16),zeroblob(48),"
            " CAST(printf('record-%d',i) AS BLOB) FROM n",nullptr,nullptr,nullptr)==SQLITE_OK &&
            sqlite3_changes(history.db)==252);
        return 0;
    }
    if(action=="check-no-receipt") {
        Inspector history(dir/"history.db",2);
        check(history.number("SELECT count(*) FROM history_import_receipts")==0);
        return 0;
    }
    if(action=="damage-receipt" || action=="damage-receipt-count" || action=="change-history" ||
       action=="remove-history") {
        Inspector history(dir/"history.db",2);
        const char* sql = action=="damage-receipt" ? "UPDATE history_import_receipts SET source_sha256=zeroblob(32)" :
                          action=="damage-receipt-count" ? "UPDATE history_import_receipts SET imported_rows=0" :
                          action=="remove-history" ? "DELETE FROM history" :
                          "UPDATE history SET payload=zeroblob(length(payload)) WHERE op=(SELECT max(op) FROM history)";
        check(sqlite3_exec(history.db,sql,
                           nullptr,nullptr,nullptr)==SQLITE_OK && sqlite3_changes(history.db)==1);
        return 0;
    }
    if(action=="check-backup"){
        Inspector i(dir/"history-backup.db",3);
        check(i.number("PRAGMA application_id")==0x53564231 && i.number("SELECT version FROM snapshot_complete")==1);
        check(i.number("SELECT count(*) FROM history WHERE payload=CAST('synthetic-local-history-never-on-disk-in-clear' AS BLOB)")==1);
        check(i.number("SELECT count(*) FROM sqlite_schema WHERE name IN ('received','streams','outbox','delivered','history_import_receipts','d2b_messages','d2b_sessions','d2b_drains','d2b_dispatch','d2b_inbox','d2b_inbox_gaps','import_journal')")==0);
        return 0;
    }
    const bool slot_test=action=="claim-a" || action=="claim-b";
    const Limits limits=action=="byte-limit"?Limits{2,8}:action=="bench"?Limits{2048,8*1024*1024}:
        Limits{slot_test?4u:1u,1024*1024};
    auto v=Vault::reopen(dir,a,h,limits);
    if(action=="send" || action=="byte-limit") v.enqueue(op,stream,0,state_marker,wire);
    else if(action=="other-send") v.enqueue(other,stream,1,state_marker,wire);
    else if(action=="reuse") v.enqueue(op,stream,1,state_marker,wire);
    else if(action=="stale") v.enqueue(other,stream,0,state_marker,wire);
    else if(action=="confirm") v.confirm_delivered(op);
    else if(action=="receive") v.stage_verified(incoming,sender,0,state_marker,wire,record);
    // Both attempts start from revision zero of the SAME synthetic slot.
    // This checks a storage prerequisite, not verification of an AKE/prekey.
    else if(slot_test) v.stage_verified(action=="claim-a"?incoming:other,sender,0,state_marker,
                                        action=="claim-a"?wire:record,record);
    else if(action=="collision") v.stage_verified(incoming,sender,1,state_marker,record,record);
    else if(action=="finish") v.complete_received(incoming);
    else if(action=="backup") v.backup_history(dir/"snapshot",b);
    else if(action=="peer-pin" || action=="peer-conflict") {
        D2bPeerRootRecord pin{};
        pin.peer_device_id.fill(0x77);
        pin.account_id.fill(0x11);
        pin.root_vk.assign(1952, action=="peer-pin" ? 0x11 : 0x22);
        v.pin_d2b_peer_root(pin, "pinned peer");
    }
    else if(action=="peer-verify" || action=="peer-reverify" || action=="peer-status") {
        std::array<Byte,32> peer{};
        peer.fill(0x77);
        if(action=="peer-status") {
            auto pin=v.d2b_peer_root(peer);
            if(pin) check(pin->root_vk==Bytes(1952,0x11));
            const auto contacts=v.contacts();
            std::cout << bool(pin) << ',' << contacts.size() << ','
                      << (contacts.empty() ? 0 : int(contacts[0].trust)) << ','
                      << v.peer_key_changed(peer) << ',' << v.list_d2b_sessions().size() << '\n';
        } else {
            v.confirm_d2b_peer_root(peer, action=="peer-reverify");
        }
    }
    else if(action=="peer-send") {
        D2bSessionRecord session{};
        session.peer_device_id.fill(0x77);
        session.session_id.fill(0x55);
        session.state_blob=Secret(32);
        session.revision=1;
        D2bMessageRecord message{};
        message.peer_device_id=session.peer_device_id;
        message.body=Secret(32);
        message.wire_blob.assign(32,0x22);
        message.recover_to_outbox=true;
        v.store_d2b_session_atomic(session, &message);
    }
    else if(action=="global-drain-cap") {
        const auto now=std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        for (int i=1;i<=65;++i) {
            D2bSessionRecord live{}, retiring{};
            live.peer_device_id.fill(static_cast<Byte>(i));
            live.session_id.fill(static_cast<Byte>(i));
            live.revision=1; live.state_blob=Secret(32);
            retiring.peer_device_id=live.peer_device_id;
            retiring.session_id.fill(static_cast<Byte>(i+100));
            retiring.draining=true; retiring.state_blob=Secret(32);
            D2bMessageRecord setup{};
            setup.peer_device_id=live.peer_device_id; setup.msg_id.fill(static_cast<Byte>(i));
            setup.direction=1; setup.status=2; setup.timestamp_s=now; setup.body=Secret(8);
            bool full=false;
            try {
                v.store_d2b_session_atomic(live,&setup,wire,std::nullopt,
                    i==1 ? std::nullopt : std::optional<View>{wire},&retiring,true);
            } catch (const std::runtime_error& e) {
                if (std::string_view(e.what())!="retired receive cache full") throw;
                full=true;
            }
            check(full==(i==65));
            check(v.load_d2b_session(live.peer_device_id).has_value()==!full);
            check(v.load_d2b_session_by_id(retiring.session_id,now).has_value()==!full);
        }
        check(v.list_d2b_sessions().size()==64);
    }
    else if(action.starts_with("drain-")) {
        const auto now=std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        Vault::DispatchPeer peer{}, sid{}, winner{};
        peer.fill(0x77); sid.fill(0x55); winner.fill(0x44);
        auto current=v.load_d2b_session(peer);
        check(current.has_value());
        auto old=v.load_d2b_session_by_id(sid,now);
        D2bMessageRecord m{};
        m.peer_device_id=peer; m.direction=1; m.status=2;
        m.msg_id.fill(0x47); m.body=Secret(16); m.timestamp_s=now;
        if(action=="drain-setup") {
            check(!v.load_d2b_prekeys() && old && !old->draining && current->revision==1);
            old->draining=true;
            current->session_id=winner;
            ++current->revision;
            v.store_d2b_session_atomic(*current,&m,wire,std::nullopt,std::nullopt,&*old);
        } else if(action=="drain-deliver") {
            check(current->session_id==winner && old && old->draining && old->revision==1);
            check(!v.mark_d2b_message_acked(peer,sid,0,0));
            bool stale=false;
            try { (void)v.mark_d2b_message_acked(peer,sid,0,0,InboxSlot{peer,0,0}); }
            catch(const std::runtime_error&) { stale=true; }
            check(stale && v.pending_handoffs(peer).size()==1);
            check(!v.inbox_progress(peer) && v.list_d2b_messages(peer).size()==2);
            m.msg_id.fill(0x48); m.pending_receipt=Bytes(103,0x48);
            ++old->revision;
            v.store_d2b_session_atomic(*old,&m,std::nullopt,InboxSlot{peer,0,0});
        } else if(action=="drain-ack") {
            check(old && old->draining && old->revision==2 && current->revision==2);
            check(v.inbox_progress(peer)->next==1 && v.list_d2b_messages(peer).size()==3 &&
                  v.pending_handoffs(peer).size()==2);
            check(v.mark_d2b_message_acked(peer,sid,0,0,InboxSlot{peer,1,1},old->revision,now));
        } else if(action=="drain-revoke") {
            check(old && old->revision==3 && v.inbox_progress(peer)->next==2 &&
                  v.pending_handoffs(peer).size()==1);
            v.store_d2b_peer_revocation({peer,Bytes(32,0x66)});
        } else if(action=="drain-gone") {
            check(!old && current->session_id==winner && current->revision==2);
        } else if(action=="drain-backward") {
            check(old && !v.load_d2b_session_by_id(sid,now-1));
        } else if(action=="drain-bound") {
            check(old && old->revision==1);
            for(int i=1;i<=32;++i) {
                old->revision=i+1;
                m.msg_id.fill(static_cast<Byte>(i));
                v.store_d2b_session_atomic(*old,&m);
            }
            check(!v.load_d2b_session_by_id(sid,now));
        } else check(false);
    }
    else if(action.starts_with("inbox-")) {
        Vault::DispatchPeer peer{}, sid{};
        peer.fill(0x77);
        sid.fill(0x55);
        const auto progress=v.inbox_progress(peer);
        if(action=="inbox-empty") {
            check(!progress && v.pending_handoffs(peer).size()==1);
        } else if(action=="inbox-ack") {
            check(v.mark_d2b_message_acked(peer,sid,0,0,InboxSlot{peer,248,251}));
        } else if(action=="inbox-check") {
            check(progress && progress->next==252 && progress->gaps==std::vector<std::uint64_t>{248,249,250});
            check(v.pending_handoffs(peer).empty() && v.list_d2b_messages(peer).front().status==1);
            const Bytes original(32,0x22);
            check(!v.retire_outbox(peer,original,false));
            check(!v.retire_outbox(peer,original,true));
            const auto recent=v.list_d2b_messages(peer,1,Vault::MessageWindow::recent_conversation);
            check(recent.size()==1 && recent.front().dispatch.state==MessageDispatch::State::retired);
            bool conflict=false;
            try { v.retire_outbox({},original,true); } catch (const std::runtime_error&) { conflict=true; }
            check(conflict);
        } else if(action=="inbox-repeat") {
            (void)v.mark_d2b_message_acked(peer,sid,0,0,InboxSlot{peer,252,252});
        } else if(action=="inbox-oversize") {
            (void)v.mark_d2b_message_acked(peer,sid,0,0,InboxSlot{peer,0,65});
        } else if(action=="inbox-older") {
            auto session=v.load_d2b_session(peer);
            check(session.has_value());
            ++session->revision;
            D2bMessageRecord message{};
            message.peer_device_id=peer;
            message.msg_id.fill(0x45);
            message.direction=1;
            message.status=2;
            message.body=Secret(12);
            message.pending_receipt=Bytes(103,0x45);
            v.store_d2b_session_atomic(*session,&message,std::nullopt,InboxSlot{peer,252,249});
        } else if(action=="inbox-final") {
            const auto recent=v.list_d2b_messages(peer,1,Vault::MessageWindow::recent_conversation);
            check(recent.size()==1 && recent[0].direction==1 &&
                  recent[0].dispatch.state==MessageDispatch::State::unknown);
            check(progress && progress->next==252 && progress->gaps==std::vector<std::uint64_t>{248,250});
            check(v.pending_handoffs(peer).size()==1 && v.list_d2b_messages(peer).size()==2);
            check(v.load_d2b_session(peer)->revision==2);
        } else if(action=="inbox-stale") {
            auto session=v.load_d2b_session(peer);
            v.store_d2b_session_atomic(*session,nullptr);
        } else if(action=="inbox-prekeys") {
            v.store_d2b_prekeys(wire);
            v.store_d2b_prekeys(record,wire);
            bool refused=false;
            try { v.store_d2b_prekeys(state_marker,wire); } catch (const std::runtime_error&) { refused=true; }
            check(refused && ct_equal(v.load_d2b_prekeys()->view(),record));
        } else check(false);
    }
    else if(action.starts_with("dispatch-")) {
        std::array<Byte,32> peer{};
        peer.fill(0x77);
        const Bytes original(32,0x22);
        const auto history=v.list_d2b_messages(peer);
        if(action=="dispatch-empty") {
            check(history.empty() && v.pending_handoffs(peer).empty() && v.list_d2b_sessions().empty());
            return 0;
        }
        check(history.size()==1 && history.front().wire_blob==original);
        const auto recent=v.list_d2b_messages(peer,1,Vault::MessageWindow::recent_conversation);
        check(recent.size()==1 && recent[0].wire_blob.empty());
        const auto dispatch=recent[0].dispatch;
        if(action=="dispatch-legacy") {
            check(dispatch.state==MessageDispatch::State::unknown);
            Inspector active(dir/"active.db",1), archive(dir/"history.db",2);
            check(active.number("PRAGMA user_version")==12 && archive.number("PRAGMA user_version")==12);
            check(!v.pending_handoff_id(peer,original) && v.pending_handoffs(peer).empty());
            check(v.outbox_state(peer,0,original)==OutboxState::held);
        } else if(action=="dispatch-bind") {
            check(dispatch.state==MessageDispatch::State::pending);
            check(!v.mark_d2b_message_acked(peer,{},0,0));
            check(v.pending_handoffs(peer).size()==1 && v.pending_handoff_id(peer,original)==history[0].msg_id);
            v.bind_outbox(peer,17,original,false);
        } else if(action=="dispatch-cancel") {
            check(dispatch.state==MessageDispatch::State::bound && dispatch.seq==17);
            check(v.outbox_state(peer,17,original)==OutboxState::queued);
            v.require_outbox_files({{peer,17,original}});
            bool refused=false;
            try { v.require_outbox_files({}); } catch (const std::runtime_error&) { refused=true; }
            check(refused);
            v.retire_outbox(peer,original,true);
        } else if(action=="dispatch-cancelled") {
            check(dispatch.state==MessageDispatch::State::cancelled);
            check(!v.retire_outbox(peer,original,true));
            bool refused=false;
            try { v.retire_outbox(peer,original,false); } catch (const std::runtime_error&) { refused=true; }
            check(refused);
            v.require_outbox_files({});
            check(v.outbox_state(peer,17,original)==OutboxState::retired &&
                  v.outbox_state(peer,18,original)==OutboxState::retired);
            check(v.next_outbox_seq(peer)==18);
            check(!v.pending_handoff_id(peer,original) && v.pending_handoffs(peer).empty());
        } else check(false);
    }
    else if(action=="seed-contact") {
        ContactRecord c{}; c.peer.fill(0x77); c.label="trusted-bob"; c.trust=1;
        v.upsert_contact(c);
    }
    else if(action=="import-fresh" || action=="import-report") {
        std::array<Byte,16> iid{}; iid.fill(0x91);
        std::array<Byte,32> dig{}; dig.fill(0x92);
        if(action=="import-report") {
            const auto result=v.import_history_report(dir/"snapshot",b,iid,dig);
            std::cout << result.rows_added << ',' << result.already_complete << '\n';
        } else v.import_history_with_fresh_trust(dir/"snapshot",b,iid,dig);
    }
    else if(action=="import-count") {
        const auto entries=v.import_provenance();
        check(entries.size()==1 && entries.front().complete);
        std::cout << entries.front().imported_rows << '\n';
    }
    else if(action=="import-status") {
        auto cs=v.contacts();
        int trusted=0;
        for(const auto& c : cs) if(c.trust!=0) ++trusted;
        std::cout << cs.size() << ',' << trusted << ',' << v.has_incomplete_import() << ','
                  << v.import_provenance().size() << ',' << bool(v.history(incoming)) << '\n';
    }
    else if(action=="seed-identity") {
        AccountMeta m{}; m.account_id.fill(0xa1); m.device_id.fill(0xd1); m.label="root";
        v.init_account_meta(m);
        Bytes rseed(32,0x11), rvk(1952,0x22), dseed(32,0x33), dvk(1952,0x44), sig(3309,0x55);
        v.store_identity_keys(rseed, rvk, dseed, dvk);
        DeviceRecord d{}; d.device_id=m.device_id; d.verify_key=dvk; d.label="root";
        d.role=0; d.status=0; d.issued_at_s=100; d.revoked_at_s=0; d.cert_sig=sig;
        v.upsert_device(d);
    }
    else if(action=="approve-a" || action=="approve-b" || action=="approve-c") {
        const Byte tag = action=="approve-a" ? 0xaa : (action=="approve-b" ? 0xbb : 0xcc);
        LinkRequestApproval req{};
        req.request_id.fill(tag); req.device_id.fill(tag); req.device_vk.assign(1952, tag);
        req.label = std::string(action); req.purpose = 1; req.issued_at_s = 200; req.expires_at_s = 800;
        req.credential_blob.assign(64, tag);
        DeviceRecord d{}; d.device_id=req.device_id; d.verify_key=req.device_vk; d.label=req.label;
        d.role=1; d.status=0; d.issued_at_s=200; d.revoked_at_s=0; d.cert_sig.assign(3309, tag);
        DeviceCredentialRecord c{}; c.device_id=req.device_id; c.purpose=1; c.expires_at_s=800;
        c.credential_blob=req.credential_blob;
        // Admission cap = 2 (1 existing root + at most 1 linked device).
        (void)v.approve_link_request_atomic(req, d, c, 2);
    }
    else if(action=="seed-pending-link") {
        PendingLinkRecord p{}; p.request_id.fill(0xe1); p.device_id.fill(0xe2);
        std::fill(p.device_seed.writable().begin(), p.device_seed.writable().end(), 0xe3);
        p.device_vk.assign(1952, 0xe4); p.label="pending-tab"; p.created_at_s=100; p.expires_at_s=700;
        v.store_pending_link(p);
    }
    else if(action=="finalize-link") {
        AccountMeta m{}; m.account_id.fill(0xa1); m.device_id.fill(0xe2); m.label="pending-tab";
        Bytes rvk(1952, 0x22), dvk(1952, 0xe4), sig(3309, 0x66);
        DeviceRecord d{}; d.device_id=m.device_id; d.verify_key=dvk; d.label=m.label;
        d.role=1; d.status=0; d.issued_at_s=200; d.revoked_at_s=0; d.cert_sig=sig;
        DeviceCredentialRecord c{}; c.device_id=m.device_id; c.purpose=1; c.expires_at_s=900;
        c.credential_blob.assign(64, 0x77);
        LinkProvenanceRecord prov{}; prov.issuer_device_id.fill(0xd1); prov.offer_id.fill(0xe1);
        prov.issued_at_s=200; prov.expires_at_s=900;
        v.finalize_pending_device_link_atomic(m, rvk, d, c, prov);
    }
    else if(action=="rotate-dev") {
        std::array<Byte,32> old_id{}; old_id.fill(0xd1);
        std::array<Byte,32> new_id{}; new_id.fill(0xd2);
        Bytes rseed(32,0x11), rvk(1952,0x22), nseed(32,0x88), nvk(1952,0x89), sig(3309,0x8a);
        DeviceRecord nd{}; nd.device_id=new_id; nd.verify_key=nvk; nd.label="root";
        nd.role=0; nd.status=0; nd.issued_at_s=300; nd.revoked_at_s=0; nd.cert_sig=sig;
        DeviceCredentialRecord nc{}; nc.device_id=new_id; nc.prev_device_id=old_id; nc.purpose=2;
        nc.expires_at_s=900; nc.credential_blob.assign(64, 0x8b);
        v.atomic_rotate_device(old_id, nd, nc, rseed, rvk, nseed, 300, false);
    }
    else if(action=="identity-status") {
        auto m = v.account_meta();
        auto devs = v.devices();
        int active=0, revoked=0;
        for(const auto& d : devs) { if(d.status==0) ++active; else ++revoked; }
        std::cout << bool(m) << ',' << (m ? int(m->device_id[0]) : 0) << ','
                  << bool(v.pending_link()) << ',' << active << ',' << revoked << ','
                  << bool(v.pending_outgoing()) << '\n';
    }
    else if(action=="status"){
        auto out=v.queued(op); auto send=v.state(stream),recv=v.state(sender); auto hist=v.history(incoming);
        if(out) check(std::ranges::equal(*out,wire));
        if(send) check(std::ranges::equal(send->record.view(),state_marker));
        if(recv) check(std::ranges::equal(recv->record.view(),state_marker));
        if(hist) check(std::ranges::equal(hist->view(),record));
        std::cout << (send?send->revision:0) << ',' << (recv?recv->revision:0) << ',' << bool(out) << ','
                  << (v.pending_outgoing()==op) << ',' << (v.pending_received()==incoming) << ',' << bool(hist) << '\n';
    } else if(action=="bench-peer"){
        // Synthetic storage paths only. No passphrase, key derivation or network work is timed.
        D2bPeerRootRecord pin{};
        pin.root_vk.assign(1952,0x11);
        pin.account_id.fill(0x11);
        std::cout << "sample,pin_ns,refresh_ns,conflict_ns,confirm_ns\n";
        auto elapsed=[](auto fn) {
            const auto start=std::chrono::steady_clock::now();
            fn();
            return std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now()-start).count();
        };
        for(int n=0;n<110;++n) {
            pin.peer_device_id[0]=static_cast<Byte>(n);
            auto observe=[&]{v.pin_d2b_peer_root(pin,"test");};
            const auto first=elapsed(observe);
            const auto refresh=elapsed(observe);
            pin.root_vk[0]=0x22;
            const auto conflict=elapsed([&]{
                try { observe(); } catch(const std::runtime_error&) { return; }
                throw std::runtime_error("conflicting observation accepted");
            });
            check(v.peer_key_changed(pin.peer_device_id));
            pin.root_vk[0]=0x11;
            const auto confirm=elapsed([&]{v.confirm_d2b_peer_root(pin.peer_device_id,true);});
            const auto saved=v.d2b_peer_root(pin.peer_device_id);
            check(!v.peer_key_changed(pin.peer_device_id) && saved && saved->root_vk==pin.root_vk);
            if(n>=10) std::cout << n-9 << ',' << first << ',' << refresh << ',' << conflict
                                << ',' << confirm << '\n';
        }
    } else if(action=="bench"){
        // Warm incremental writer with a growing 2 KiB synthetic outbox.
        // No service traffic or crypto cost is included.
        Bytes stub(2048,'x');
        auto sample=[&](int i) {
            Id current{}; current[0]=i&255; current[1]=(i>>8)&255;
            v.enqueue(current,sender,i,state_marker,stub);
        };
        for(int i=0;i<1100;++i){
            auto t=std::chrono::steady_clock::now(); sample(i);
            auto ns=std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now()-t).count();
            if(i>=1000) std::cout<<i<<','<<ns<<'\n';
        }
    } else return 2;
    return 0;
}
}
int main(int argc,char** argv){
    if(argc!=3) return 2;
    try { return run(argv[1],argv[2]); }
    catch(const std::exception& e){ std::cerr<<e.what()<<'\n'; return 1; }
}
