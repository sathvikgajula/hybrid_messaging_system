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
        for(int i=0;i<32;++i) hex+=key==3?"03":"01";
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
    if(action=="v1-fixture" || action=="future-fixture") {
        Inspector i(dir/"active.db",1);
        check(sqlite3_exec(i.db,action=="future-fixture"?"PRAGMA user_version=999":
              "BEGIN; DROP INDEX handoffs; DROP TABLE delivered; PRAGMA user_version=1; COMMIT;",nullptr,nullptr,nullptr)==SQLITE_OK);
        return 0;
    }
    if(action=="check-backup"){
        Inspector i(dir/"history-backup.db",3);
        check(i.number("PRAGMA application_id")==0x53564231 && i.number("SELECT version FROM snapshot_complete")==1);
        check(i.number("SELECT count(*) FROM history WHERE payload=CAST('synthetic-local-history-never-on-disk-in-clear' AS BLOB)")==1);
        check(i.number("SELECT count(*) FROM sqlite_schema WHERE name IN ('received','streams','outbox','delivered')")==0);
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
    else if(action=="seed-contact") {
        ContactRecord c{}; c.peer.fill(0x77); c.label="trusted-bob"; c.trust=1;
        v.upsert_contact(c);
    }
    else if(action=="import-fresh") {
        std::array<Byte,16> iid{}; iid.fill(0x91);
        std::array<Byte,32> dig{}; dig.fill(0x92);
        v.import_history_with_fresh_trust(dir/"snapshot",b,iid,dig);
    }
    else if(action=="import-status") {
        auto cs=v.contacts();
        int trusted=0;
        for(const auto& c : cs) if(c.trust!=0) ++trusted;
        std::cout << cs.size() << ',' << trusted << ',' << v.has_incomplete_import() << ','
                  << v.import_provenance().size() << ',' << bool(v.history(incoming)) << '\n';
    }
    else if(action=="status"){
        auto out=v.queued(op); auto send=v.state(stream),recv=v.state(sender); auto hist=v.history(incoming);
        if(out) check(std::ranges::equal(*out,wire));
        if(send) check(std::ranges::equal(send->record.view(),state_marker));
        if(recv) check(std::ranges::equal(recv->record.view(),state_marker));
        if(hist) check(std::ranges::equal(hist->view(),record));
        std::cout << (send?send->revision:0) << ',' << (recv?recv->revision:0) << ',' << bool(out) << ','
                  << (v.pending_outgoing()==op) << ',' << (v.pending_received()==incoming) << ',' << bool(hist) << '\n';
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
