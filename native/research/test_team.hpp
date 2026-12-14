#pragma once
#include "committee.hpp"
using namespace sealed::research;
namespace {
template<class Fn> void rejects(Fn f) {
  try { f(); } catch (const std::exception&) { return; }
  throw std::runtime_error("expected rejection");
}
struct Team {
  std::vector<Key> keys;
  std::vector<Enrollment> receipts;
  Digest ceremony;
  Team(Key& owner,Index n,Byte tag):ceremony{tag} {
    for (Index i=0;i<n;++i) {
      keys.push_back(Key::generate());
      receipts.push_back(pair(owner,keys.back(),ceremony));
    }
  }
  Key& key(Index i) { return keys.at(i-1); }
  Roster roster(const Key& owner) { return {owner.export_public(),ceremony,receipts}; }
};
}
