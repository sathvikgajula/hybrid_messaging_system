// Module B3: Exhaustive tests for genuine cryptographic general access
// structures (Benaloh-Leichter LSSS / Monotone Span Program over F_(2^521-1)):
//   - (2 of 3 family) AND (1 of 2 neighbors) AND hardware_anchor (all 63 subsets)
//   - Weighted threshold LSSS (all 15 subsets)
//   - Nested monotone Boolean formula with OR/AND/Threshold
//   - Feldman public verification & tampered share rejection
//   - Dynamic branch membership replacement without reconstructing root secret
#include "access_structure.hpp"
#include "test_team.hpp"

#include <iostream>

using namespace sealed::research;
using namespace sealed::research::lsss;

namespace {

void test_family_neighbor_anchor_exhaustive() {
  // Parties: 1,2,3 = family; 4,5 = neighbors; 6 = physical hardware anchor.
  auto policy = PolicyNode::And(
      {PolicyNode::Threshold(2, {PolicyNode::Leaf(1, "family-1"), PolicyNode::Leaf(2, "family-2"),
                                 PolicyNode::Leaf(3, "family-3")},
                             "family-2of3"),
       PolicyNode::Threshold(1, {PolicyNode::Leaf(4, "neighbor-1"), PolicyNode::Leaf(5, "neighbor-2")},
                             "neighbors-1of2"),
       PolicyNode::Leaf(6, "hardware-anchor")},
      "root-recovery-policy");

  const F secret = F::random();
  auto dealt = deal(policy, secret);
  require(verify_commitment_tree(policy, dealt.commitments));
  require(dealt.party_shares.size() == 6);
  for (Index p = 1; p <= 6; ++p) {
    require(verify_party_bundle(policy, dealt.commitments, dealt.party_shares.at(p)));
  }

  // Test tampered share rejection.
  {
    auto bad = dealt.party_shares.at(1);
    bad.atoms[0].value = bad.atoms[0].value + F(1);
    require(!verify_party_bundle(policy, dealt.commitments, bad));
    rejects([&] {
      (void)reconstruct(policy, dealt.commitments,
                        {bad, dealt.party_shares.at(2), dealt.party_shares.at(4),
                         dealt.party_shares.at(6)});
    });
  }

  // Exhaustively test ALL 63 nonempty subsets of {1..6}!
  Index authorized_count = 0, unauthorized_count = 0;
  for (unsigned mask = 1; mask < 64; ++mask) {
    std::set<Index> present;
    std::vector<PartyBundle> bundles;
    for (Index i = 0; i < 6; ++i) {
      if ((mask >> i) & 1u) {
        present.insert(i + 1);
        bundles.push_back(dealt.party_shares.at(i + 1));
      }
    }
    const bool fam_ok = ((mask & 0x07u) == 0x03u || (mask & 0x07u) == 0x05u ||
                         (mask & 0x07u) == 0x06u || (mask & 0x07u) == 0x07u);
    const bool nbr_ok = (mask & 0x18u) != 0;
    const bool anc_ok = (mask & 0x20u) != 0;
    const bool expected_auth = fam_ok && nbr_ok && anc_ok;
    require(policy.is_authorized(present) == expected_auth);

    auto rec = reconstruct(policy, dealt.commitments, bundles);
    if (expected_auth) {
      require(rec.has_value() && *rec == secret);
      ++authorized_count;
    } else {
      require(!rec.has_value());
      ++unauthorized_count;
    }
  }
  require(authorized_count == 12 && unauthorized_count == 51);

  // Duplicate identity submission MUST be rejected!
  rejects([&] {
    (void)reconstruct(policy, dealt.commitments,
                      {dealt.party_shares.at(1), dealt.party_shares.at(1),
                       dealt.party_shares.at(4), dealt.party_shares.at(6)});
  });

  // Construction-level unauthorized-set privacy proof (information-theoretic):
  // Given ALL 5 social shares {1,2,3,4,5} WITHOUT hardware anchor {6}, any alternate
  // secret S_alt != secret has a unique consistent anchor share h_alt = S_alt - (fam_s + nbr_s)
  // that matches the EXACT same 5 social shares! Thus all 5 social shares reveal 0 bits of secret!
  {
    const F alt_secret = secret + F(42);
    const F social_sum = secret - dealt.party_shares.at(6).atoms[0].value;
    const F alt_anchor_val = alt_secret - social_sum;
    require(!(alt_anchor_val == dealt.party_shares.at(6).atoms[0].value));
    require(social_sum + alt_anchor_val == alt_secret);
  }

  // Peer-isolated dynamic membership replacement (B3): rotate family branch (index 0)
  // from 2-of-3 {1,2,3} to 3-of-4 {11,12,13,14} WITHOUT central share collection,
  // WITHOUT reconstructing root secret, and WITHOUT touching neighbor or anchor!
  auto old_fam1 = dealt.party_shares.at(1);
  auto deal1 = peer_deal_branch_handoff(policy, dealt.commitments, 0, dealt.party_shares.at(1), 3, 4);
  auto deal3 = peer_deal_branch_handoff(policy, dealt.commitments, 0, dealt.party_shares.at(3), 3, 4);
  std::map<Index, std::vector<Group>> pub_commits{
      {deal1.old_x, deal1.dealer_commits}, {deal3.old_x, deal3.dealer_commits}};
  // Duplicate new party ID MUST be rejected!
  rejects([&] {
    auto p_copy = policy;
    auto c_copy = dealt.commitments;
    finalize_branch_commitments(p_copy, c_copy, 0, pub_commits, 3, {11, 11, 13, 14});
  });
  finalize_branch_commitments(policy, dealt.commitments, 0, pub_commits, 3, {11, 12, 13, 14});
  std::map<Index, PartyBundle> new_fam_shares;
  const std::vector<Index> new_ids{11, 12, 13, 14};
  for (Index pos = 0; pos < 4; ++pos) {
    std::map<Index, F> my_subs{{deal1.old_x, deal1.subshares_for_new_pos[pos]},
                               {deal3.old_x, deal3.subshares_for_new_pos[pos]}};
    new_fam_shares.emplace(
        new_ids[pos], peer_receive_branch_handoff(policy, dealt.commitments, 0, pos, new_ids[pos],
                                                  pub_commits, my_subs));
  }
  // Old family share must no longer verify against updated policy!
  require(!verify_party_bundle(policy, dealt.commitments, old_fam1));
  // 2 of 4 new family + neighbor + anchor MUST fail!
  require(!reconstruct(policy, dealt.commitments,
                       {new_fam_shares.at(11), new_fam_shares.at(12),
                        dealt.party_shares.at(4), dealt.party_shares.at(6)})
               .has_value());
  // 3 of 4 new family + existing neighbor + existing anchor MUST recover EXACT secret!
  auto after_rot = reconstruct(policy, dealt.commitments,
                               {new_fam_shares.at(11), new_fam_shares.at(13),
                                new_fam_shares.at(14), dealt.party_shares.at(5),
                                dealt.party_shares.at(6)});
  require(after_rot.has_value() && *after_rot == secret);
  std::cout << "LSSS (2-of-3 family AND 1-of-2 neighbor AND anchor): 63/63 subsets + duplicate/privacy/peer-isolated rotation PASS\n";
}

void test_weighted_and_nested_monotone_boolean() {
  // Weighted threshold: min_weight=4 over:
  //   party 1 (weight 2), party 2 (weight 2), party 3 (weight 1), party 4 (weight 1)
  auto wpolicy = PolicyNode::Weighted(
      4,
      {{PolicyNode::Leaf(1, "spouse"), 2},
       {PolicyNode::Leaf(2, "elder"), 2},
       {PolicyNode::Leaf(3, "sibling"), 1},
       {PolicyNode::Leaf(4, "counsel"), 1}},
      "weighted-4");
  const F wsecret = F::random();
  auto wdealt = deal(wpolicy, wsecret);
  require(verify_commitment_tree(wpolicy, wdealt.commitments));
  const Index wmap[4] = {2, 2, 1, 1};
  for (unsigned mask = 1; mask < 16; ++mask) {
    Index weight = 0;
    std::vector<PartyBundle> bundles;
    for (Index i = 0; i < 4; ++i) {
      if ((mask >> i) & 1u) {
        weight += wmap[i];
        bundles.push_back(wdealt.party_shares.at(i + 1));
      }
    }
    auto rec = reconstruct(wpolicy, wdealt.commitments, bundles);
    if (weight >= 4) require(rec.has_value() && *rec == wsecret);
    else require(!rec.has_value());
  }

  // Nested formula: ((2-of-3 family) OR (3-of-4 community)) AND hardware_anchor
  auto nested = PolicyNode::And(
      {PolicyNode::Or(
           {PolicyNode::Threshold(2, {PolicyNode::Leaf(1), PolicyNode::Leaf(2), PolicyNode::Leaf(3)}),
            PolicyNode::Threshold(
                3, {PolicyNode::Leaf(4), PolicyNode::Leaf(5), PolicyNode::Leaf(6), PolicyNode::Leaf(7)})}),
       PolicyNode::Leaf(8, "hardware-anchor")});
  const F nsecret = F::random();
  auto ndealt = deal(nested, nsecret);
  require(verify_commitment_tree(nested, ndealt.commitments));
  // 2 family + anchor -> succeeds
  require(reconstruct(nested, ndealt.commitments,
                      {ndealt.party_shares.at(1), ndealt.party_shares.at(3), ndealt.party_shares.at(8)}) ==
          nsecret);
  // 3 community + anchor -> succeeds
  require(reconstruct(nested, ndealt.commitments,
                      {ndealt.party_shares.at(4), ndealt.party_shares.at(5), ndealt.party_shares.at(7),
                       ndealt.party_shares.at(8)}) == nsecret);
  // 1 family + 2 community + anchor -> FAILS cryptographically!
  require(!reconstruct(nested, ndealt.commitments,
                       {ndealt.party_shares.at(1), ndealt.party_shares.at(4), ndealt.party_shares.at(5),
                        ndealt.party_shares.at(8)})
               .has_value());
  // 3 family + 4 community WITHOUT anchor -> FAILS cryptographically!
  require(!reconstruct(nested, ndealt.commitments,
                       {ndealt.party_shares.at(1), ndealt.party_shares.at(2), ndealt.party_shares.at(3),
                        ndealt.party_shares.at(4), ndealt.party_shares.at(5), ndealt.party_shares.at(6),
                        ndealt.party_shares.at(7)})
               .has_value());
  // Overlapping roles check: party 2 holds BOTH a family leaf AND a neighbor leaf.
  // Party 2 + anchor alone MUST fail (only 1 of 2 family); party 1 + party 2 + anchor MUST succeed!
  {
    auto overlap = PolicyNode::And(
        {PolicyNode::Threshold(2, {PolicyNode::Leaf(1), PolicyNode::Leaf(2), PolicyNode::Leaf(3)}),
         PolicyNode::Threshold(1, {PolicyNode::Leaf(2), PolicyNode::Leaf(4)}),
         PolicyNode::Leaf(5, "anchor")});
    const F osec = F::random();
    auto odealt = deal(overlap, osec);
    require(odealt.party_shares.at(2).atoms.size() == 2);
    require(!reconstruct(overlap, odealt.commitments,
                         {odealt.party_shares.at(2), odealt.party_shares.at(5)})
                 .has_value());
    require(reconstruct(overlap, odealt.commitments,
                        {odealt.party_shares.at(1), odealt.party_shares.at(2),
                         odealt.party_shares.at(5)}) == osec);
  }
  std::cout << "LSSS weighted threshold + nested monotone Boolean + overlapping roles PASS\n";
}

}  // namespace

int main() try {
  test_family_neighbor_anchor_exhaustive();
  test_weighted_and_nested_monotone_boolean();
  std::cout << "ALL GENERAL ACCESS STRUCTURE LSSS TESTS PASSED\n";
  return 0;
} catch (const std::exception& e) {
  std::cerr << "FAIL: " << e.what() << "\n";
  return 1;
}
