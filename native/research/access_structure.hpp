#pragma once
#include "commitment.hpp"

#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

// Module B3: Genuine Cryptographic General Access Structures via Recursive
// Linear Secret Sharing (Benaloh-Leichter Monotone Span Program over F_(2^521-1)).
// Supports:
//   - Weighted thresholds (exact Shamir multi-point LSSS)
//   - Arbitrary monotone Boolean formulas (AND, OR, k-of-m Threshold)
//   - Multiple independent guardian groups (family + neighbors + hardware anchor)
//   - Feldman public verification of every leaf share
//   - Dynamic branch membership replacement without reconstructing the root secret
// Policy enforcement is algebraic/information-theoretic, completely independent
// of application-level approval checks. Research only.
namespace sealed::research::lsss {
using fast::Group;

enum class GateKind : Byte { leaf = 1, all_and = 2, any_or = 3, threshold = 4, weighted = 5 };

struct PolicyNode {
  GateKind kind = GateKind::leaf;
  Index party_id = 0;         // for leaf (1-based party identifier)
  Index threshold = 1;        // for threshold / weighted (minimum weight)
  std::vector<Index> weights; // for weighted (weight per child, >= 1)
  std::vector<PolicyNode> children;
  std::string label_text;

  static PolicyNode Leaf(Index party, std::string name = "") {
    require(party >= 1 && party <= 64);
    PolicyNode n;
    n.kind = GateKind::leaf;
    n.party_id = party;
    n.label_text = std::move(name);
    return n;
  }
  static PolicyNode And(std::vector<PolicyNode> kids, std::string name = "") {
    require(kids.size() >= 2 && kids.size() <= 32);
    PolicyNode n;
    n.kind = GateKind::all_and;
    n.threshold = kids.size();
    n.children = std::move(kids);
    n.label_text = std::move(name);
    return n;
  }
  static PolicyNode Or(std::vector<PolicyNode> kids, std::string name = "") {
    require(kids.size() >= 2 && kids.size() <= 32);
    PolicyNode n;
    n.kind = GateKind::any_or;
    n.threshold = 1;
    n.children = std::move(kids);
    n.label_text = std::move(name);
    return n;
  }
  static PolicyNode Threshold(Index k, std::vector<PolicyNode> kids, std::string name = "") {
    require(k >= 1 && k <= kids.size() && kids.size() <= 32);
    PolicyNode n;
    n.kind = GateKind::threshold;
    n.threshold = k;
    n.children = std::move(kids);
    n.label_text = std::move(name);
    return n;
  }
  static PolicyNode Weighted(Index min_weight, std::vector<std::pair<PolicyNode, Index>> weighted_kids,
                             std::string name = "") {
    require(!weighted_kids.empty() && weighted_kids.size() <= 32 && min_weight >= 1);
    PolicyNode n;
    n.kind = GateKind::weighted;
    n.threshold = min_weight;
    n.label_text = std::move(name);
    Index total = 0;
    for (auto& [child, w] : weighted_kids) {
      require(w >= 1 && w <= 16);
      total += w;
      n.children.push_back(std::move(child));
      n.weights.push_back(w);
    }
    require(min_weight <= total && total <= 64);
    return n;
  }

  bool is_authorized(const std::set<Index>& present) const {
    if (kind == GateKind::leaf) return present.contains(party_id);
    if (kind == GateKind::all_and) {
      for (const auto& c : children) if (!c.is_authorized(present)) return false;
      return true;
    }
    if (kind == GateKind::any_or) {
      for (const auto& c : children) if (c.is_authorized(present)) return true;
      return false;
    }
    if (kind == GateKind::threshold) {
      Index count = 0;
      for (const auto& c : children) if (c.is_authorized(present)) ++count;
      return count >= threshold;
    }
    Index weight_sum = 0;
    for (Index i = 0; i < children.size(); ++i) {
      if (children[i].is_authorized(present)) weight_sum += weights[i];
    }
    return weight_sum >= threshold;
  }

  Digest digest() const {
    Bytes b{'L', 'S', 'P', '1'};
    auto walk = [&](auto&& self, const PolicyNode& node) -> void {
      b.push_back(static_cast<Byte>(node.kind));
      codec::append_u32(b, static_cast<std::uint32_t>(node.party_id));
      codec::append_u32(b, static_cast<std::uint32_t>(node.threshold));
      codec::append_u32(b, static_cast<std::uint32_t>(node.children.size()));
      for (Index i = 0; i < node.children.size(); ++i) {
        if (node.kind == GateKind::weighted)
          codec::append_u32(b, static_cast<std::uint32_t>(node.weights[i]));
        self(self, node.children[i]);
      }
    };
    walk(walk, *this);
    return crypto::sha256(b);
  }
};

// A leaf share atom bound to its exact tree path and (for weighted gates)
// sub-coordinate slot.
struct ShareAtom {
  std::vector<Index> path;  // child indices from root to leaf
  Index party_id = 0;
  Index slot_x = 0;         // nonzero Shamir abscissa (1-based)
  F value;
};

struct PartyBundle {
  Index party_id = 0;
  std::vector<ShareAtom> atoms;
};

struct CommitmentNode {
  Group secret_commit;                 // g^(node_secret)
  std::vector<Group> poly_commits;     // Feldman commitments g^(a_0..a_{k-1}) for threshold/weighted
  std::vector<CommitmentNode> children;
};

struct DealOutput {
  Digest policy_digest{};
  CommitmentNode commitments;
  std::map<Index, PartyBundle> party_shares;
};

inline Group eval_commit(const std::vector<Group>& coeffs, Index x) {
  Group acc;
  for (auto it = coeffs.rbegin(); it != coeffs.rend(); ++it)
    acc = acc.power(F(x)).times(*it);
  return acc;
}

inline void deal_node(const PolicyNode& node, const F& secret, std::vector<Index>& path,
                      CommitmentNode& cnode, std::map<Index, PartyBundle>& out, Index slot_x = 1) {
  cnode.secret_commit = Group::commit(secret);
  if (node.kind == GateKind::leaf) {
    auto& bundle = out[node.party_id];
    bundle.party_id = node.party_id;
    bundle.atoms.push_back({path, node.party_id, slot_x, secret});
    return;
  }
  const auto m = node.children.size();
  cnode.children.resize(m);
  if (node.kind == GateKind::all_and) {
    // Additive n-of-n sharing: s = s_0 + ... + s_{m-1}.
    F sum;
    for (Index i = 0; i + 1 < m; ++i) {
      auto si = F::random();
      sum = sum + si;
      path.push_back(i);
      deal_node(node.children[i], si, path, cnode.children[i], out);
      path.pop_back();
    }
    auto last = secret - sum;
    path.push_back(m - 1);
    deal_node(node.children[m - 1], last, path, cnode.children[m - 1], out);
    path.pop_back();
    return;
  }
  if (node.kind == GateKind::any_or) {
    for (Index i = 0; i < m; ++i) {
      path.push_back(i);
      deal_node(node.children[i], secret, path, cnode.children[i], out);
      path.pop_back();
    }
    return;
  }
  if (node.kind == GateKind::threshold) {
    // Shamir k-of-m over F_(2^521-1), polynomial degree k-1.
    Poly poly{secret};
    for (Index d = 1; d < node.threshold; ++d) poly.push_back(F::random());
    cnode.poly_commits.reserve(poly.size());
    for (const auto& a : poly) cnode.poly_commits.push_back(Group::commit(a));
    for (Index i = 0; i < m; ++i) {
      auto yi = eval(poly, F(i + 1));
      path.push_back(i);
      deal_node(node.children[i], yi, path, cnode.children[i], out, i + 1);
      path.pop_back();
    }
    return;
  }
  // WeightedThreshold: degree (min_weight - 1) Shamir polynomial; child i with
  // weight w_i receives w_i distinct abscissas (additive/multi-atom sub-shares).
  Poly poly{secret};
  for (Index d = 1; d < node.threshold; ++d) poly.push_back(F::random());
  cnode.poly_commits.reserve(poly.size());
  for (const auto& a : poly) cnode.poly_commits.push_back(Group::commit(a));
  Index next_x = 1;
  for (Index i = 0; i < m; ++i) {
    const auto w = node.weights[i];
    // For w == 1 pass directly; for w > 1 give the child w distinct points
    // encoded as independent atoms on the same branch path with distinct slot_x!
    if (w == 1) {
      const auto x = next_x++;
      path.push_back(i);
      deal_node(node.children[i], eval(poly, F(x)), path, cnode.children[i], out, x);
      path.pop_back();
    } else {
      // Child must be a leaf or sub-policy; replicate sub-policy dealing per weight unit.
      CommitmentNode dummy;
      for (Index r = 0; r < w; ++r) {
        const auto x = next_x++;
        path.push_back(i);
        CommitmentNode sub_c;
        deal_node(node.children[i], eval(poly, F(x)), path, sub_c, out, x);
        if (r == 0) cnode.children[i] = std::move(sub_c);
        path.pop_back();
      }
    }
  }
}

inline DealOutput deal(const PolicyNode& policy, const F& secret) {
  DealOutput out;
  out.policy_digest = policy.digest();
  std::vector<Index> path;
  deal_node(policy, secret, path, out.commitments, out.party_shares);
  return out;
}

// Public Feldman verification of a party's share bundle against the policy commitment tree.
inline bool verify_party_bundle(const PolicyNode& policy, const CommitmentNode& croot,
                                const PartyBundle& bundle) {
  if (bundle.atoms.empty()) return false;
  for (const auto& atom : bundle.atoms) {
    if (atom.party_id != bundle.party_id) return false;
    const PolicyNode* p = &policy;
    const CommitmentNode* c = &croot;
    const PolicyNode* parent_p = nullptr;
    const CommitmentNode* parent_c = nullptr;
    for (auto idx : atom.path) {
      if (idx >= p->children.size() || idx >= c->children.size()) return false;
      parent_p = p;
      parent_c = c;
      p = &p->children[idx];
      c = &c->children[idx];
    }
    if (p->kind != GateKind::leaf || p->party_id != atom.party_id) return false;
    if (parent_p && parent_p->kind == GateKind::weighted && !parent_c->poly_commits.empty()) {
      if (Group::commit(atom.value) != eval_commit(parent_c->poly_commits, atom.slot_x))
        return false;
    } else {
      if (Group::commit(atom.value) != c->secret_commit) return false;
    }
  }
  return true;
}

// Verify internal consistency of the public commitment tree (AND sums match,
// OR copies match, Threshold/Weighted Feldman evaluations match).
inline bool verify_commitment_tree(const PolicyNode& node, const CommitmentNode& cnode) {
  if (node.kind == GateKind::leaf) return cnode.children.empty();
  if (cnode.children.size() != node.children.size()) return false;
  if (node.kind == GateKind::all_and) {
    Group prod;
    for (Index i = 0; i < node.children.size(); ++i) {
      if (!verify_commitment_tree(node.children[i], cnode.children[i])) return false;
      prod = prod.times(cnode.children[i].secret_commit);
    }
    return prod == cnode.secret_commit;
  }
  if (node.kind == GateKind::any_or) {
    for (Index i = 0; i < node.children.size(); ++i) {
      if (cnode.children[i].secret_commit != cnode.secret_commit) return false;
      if (!verify_commitment_tree(node.children[i], cnode.children[i])) return false;
    }
    return true;
  }
  if (node.kind == GateKind::threshold) {
    if (cnode.poly_commits.size() != node.threshold ||
        cnode.poly_commits.front() != cnode.secret_commit)
      return false;
    for (Index i = 0; i < node.children.size(); ++i) {
      if (cnode.children[i].secret_commit != eval_commit(cnode.poly_commits, i + 1)) return false;
      if (!verify_commitment_tree(node.children[i], cnode.children[i])) return false;
    }
    return true;
  }
  // Weighted:
  if (cnode.poly_commits.size() != node.threshold ||
      cnode.poly_commits.front() != cnode.secret_commit)
    return false;
  Index next_x = 1;
  for (Index i = 0; i < node.children.size(); ++i) {
    if (cnode.children[i].secret_commit != eval_commit(cnode.poly_commits, next_x)) return false;
    next_x += node.weights[i];
  }
  return true;
}

// Recursive algebraic reconstruction directly enforced by LSSS math.
// Returns std::nullopt if the supplied bundles do not cryptographically satisfy
// the access structure (independent of any application-level check!).
inline std::optional<F> reconstruct_node(const PolicyNode& node, const CommitmentNode& cnode,
                                         const std::vector<Index>& path,
                                         const std::map<Index, PartyBundle>& available,
                                         std::optional<Index> required_slot = std::nullopt) {
  if (node.kind == GateKind::leaf) {
    auto it = available.find(node.party_id);
    if (it == available.end()) return std::nullopt;
    for (const auto& atom : it->second.atoms) {
      if (atom.path == path && (!required_slot || atom.slot_x == *required_slot)) {
        return atom.value;
      }
    }
    return std::nullopt;
  }
  if (node.kind == GateKind::all_and) {
    F sum;
    for (Index i = 0; i < node.children.size(); ++i) {
      auto sub_path = path;
      sub_path.push_back(i);
      auto val = reconstruct_node(node.children[i], cnode.children[i], sub_path, available);
      if (!val) return std::nullopt;
      sum = sum + *val;
    }
    require(Group::commit(sum) == cnode.secret_commit);
    return sum;
  }
  if (node.kind == GateKind::any_or) {
    for (Index i = 0; i < node.children.size(); ++i) {
      auto sub_path = path;
      sub_path.push_back(i);
      if (auto val = reconstruct_node(node.children[i], cnode.children[i], sub_path, available)) {
        require(Group::commit(*val) == cnode.secret_commit);
        return val;
      }
    }
    return std::nullopt;
  }
  if (node.kind == GateKind::threshold) {
    Points pts;
    for (Index i = 0; i < node.children.size(); ++i) {
      auto sub_path = path;
      sub_path.push_back(i);
      if (auto val = reconstruct_node(node.children[i], cnode.children[i], sub_path, available)) {
        require(Group::commit(*val) == eval_commit(cnode.poly_commits, i + 1));
        pts.push_back({F(i + 1), *val});
        if (pts.size() == node.threshold) break;
      }
    }
    if (pts.size() < node.threshold) return std::nullopt;
    auto secret = interpolate(pts).front();
    require(Group::commit(secret) == cnode.secret_commit);
    return secret;
  }
  // WeightedThreshold: collect every valid weighted atom from satisfied children.
  Points pts;
  Index next_x = 1;
  for (Index i = 0; i < node.children.size(); ++i) {
    const auto w = node.weights[i];
    auto sub_path = path;
    sub_path.push_back(i);
    for (Index r = 0; r < w; ++r) {
      const auto x = next_x++;
      if (auto val = reconstruct_node(node.children[i], cnode.children[i], sub_path, available, x)) {
        require(Group::commit(*val) == eval_commit(cnode.poly_commits, x));
        pts.push_back({F(x), *val});
        if (pts.size() == node.threshold) break;
      }
    }
    if (pts.size() == node.threshold) break;
  }
  if (pts.size() < node.threshold) return std::nullopt;
  auto secret = interpolate(pts).front();
  require(Group::commit(secret) == cnode.secret_commit);
  return secret;
}

inline std::optional<F> reconstruct(const PolicyNode& policy, const CommitmentNode& croot,
                                    const std::vector<PartyBundle>& bundles) {
  require(verify_commitment_tree(policy, croot));
  std::map<Index, PartyBundle> by_id;
  for (const auto& b : bundles) {
    require(verify_party_bundle(policy, croot, b));
    require(by_id.emplace(b.party_id, b).second);
  }
  return reconstruct_node(policy, croot, {}, by_id);
}

// Peer-isolated dynamic membership replacement (B3):
// Splits branch rotation into three decoupled roles so NO central coordinator
// ever collects all old or new private shares:
//   1. `peer_deal_branch_handoff`: runs independently on ONE old branch member
//      with ONLY its own `PartyBundle`.
//   2. `finalize_branch_commitments`: updates ONLY public policy & Feldman
//      commitments from dealers' public commitments (zero secrets touched).
//   3. `peer_receive_branch_handoff`: runs independently on ONE new branch
//      member with ONLY the sub-shares addressed to it.
struct PeerBranchDeal {
  Index old_x = 0;                       // 1-based Shamir x-index of old member in branch
  std::vector<Group> dealer_commits;     // public Feldman commitments of f_i(X)
  std::vector<F> subshares_for_new_pos;  // length == new_member_count; element j sent ONLY to new peer j+1
};

inline PeerBranchDeal peer_deal_branch_handoff(const PolicyNode& root_policy,
                                               const CommitmentNode& root_commit,
                                               Index branch_index, const PartyBundle& my_bundle,
                                               Index new_threshold, Index new_member_count) {
  require(root_policy.kind == GateKind::all_and && branch_index < root_policy.children.size());
  const auto& branch = root_policy.children[branch_index];
  const auto& bcommit = root_commit.children[branch_index];
  require(branch.kind == GateKind::threshold && new_threshold >= 1 &&
          new_threshold <= new_member_count);
  require(verify_party_bundle(root_policy, root_commit, my_bundle));

  Index my_old_x = 0;
  F my_share;
  bool found = false;
  for (Index i = 0; i < branch.children.size(); ++i) {
    require(branch.children[i].kind == GateKind::leaf);
    if (branch.children[i].party_id != my_bundle.party_id) continue;
    std::vector<Index> expected_path{branch_index, i};
    for (const auto& atom : my_bundle.atoms) {
      if (atom.path == expected_path) {
        require(Group::commit(atom.value) == eval_commit(bcommit.poly_commits, i + 1));
        my_old_x = i + 1;
        my_share = atom.value;
        found = true;
      }
    }
  }
  require(found && my_old_x >= 1);

  Poly f{my_share};
  for (Index d = 1; d < new_threshold; ++d) f.push_back(F::random());
  PeerBranchDeal out{};
  out.old_x = my_old_x;
  out.dealer_commits.reserve(new_threshold);
  for (const auto& a : f) out.dealer_commits.push_back(Group::commit(a));
  out.subshares_for_new_pos.reserve(new_member_count);
  for (Index j = 0; j < new_member_count; ++j) {
    out.subshares_for_new_pos.push_back(eval(f, F(j + 1)));
  }
  return out;
}

inline std::map<Index, F> branch_lagrange_weights(const std::vector<Index>& old_xs) {
  std::map<Index, F> lambda;
  std::set<Index> uniq;
  for (auto xi : old_xs) require(xi >= 1 && uniq.insert(xi).second);
  for (auto xi : old_xs) {
    F w(1);
    for (auto xj : old_xs) if (xj != xi) w = w * (F(xj) / (F(xj) - F(xi)));
    lambda.emplace(xi, w);
  }
  return lambda;
}

// Public-only commitment & policy update (touches ZERO secret shares!).
inline void finalize_branch_commitments(
    PolicyNode& root_policy, CommitmentNode& root_commit, Index branch_index,
    const std::map<Index, std::vector<Group>>& public_dealer_commits, Index new_threshold,
    const std::vector<Index>& new_parties) {
  require(root_policy.kind == GateKind::all_and && branch_index < root_policy.children.size());
  auto& branch = root_policy.children[branch_index];
  auto& bcommit = root_commit.children[branch_index];
  require(branch.kind == GateKind::threshold && public_dealer_commits.size() == branch.threshold &&
          new_threshold >= 1 && new_threshold <= new_parties.size());
  // Reject duplicate identities in the new branch roster!
  std::set<Index> uniq_new(new_parties.begin(), new_parties.end());
  require(uniq_new.size() == new_parties.size());

  std::vector<Index> old_xs;
  for (const auto& [xi, commits] : public_dealer_commits) {
    require(xi >= 1 && xi <= branch.children.size() && commits.size() == new_threshold &&
            commits.front() == eval_commit(bcommit.poly_commits, xi));
    old_xs.push_back(xi);
  }
  const auto lambda = branch_lagrange_weights(old_xs);

  std::vector<Group> new_poly_commits(new_threshold);
  for (Index d = 0; d < new_threshold; ++d) {
    Group acc;
    for (const auto& [xi, c] : public_dealer_commits) acc = acc.times(c[d].power(lambda.at(xi)));
    new_poly_commits[d] = acc;
  }
  require(new_poly_commits.front() == bcommit.secret_commit);

  branch.threshold = new_threshold;
  branch.children.clear();
  bcommit.poly_commits = std::move(new_poly_commits);
  bcommit.children.clear();
  for (Index j = 0; j < new_parties.size(); ++j) {
    branch.children.push_back(PolicyNode::Leaf(new_parties[j]));
    CommitmentNode lc;
    lc.secret_commit = eval_commit(bcommit.poly_commits, j + 1);
    bcommit.children.push_back(std::move(lc));
  }
  require(verify_commitment_tree(root_policy, root_commit));
}

// Executed independently by ONE new branch member using ONLY sub-shares sent to it.
inline PartyBundle peer_receive_branch_handoff(
    const PolicyNode& new_root_policy, const CommitmentNode& new_root_commit, Index branch_index,
    Index new_pos, Index new_party_id,
    const std::map<Index, std::vector<Group>>& public_dealer_commits,
    const std::map<Index, F>& received_subshares_for_me) {
  require(new_root_policy.kind == GateKind::all_and &&
          branch_index < new_root_policy.children.size());
  const auto& branch = new_root_policy.children[branch_index];
  const auto& bcommit = new_root_commit.children[branch_index];
  require(new_pos < branch.children.size() && branch.children[new_pos].party_id == new_party_id &&
          received_subshares_for_me.size() == public_dealer_commits.size());

  std::vector<Index> old_xs;
  for (const auto& [xi, _] : public_dealer_commits) old_xs.push_back(xi);
  const auto lambda = branch_lagrange_weights(old_xs);

  F new_val;
  for (const auto& [xi, sub] : received_subshares_for_me) {
    // Verify each old dealer's sub-share against its public Feldman commitment!
    require(Group::commit(sub) == eval_commit(public_dealer_commits.at(xi), new_pos + 1));
    new_val = new_val + lambda.at(xi) * sub;
  }
  require(Group::commit(new_val) == eval_commit(bcommit.poly_commits, new_pos + 1));

  PartyBundle bundle;
  bundle.party_id = new_party_id;
  bundle.atoms.push_back({{branch_index, new_pos}, new_party_id, new_pos + 1, std::move(new_val)});
  require(verify_party_bundle(new_root_policy, new_root_commit, bundle));
  return bundle;
}

}  // namespace sealed::research::lsss
