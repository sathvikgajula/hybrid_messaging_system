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

// Dynamic membership replacement (B3): replace the guardian membership of a
// top-level Threshold branch (child `branch_index` of a root AND policy)
// using scalar handoff from k old branch members to m' new branch members
// WITHOUT reconstructing the root secret or touching any other branch!
inline void replace_threshold_branch(PolicyNode& root_policy, CommitmentNode& root_commit,
                                     std::map<Index, PartyBundle>& all_shares, Index branch_index,
                                     const std::vector<Index>& participating_old_parties,
                                     Index new_threshold, const std::vector<Index>& new_parties) {
  require(root_policy.kind == GateKind::all_and && branch_index < root_policy.children.size());
  auto& branch = root_policy.children[branch_index];
  auto& bcommit = root_commit.children[branch_index];
  require(branch.kind == GateKind::threshold && participating_old_parties.size() == branch.threshold &&
          new_threshold >= 1 && new_threshold <= new_parties.size());

  // Map old participating parties to their Shamir x-index (1-based) and local share.
  std::map<Index, F> old_x_shares;
  for (Index i = 0; i < branch.children.size(); ++i) {
    require(branch.children[i].kind == GateKind::leaf);
    const auto pid = branch.children[i].party_id;
    if (std::find(participating_old_parties.begin(), participating_old_parties.end(), pid) !=
        participating_old_parties.end()) {
      const auto& bundle = all_shares.at(pid);
      std::vector<Index> expected_path{branch_index, i};
      for (const auto& atom : bundle.atoms) {
        if (atom.path == expected_path) {
          require(Group::commit(atom.value) == eval_commit(bcommit.poly_commits, i + 1));
          old_x_shares.emplace(i + 1, atom.value);
        }
      }
    }
  }
  require(old_x_shares.size() == branch.threshold);

  // Each old holder i independently reshares its share s_i into a degree-(k'-1)
  // polynomial f_i(X) with f_i(0) = s_i, sends f_i(j) to new member j, and new
  // member j takes the Lagrange combination at 0 without EVER reconstructing
  // the branch secret or the root secret!
  std::map<Index, Poly> reshared;
  std::map<Index, std::vector<Group>> dealer_commits;
  for (const auto& [old_x, s_i] : old_x_shares) {
    Poly f{s_i};
    for (Index d = 1; d < new_threshold; ++d) f.push_back(F::random());
    std::vector<Group> c;
    for (const auto& a : f) c.push_back(Group::commit(a));
    dealer_commits.emplace(old_x, std::move(c));
    reshared.emplace(old_x, std::move(f));
  }

  // Compute Lagrange weights lambda_i at 0 for the old_x_shares set.
  std::map<Index, F> lambda;
  for (const auto& [xi, _] : old_x_shares) {
    F w(1);
    for (const auto& [xj, __] : old_x_shares) if (xj != xi) w = w * (F(xj) / (F(xj) - F(xi)));
    lambda.emplace(xi, w);
  }

  // Update public Feldman commitments of the branch in the exponent:
  // new_C[d] = prod_i dealer_commits[i][d]^{lambda_i}.
  std::vector<Group> new_poly_commits(new_threshold);
  for (Index d = 0; d < new_threshold; ++d) {
    Group acc;
    for (const auto& [xi, c] : dealer_commits) acc = acc.times(c[d].power(lambda.at(xi)));
    new_poly_commits[d] = acc;
  }
  require(new_poly_commits.front() == bcommit.secret_commit);

  // Remove old branch atoms from old parties.
  for (Index i = 0; i < branch.children.size(); ++i) {
    const auto old_pid = branch.children[i].party_id;
    if (auto it = all_shares.find(old_pid); it != all_shares.end()) {
      auto& atoms = it->second.atoms;
      std::erase_if(atoms, [&](const ShareAtom& a) {
        return a.path.size() == 2 && a.path[0] == branch_index && a.path[1] == i;
      });
      if (atoms.empty()) all_shares.erase(it);
    }
  }

  // Install new branch structure, commitments, and new party shares.
  branch.threshold = new_threshold;
  branch.children.clear();
  bcommit.poly_commits = std::move(new_poly_commits);
  bcommit.children.clear();
  for (Index j = 0; j < new_parties.size(); ++j) {
    const auto npid = new_parties[j];
    branch.children.push_back(PolicyNode::Leaf(npid));
    F new_val;
    for (const auto& [xi, f] : reshared) new_val = new_val + lambda.at(xi) * eval(f, F(j + 1));
    require(Group::commit(new_val) == eval_commit(bcommit.poly_commits, j + 1));
    CommitmentNode lc;
    lc.secret_commit = Group::commit(new_val);
    bcommit.children.push_back(std::move(lc));
    auto& bundle = all_shares[npid];
    bundle.party_id = npid;
    bundle.atoms.push_back({{branch_index, j}, npid, j + 1, std::move(new_val)});
  }
  require(verify_commitment_tree(root_policy, root_commit));
}

}  // namespace sealed::research::lsss
