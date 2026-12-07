// Finite assumptions check only. No signatures, proof verification or network.
#include <bit>
namespace {
// Enumerate ANY pair of certificates at the same sequence, and every subset
// of equivocating signers within the bound. Could two conflicting views
// both pass if all other witnesses refuse to sign twice?
constexpr bool conflict_possible(unsigned quorum,unsigned faulty) {
    for(unsigned a=0;a<16;++a) for(unsigned b=0;b<16;++b) {
        if(std::popcount(a)!=static_cast<int>(quorum) || std::popcount(b)!=static_cast<int>(quorum)) continue;
        for(unsigned corrupt=0;corrupt<16;++corrupt)
            if(std::popcount(corrupt)<=static_cast<int>(faulty) && (a&b&~corrupt)==0) return true;
    }
    return false;
}
static_assert(conflict_possible(2,1));
static_assert(!conflict_possible(3,1));
static_assert(conflict_possible(3,2)); // collusion breaks the intersection argument
}
int main() {
    // A partition with two reachable honest witnesses cannot form a quorum of
    // three. Fail closed; do not lower quorum or invent an available checkpoint.
    unsigned reachable=0b1001;
    return std::popcount(reachable)>=3 ? 1 : 0;
}
