// RES only. Three-view MPC-in-the-head, following ZKBoo (Giacomelli et al.)
// and the view compression in Chase et al., ePrint 2016/1110. No trusted setup.
// Only the shared epoch root, scope and one nullifier are public. A client
// supplies the secret and three siblings locally. Never accept a prover key,
// path, index, root or policy chosen by a remote verifier.
#include <array>
#include <bit>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <stdexcept>
#include <string_view>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

namespace {
using Word = std::uint64_t;
static_assert(std::endian::native == std::endian::little);
template<size_t N> using Words = std::array<Word,N>;
using Hash = Words<6>;
using Input = Words<25>;  // secret, three siblings, low 3 direction bits
using Output = Words<12>; // root and nullifier
constexpr size_t rounds = 438;
constexpr size_t gates = 5 * 24 * 25 + 3 * 6; // word ANDs
using View = Words<gates>;
struct Statement { Hash scope, root, nullifier; };
struct Opening { Hash seed; Input input; };
using Coins = std::array<Opening,3>;
static_assert(sizeof(Statement)==144 && sizeof(Opening)==248 && sizeof(View)==24144);

void require(bool ok) { if (!ok) throw std::runtime_error("invalid proof"); }
void read(auto& x) { require(fread(&x,1,sizeof(x),stdin) == sizeof(x)); }
void write(const auto& x) { require(fwrite(&x,1,sizeof(x),stdout) == sizeof(x)); }
void end() { require(getchar()==EOF && !ferror(stdin)); }
void randomize(auto& x) { require(RAND_priv_bytes(reinterpret_cast<unsigned char*>(&x),sizeof(x))==1); }

class Xof {
  std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx{EVP_MD_CTX_new(),EVP_MD_CTX_free};
 public:
  explicit Xof(Word kind) {
    require(ctx && EVP_DigestInit_ex(ctx.get(),EVP_shake256(),nullptr)==1);
    add(Word{0x31564f5250455352ULL}); add(kind);
  }
  void add(const auto& x) { require(EVP_DigestUpdate(ctx.get(),&x,sizeof(x))==1); }
  template<class Out=Hash> Out finish() {
    Out value{};
    require(EVP_DigestFinalXOF(ctx.get(),reinterpret_cast<unsigned char*>(&value),sizeof(value))==1);
    return value;
  }
};

// XOR sharing. Repeating a public constant on all three wires reconstructs it.
// Two adjacent parties are opened. Their XOR input shares are independent of
// the witness. Each nonlinear result is masked with fresh adjacent tape words.
// The verifier reconstructs the first party's ANDs, reading only the second's.
struct Wire {
  Words<3> w{};
  Wire operator^(Wire b) const {return {{w[0]^b.w[0],w[1]^b.w[1],w[2]^b.w[2]}};}
};
Wire pub(Word x) {return {{x,x,x}};}
using Block = std::array<Wire,6>;
struct Circuit {
  std::array<View,3> tape{}, view{};
  int first; // -1 proves. Otherwise open first and (first+1)%3.
  size_t cursor = 0;
  ~Circuit() { OPENSSL_cleanse(tape.data(),sizeof tape); OPENSSL_cleanse(view.data(),sizeof view); }
  explicit Circuit(int f):first(f) {}
  bool opened(int i) const {return first<0 || i!=(first+2)%3;}
  Wire product(Wire x,Wire y) {
    require(cursor<gates);
    Wire z;
    for (int i=0;i<3;++i) {
      int j=(i+1)%3;
      if (first<0 || i==first)
        view[i][cursor]=(x.w[i]&y.w[i])^(x.w[i]&y.w[j])^(x.w[j]&y.w[i])
          ^tape[i][cursor]^tape[j][cursor];
      z.w[i]=view[i][cursor];
    }
    ++cursor;
    return z;
  }

  // FIPS 202 SHAKE256: one 104-byte input, 48-byte output. A separate
  // OpenSSL implementation constructs the whole tree and checks both outputs.
  Block hash(Word domain,const Block& left,const Block& right) {
    std::array<Wire,25> a{}, b{};
    a[0]=pub(domain);
    for(int i=0;i<6;++i) { a[1+i]=left[i]; a[7+i]=right[i]; }
    a[13]=pub(0x1f); a[16]=pub(Word{1}<<63);
    constexpr int rho[]={0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14};
    auto rotate=[](Wire w,int by){for(auto& x:w.w) x=std::rotl(x,by);return w;};
    unsigned char lfsr=1;
    for(int r=0;r<24;++r) {
      std::array<Wire,5> c{};
      for(int i=0;i<25;++i) c[i%5]=c[i%5]^a[i];
      for(int x=0;x<5;++x) {
        Wire d=c[(x+4)%5]^rotate(c[(x+1)%5],1);
        for(int y=0;y<5;++y) {
          int i=x+5*y;
          b[y+5*((2*x+3*y)%5)]=rotate(a[i]^d,rho[i]);
        }
      }
      for(int y=0;y<25;y+=5)
        for(int x=0;x<5;++x)
          a[y+x]=b[y+x]^product(pub(~Word{0})^b[y+(x+1)%5],b[y+(x+2)%5]);
      Word rc=0;
      for(int j=0;j<7;++j) {
        rc^=Word(lfsr&1)<<((1<<j)-1);
        lfsr=static_cast<unsigned char>((lfsr<<1)^((lfsr>>7)*0x71));
      }
      a[0]=a[0]^pub(rc);
    }
    Block result{};
    for(int i=0;i<6;++i) result[i]=a[i];
    return result;
  }

  std::array<Output,3> run(const Statement& s,const Coins& coins) {
    Block scope{}, secret{};
    for(int p=0;p<3;++p) if(opened(p)) {
      Xof stream(1); stream.add(coins[p].seed); tape[p]=stream.finish<View>();
      for(int i=0;i<6;++i) secret[i].w[p]=coins[p].input[i];
    }
    for(int i=0;i<6;++i) scope[i]=pub(s.scope[i]);
    auto node=hash(1,scope,secret);
    auto nullifier=hash(2,scope,secret);
    for(int h=0;h<3;++h) {
      Block left{},right{};
      Wire mask;
      for(int p=0;p<3;++p) mask.w[p]=Word{0}-((coins[p].input[24]>>h)&1);
      for(int i=0;i<6;++i) {
        Wire sibling;
        for(int p=0;p<3;++p) sibling.w[p]=coins[p].input[(h+1)*6+i];
        Wire flip=product(mask,node[i]^sibling);
        left[i]=node[i]^flip; right[i]=sibling^flip;
      }
      node=hash(3+h,left,right);
    }
    require(cursor==gates);
    std::array<Output,3> out{};
    for(int i=0;i<6;++i) {
      for(int p=0;p<3;++p) {
        out[p][i]=node[i].w[p]; out[p][6+i]=nullifier[i].w[p];
      }
      auto complete=[&](int j,Word expected) {
        Word delta=expected^out[0][j]^out[1][j]^out[2][j];
        if(first<0) require(delta==0);
        else out[(first+2)%3][j]^=delta;
      };
      complete(i,s.root[i]); complete(6+i,s.nullifier[i]);
    }
    return out;
  }
};

Hash commit(size_t r,int p,const Opening& opening,const View& view,const Output& y) {
  Xof h(2); h.add(Word(r)); h.add(Word(p)); h.add(opening); h.add(view); h.add(y);
  return h.finish();
}
auto challenges(const Hash& digest) {
  Xof h(3); h.add(digest);
  auto bytes=h.finish<std::array<unsigned char,2*rounds>>();
  std::array<int,rounds> e{};
  size_t n=0;
  for(auto b:bytes) if(b!=255) {
    e[n++]=b%3;
    if(n==rounds) return e;
  }
  throw std::runtime_error("challenge rejection limit");
}
struct Private {
  Input x{};
  std::array<Coins,rounds> random{};
  ~Private() { OPENSSL_cleanse(this,sizeof *this); }
};
void prove(const Statement& s) {
  auto data=std::make_unique<Private>();
  read(data->x); end(); require(data->x[24]<8);
  randomize(data->random);
  Xof transcript(4); transcript.add(s);
  for(size_t r=0;r<rounds;++r) {
    auto& coins=data->random[r];
    for(int i=0;i<25;++i)
      coins[2].input[i]=data->x[i]^coins[0].input[i]^coins[1].input[i];
    Circuit sim(-1);
    auto out=sim.run(s,coins);
    for(int p=0;p<3;++p) {
      transcript.add(out[p]); transcript.add(commit(r,p,coins[p],sim.view[p],out[p]));
    }
  }
  Hash digest=transcript.finish(); write(digest);
  auto e=challenges(digest);
  for(size_t r=0;r<rounds;++r) {
    auto& coins=data->random[r];
    Circuit sim(-1);
    auto out=sim.run(s,coins);
    int i=e[r],j=(i+1)%3,k=(i+2)%3;
    write(coins[i]); write(coins[j]); write(sim.view[j]); write(commit(r,k,coins[k],sim.view[k],out[k]));
  }
}
void verify(const Statement& s) {
  Hash digest{}; read(digest);
  auto e=challenges(digest);
  Xof transcript(4); transcript.add(s);
  for(size_t r=0;r<rounds;++r) {
    int i=e[r],j=(i+1)%3;
    Circuit sim(i);
    Coins coins{};
    Hash hidden{};
    read(coins[i]); read(coins[j]); read(sim.view[j]); read(hidden);
    auto out=sim.run(s,coins);
    for(int p=0;p<3;++p) {
      transcript.add(out[p]);
      transcript.add(sim.opened(p)?commit(r,p,coins[p],sim.view[p],out[p]):hidden);
    }
  }
  end(); require(transcript.finish()==digest);
}
} // namespace

int main(int argc,char** argv) try {
  require(argc==2);
  Statement statement{};
  read(statement);
  if(std::string_view(argv[1])=="prove") prove(statement);
  else if(std::string_view(argv[1])=="verify") verify(statement);
  else return 2;
  return fflush(stdout)==0?0:1;
} catch(...) {return 1;}
