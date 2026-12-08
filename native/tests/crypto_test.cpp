#include "sealed/codec.hpp"
#include "sealed/crypto.hpp"
#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <type_traits>

namespace {
using namespace sealed::crypto;
static_assert(!std::is_copy_constructible_v<Secret> && !std::is_copy_constructible_v<SigningKey>);
void expect(bool v, const char* why) { if (!v) throw std::runtime_error(why); }
template<class F> void rejects(F call) {
    try { call(); } catch (const std::invalid_argument&) { return; }
    catch (const std::runtime_error&) { return; }
    throw std::runtime_error("unexpected acceptance");
}
Bytes hex(std::string_view s) {
    auto digit = [](char c) -> unsigned {
        if (c >= '0' && c <= '9') return c-'0';
        if (c >= 'a' && c <= 'f') return c-'a'+10;
        throw std::invalid_argument("hex fixture");
    };
    expect(s.size()%2 == 0, "odd hex fixture");
    Bytes out;
    for (std::size_t i=0; i<s.size(); i+=2) out.push_back(static_cast<Byte>(digit(s[i])*16 + digit(s[i+1])));
    return out;
}
template<class K> void known_key(std::string_view input, std::string_view public_digest) {
    auto seed = hex(input);
    auto key = K::import_seed(seed);
    expect(std::ranges::equal(key.export_seed().view(), seed), "seed roundtrip");
    expect(std::ranges::equal(sha384(key.export_public()), hex(public_digest)), "ACVP keygen");
    auto fresh = K::generate();
    expect(K::import_seed(fresh.export_seed().view()).export_public() == fresh.export_public(), "generated export");
}
void check_keys() {
    // NIST ACVP-Server keyGen internalProjection.json, tgId=2 tcId=26 in both sets.
    known_key<KemPrivate>(
        "662f991d44c84d2580dd89393968ec2ddd33b905195c3596ec5293cd714f78cbc843f5583d31b7593c28859da3a127764d124352b6a7cc5b87d74ffc22894e05",
        "9d72313e88db320554653ff32c12e321d0430c00324740bbbef080c3aa0a2765b7a369a61f699ede5b9ab424da0264c9");
    known_key<SigningKey>("89fa68c4fb91ef4b99881feec9c101b9b58387d20ac49067fcd0948ee63abdf7",
        "efc1ac34273a7d71ef214970779bed2b8972e05e521cd558c987d0c24dfc4d274a92935578b74eb09baebec78422aeba");
    rejects([] { KemPrivate::import_seed(Bytes(63)); });
    rejects([] { SigningKey::import_seed(Bytes(33)); });
    rejects([] { KemPublic::import_raw(Bytes(1183)); });
    rejects([] { KemPublic::import_raw(Bytes(1184, 0xff)).encapsulate(); });
    rejects([] { VerificationKey::import_raw(Bytes(1953)); });
    auto k = KemPrivate::generate();
    auto encaps = KemPublic::import_raw(k.export_public()).encapsulate();
    expect(std::ranges::equal(k.decapsulate(encaps.ciphertext).view(), encaps.shared.view()), "roundtrip KEM");
    encaps.ciphertext[0] ^= 1;
    expect(!std::ranges::equal(k.decapsulate(encaps.ciphertext).view(), encaps.shared.view()), "implicit rejection");
    rejects([&] { k.decapsulate(View(encaps.ciphertext).subspan(1)); });
    auto s = SigningKey::generate();
    auto pk = VerificationKey::import_raw(s.export_public());
    Bytes ctx(255,1);
    auto sig = s.sign({},ctx);
    expect(pk.verify({},ctx,sig), "empty signed message");
    expect(!pk.verify({},ctx,View(sig).subspan(1)), "short signature");
    sig.back() ^= 1;
    expect(!pk.verify({},ctx,sig), "altered signature");
    rejects([&] { s.sign({},{}); });
    rejects([&] { s.sign({},Bytes(256)); });
}
void check_symmetric() {
    expect(std::ranges::equal(sha256({}),hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")), "SHA-256");
    expect(std::ranges::equal(sha384({}),hex("38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b")), "SHA-384");
    // RFC 4231 Test Case 2 (key="Jefe", data="what do ya want for nothing?")
    const auto jefe = hex("4a656665");
    const auto msg = hex("7768617420646f2079612077616e7420666f72206e6f7468696e673f");
    expect(std::ranges::equal(hmac_sha256(jefe, msg),
        hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")), "RFC 4231 HMAC-SHA256");
    expect(std::ranges::equal(hmac_sha384(jefe, msg),
        hex("af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649")),
        "RFC 4231 HMAC-SHA384");
    rejects([&] { (void)hmac_sha256({}, msg); });
    expect(ct_equal(jefe, jefe) && !ct_equal(jefe, msg) && ct_equal({}, {}), "ct_equal");
    expect(sealed::codec::hex_encode(jefe) == "4a656665" && sealed::codec::hex_decode("4A656665") == jefe, "codec hex");
    rejects([] { (void)sealed::codec::hex_decode("abc"); });
    rejects([] { (void)sealed::codec::hex_decode("zz"); });
    Bytes key(32), nonce(12), data(16);
    auto ct = seal(key,nonce,{},data);
    expect(ct.ciphertext == hex("cea7403d4d606b6e074ec5d3baf39d18") &&
        std::ranges::equal(ct.tag,hex("d0d1c8a799996bf0265b98b5d48ab919")), "GCM known answer");
    expect(std::ranges::equal(open(key,nonce,{},ct.ciphertext,ct.tag).view(),data), "GCM open");
    rejects([&] { open(key,nonce,data,ct.ciphertext,ct.tag); });
    rejects([&] { open(Bytes(32,1),nonce,{},ct.ciphertext,ct.tag); });
    rejects([&] { open(key,Bytes(12,1),{},ct.ciphertext,ct.tag); });
    auto tampered=ct.ciphertext;
    tampered.front() ^= 1;
    rejects([&] { open(key,nonce,{},tampered,ct.tag); });
    rejects([&] { open(key,nonce,{},ct.ciphertext,View(ct.tag).first(15)); });
    rejects([&] { seal(View(key).first(31),nonce,{},data); });
    rejects([&] { seal(key,View(nonce).first(11),{},data); });
    ct.tag[0] ^= 1;
    Secret previous(2);
    previous.writable()[0]=42;
    rejects([&] { previous = open(key,nonce,{},ct.ciphertext,ct.tag); });
    expect(previous.view().size()==2 && previous.view()[0]==42, "failed open changed destination");
    ++nonce.back();
    auto empty = seal(key,nonce,data,{});
    expect(open(key,nonce,data,{},empty.tag).view().empty(), "empty GCM record");
    rejects([&] { hkdf_sha384({}, {}, nonce, 32); });
    rejects([&] { hkdf_sha384(key, {}, {}, 32); });
    rejects([&] { hkdf_sha384(key, {}, nonce, 255*48+1); });
    rejects([&] { random_secret(record_limit+1); });
    auto random = random_secret(32), another = random_secret(32);
    expect(!std::ranges::equal(random.view(),another.view()), "duplicate random output");
}
}
int main(int argc, char**) {
    try {
        if (argc != 1) {
            rejects([] { KemPrivate::generate(); });
            rejects([] { SigningKey::generate(); });
            rejects([] { sha384({}); });
            rejects([] { seal(Bytes(32),Bytes(12),{},{}); });
            rejects([] { hkdf_sha384(Bytes(32),{},Bytes(1),32); });
        } else { check_keys(); check_symmetric(); }
    } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
