// Native C++23 cross-process wire-fixture & negative-input verification for sealed-crypto
// (replaces native/tests/interop.py with zero Python dependency; works on POSIX and Windows).

#include "sealed/crypto.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#ifndef _WIN32
#include <cerrno>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {

using namespace sealed::crypto;

template <std::size_t N>
View lit(const char (&s)[N]) {
  return {reinterpret_cast<const Byte*>(s), N - 1};
}

void expect(bool ok, const char* msg) {
  if (!ok) throw std::runtime_error(std::string("profile-wire FAIL: ") + msg);
}

const View kMsg = lit("cross-runtime\0signature");
const View kCtx = lit("sealed-test-only");
const View kInfo = lit("sealed-test-only/kdf");
const View kAad = lit("fixture-aad");
const View kPlain = lit("test\0bytes");

#ifndef _WIN32
struct ProcRes {
  int code = -1;
  Bytes out;
  std::string err;
};

ProcRes run_pipe(const std::string& exe, const Bytes& input) {
  int in_p[2]{-1, -1}, out_p[2]{-1, -1}, err_p[2]{-1, -1};
  if (::pipe(in_p) != 0 || ::pipe(out_p) != 0 || ::pipe(err_p) != 0) {
    throw std::runtime_error("pipe failed");
  }
  const pid_t pid = ::fork();
  if (pid < 0) throw std::runtime_error("fork failed");
  if (pid == 0) {
    ::dup2(in_p[0], STDIN_FILENO);
    ::dup2(out_p[1], STDOUT_FILENO);
    ::dup2(err_p[1], STDERR_FILENO);
    ::close(in_p[0]); ::close(in_p[1]);
    ::close(out_p[0]); ::close(out_p[1]);
    ::close(err_p[0]); ::close(err_p[1]);
    char* argv[] = {const_cast<char*>(exe.c_str()), nullptr};
    ::execv(exe.c_str(), argv);
    ::_exit(127);
  }
  ::close(in_p[0]); ::close(out_p[1]); ::close(err_p[1]);
  std::size_t off = 0;
  while (off < input.size()) {
    const ssize_t n = ::write(in_p[1], input.data() + off, input.size() - off);
    if (n > 0) off += static_cast<std::size_t>(n);
    else if (n < 0 && errno == EINTR) continue;
    else break;
  }
  ::close(in_p[1]);

  ProcRes res;
  Byte buf[4096];
  for (;;) {
    const ssize_t n = ::read(out_p[0], buf, sizeof(buf));
    if (n > 0) res.out.insert(res.out.end(), buf, buf + n);
    else if (n == 0) break;
    else if (errno != EINTR) break;
  }
  for (;;) {
    const ssize_t n = ::read(err_p[0], buf, sizeof(buf));
    if (n > 0) res.err.append(reinterpret_cast<const char*>(buf), static_cast<std::size_t>(n));
    else if (n == 0) break;
    else if (errno != EINTR) break;
  }
  ::close(out_p[0]); ::close(err_p[0]);
  int st = 0;
  while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
  res.code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
  return res;
}

void run_reverse_pipe(const std::string& exe) {
  int in_p[2]{-1, -1}, out_p[2]{-1, -1};
  if (::pipe(in_p) != 0 || ::pipe(out_p) != 0) throw std::runtime_error("pipe failed");
  const pid_t pid = ::fork();
  if (pid < 0) throw std::runtime_error("fork failed");
  if (pid == 0) {
    ::dup2(in_p[0], STDIN_FILENO);
    ::dup2(out_p[1], STDOUT_FILENO);
    ::close(in_p[0]); ::close(in_p[1]);
    ::close(out_p[0]); ::close(out_p[1]);
    char rev[] = "reverse";
    char* argv[] = {const_cast<char*>(exe.c_str()), rev, nullptr};
    ::execv(exe.c_str(), argv);
    ::_exit(127);
  }
  ::close(in_p[0]); ::close(out_p[1]);

  auto read_exact = [&](std::size_t n) -> Bytes {
    Bytes out(n);
    std::size_t got = 0;
    while (got < n) {
      const ssize_t r = ::read(out_p[0], out.data() + got, n - got);
      if (r > 0) got += static_cast<std::size_t>(r);
      else if (r < 0 && errno == EINTR) continue;
      else throw std::runtime_error("short read from reverse fixture");
    }
    return out;
  };

  const Bytes kem_pk = read_exact(1184);
  const Bytes sig_pk = read_exact(1952);
  const Bytes sig = read_exact(3309);
  expect(VerificationKey::import_raw(sig_pk).verify(kMsg, kCtx, sig), "reverse sig verify");

  const auto enc = KemPublic::import_raw(kem_pk).encapsulate();
  const auto key = hkdf_sha384(enc.shared.view(), {}, kInfo, 32);
  const auto nonce = random_secret(12);
  const auto ct = seal(key.view(), nonce.view(), kAad, kPlain);

  Bytes reply;
  reply.insert(reply.end(), enc.ciphertext.begin(), enc.ciphertext.end());
  reply.insert(reply.end(), nonce.view().begin(), nonce.view().end());
  reply.insert(reply.end(), ct.ciphertext.begin(), ct.ciphertext.end());
  reply.insert(reply.end(), ct.tag.begin(), ct.tag.end());
  std::size_t off = 0;
  while (off < reply.size()) {
    const ssize_t n = ::write(in_p[1], reply.data() + off, reply.size() - off);
    if (n > 0) off += static_cast<std::size_t>(n);
    else if (n < 0 && errno == EINTR) continue;
    else break;
  }
  ::close(in_p[1]);
  ::close(out_p[0]);
  int st = 0;
  while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
  expect(WIFEXITED(st) && WEXITSTATUS(st) == 0, "reverse fixture exited 0");
}
#endif

}  // namespace

int main(int argc, char** argv) {
  try {
    // 1. In-process cross-context, wrong-message, zeroed-signature, and full wire roundtrip
    //    (runs identically on Windows, Linux, and macOS).
    const auto kem = KemPrivate::generate();
    const auto signer = SigningKey::generate();
    const Bytes kem_pk = kem.export_public();
    const Bytes sig_pk = signer.export_public();
    const auto sig = signer.sign(kMsg, kCtx);
    const auto vk = VerificationKey::import_raw(sig_pk);

    expect(vk.verify(kMsg, kCtx, sig), "valid ML-DSA-65 signature with embedded NUL");
    expect(!vk.verify(kMsg, lit("other"), sig), "wrong context rejected");
    expect(!vk.verify(lit("other"), kCtx, sig), "wrong message rejected");
    const Signature zero_sig{};
    expect(!vk.verify(kMsg, kCtx, zero_sig), "zeroed signature rejected");

    const auto enc = KemPublic::import_raw(kem_pk).encapsulate();
    const auto shared = kem.decapsulate(enc.ciphertext);
    const auto key = hkdf_sha384(shared.view(), {}, kInfo, 32);
    const auto nonce = random_secret(12);
    const auto ct = seal(key.view(), nonce.view(), kAad, kPlain);
    const auto recovered = open(key.view(), nonce.view(), kAad, ct.ciphertext, ct.tag);
    expect(std::ranges::equal(recovered.view(), kPlain), "KEM+HKDF+GCM roundtrip");
    bool bad_aad = false;
    try {
      (void)open(key.view(), nonce.view(), lit("other"), ct.ciphertext, ct.tag);
    } catch (const std::exception&) {
      bad_aad = true;
    }
    expect(bad_aad, "wrong AAD rejected");

#ifndef _WIN32
    // 2. Cross-process binary pipe checks against sealed-profile-fixture (if provided).
    if (argc >= 2) {
      const std::string exe = argv[1];
      Bytes pub_data;
      pub_data.insert(pub_data.end(), kem_pk.begin(), kem_pk.end());
      pub_data.insert(pub_data.end(), sig_pk.begin(), sig_pk.end());
      pub_data.insert(pub_data.end(), sig.begin(), sig.end());

      const auto fwd = run_pipe(exe, pub_data);
      expect(fwd.code == 0, "forward fixture exit 0");
      expect(fwd.out.size() == 1088 + 12 + kPlain.size() + 16, "forward output exact length");
      const auto f_shared = kem.decapsulate(View(fwd.out.data(), 1088));
      const auto f_key = hkdf_sha384(f_shared.view(), {}, kInfo, 32);
      const View f_nonce(fwd.out.data() + 1088, 12);
      const View f_ct(fwd.out.data() + 1100, kPlain.size());
      const View f_tag(fwd.out.data() + 1100 + kPlain.size(), 16);
      const auto f_plain = open(f_key.view(), f_nonce, kAad, f_ct, f_tag);
      expect(std::ranges::equal(f_plain.view(), kPlain), "forward plaintext match");

      run_reverse_pipe(exe);

      // Negative cases: wrong context, wrong message, zeroed sig, empty, short, trailing byte.
      const auto wrong_ctx = signer.sign(kMsg, lit("other"));
      const auto wrong_msg = signer.sign(lit("other"), kCtx);
      for (const Signature& bad_sig : {wrong_ctx, wrong_msg, zero_sig}) {
        Bytes bad;
        bad.insert(bad.end(), kem_pk.begin(), kem_pk.end());
        bad.insert(bad.end(), sig_pk.begin(), sig_pk.end());
        bad.insert(bad.end(), bad_sig.begin(), bad_sig.end());
        const auto r = run_pipe(exe, bad);
        expect(r.code != 0 && r.out.empty() && r.err.find("signature rejected") != std::string::npos,
               "bad signature rejected by fixture");
      }
      Bytes truncated(pub_data.begin(), pub_data.end() - 1);
      Bytes trailing = pub_data;
      trailing.push_back(0);
      for (const Bytes& bad_len : {Bytes{}, truncated, trailing}) {
        const auto r = run_pipe(exe, bad_len);
        expect(r.code != 0 && r.out.empty(), "bad length rejected by fixture");
      }
    }
#else
    (void)argc;
    (void)argv;
#endif

    std::cout << "native-profile-wire-ok\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "FAIL: " << e.what() << '\n';
    return 1;
  }
}
