#include "sealed/streaming_files.hpp"

#include <array>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#if defined(__unix__) || defined(__APPLE__)
#include <fcntl.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;
using namespace sealed::streaming_files;

namespace {

void check(bool cond, const char* msg) {
  if (!cond) {
    std::cerr << "FAIL: " << msg << '\n';
    std::exit(1);
  }
}

template <typename Fn>
void expect_throw(Fn&& fn, const char* msg) {
  try {
    fn();
  } catch (const Error&) {
    return;
  } catch (const std::exception&) {
    return;
  }
  std::cerr << "FAIL (expected throw): " << msg << '\n';
  std::exit(1);
}

void write_pattern_file(const fs::path& p, std::size_t bytes, std::uint64_t seed) {
  std::ofstream out(p, std::ios::binary | std::ios::trunc);
  check(static_cast<bool>(out), "open pattern file");
  std::vector<Byte> buf(std::min<std::size_t>(bytes, 256 * 1024));
  std::uint64_t s = seed ^ 0x9e3779b97f4a7c15ULL;
  std::size_t rem = bytes;
  while (rem > 0) {
    const std::size_t n = std::min(rem, buf.size());
    for (std::size_t i = 0; i < n; ++i) {
      s ^= s << 13;
      s ^= s >> 7;
      s ^= s << 17;
      buf[i] = static_cast<Byte>(s & 0xffU);
    }
    out.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(n));
    rem -= n;
  }
  out.close();
  check(static_cast<bool>(out), "close pattern file");
}

std::string read_text(const fs::path& p) {
  std::ifstream in(p, std::ios::binary);
  check(static_cast<bool>(in), "read_text open");
  return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void append_bytes(const fs::path& p, const std::vector<Byte>& extra) {
  std::ofstream out(p, std::ios::binary | std::ios::app);
  check(static_cast<bool>(out), "append open");
  out.write(reinterpret_cast<const char*>(extra.data()), static_cast<std::streamsize>(extra.size()));
  out.close();
  check(static_cast<bool>(out), "append close");
}

void flip_byte(const fs::path& p, std::uint64_t offset) {
  std::fstream f(p, std::ios::binary | std::ios::in | std::ios::out);
  check(static_cast<bool>(f), "flip open");
  f.seekg(static_cast<std::streamoff>(offset));
  char c = 0;
  f.read(&c, 1);
  check(f.gcount() == 1, "flip read");
  c ^= 0x01;
  f.seekp(static_cast<std::streamoff>(offset));
  f.write(&c, 1);
  f.close();
  check(static_cast<bool>(f), "flip close");
}

void test_boundary_sizes(const fs::path& root, const StreamOptions& enc_opts,
                         const StreamOptions& dec_opts, const char* label) {
  const std::vector<std::size_t> sizes = {
      0,
      1,
      4096,
      kTinkFirstPlaintextSegmentBytes - 1,
      kTinkFirstPlaintextSegmentBytes,
      kTinkFirstPlaintextSegmentBytes + 1,
      kTinkFirstPlaintextSegmentBytes + kTinkPlaintextSegmentBytes,
      2U * 1024U * 1024U + 512U * 1024U + 137U,
  };
  for (std::size_t idx = 0; idx < sizes.size(); ++idx) {
    const std::size_t sz = sizes[idx];
    auto case_dir = root / (std::string("case-") + label + "-" + std::to_string(idx));
    fs::create_directories(case_dir);
    auto src = case_dir / "src.bin";
    auto ct = case_dir / "obj.ct";
    auto out = case_dir / "out.bin";
    write_pattern_file(src, sz, 1000 + idx);
    std::uint64_t src_sz = 0;
    const auto src_hash = hash_file_streaming(src, &src_sz);
    check(src_sz == sz, "src size");

    auto key = fresh_object_key();
    auto id = fresh_object_id();
    auto aad = object_associated_data(id);
    tink_encrypt_file(src, ct, key, aad, enc_opts);
    tink_decrypt_file(ct, out, key, aad, dec_opts);

    std::uint64_t out_sz = 0;
    const auto out_hash = hash_file_streaming(out, &out_sz);
    check(out_sz == sz && out_hash == src_hash, "roundtrip digest match");
  }
}

}  // namespace

int main(int argc, char** argv) {
  const fs::path root = (argc > 1) ? fs::path(argv[1]) : fs::temp_directory_path() / "sealed-streaming-files-test";
  std::error_code ec;
  fs::remove_all(root, ec);
  fs::create_directories(root);

  StreamOptions opts{};
  opts.backend = StreamBackend::OpenSSLStreaming;
  opts.stripe_chunk_bytes = 16384;  // Small chunk for multi-stripe tests in fast CI

  // 1. Tink AES256_GCM_HKDF_1MB boundary sizes (empty, 1B, exact segment boundaries, multi-segment).
  test_boundary_sizes(root, opts, opts, "openssl");

  // 2. Full seal_and_shard + all 10 C(5,3) combinations + shard repair + amplification check.
  {
    auto src = root / "payload.bin";
    write_pattern_file(src, 2U * 1024U * 1024U + 12345U, 42);
    const auto src_hash = hash_file_streaming(src);
    const auto key = fresh_object_key();
    const auto id = fresh_object_id();
    auto obj_dir = root / "sealed-obj";

    auto manifest = seal_and_shard(obj_dir, id, key, src, opts);
    check(manifest.plaintext_size == 2U * 1024U * 1024U + 12345U, "manifest plain size");
    check(manifest.plaintext_sha256 == src_hash, "manifest plain hash");
    auto amp = compute_amplification(manifest);
    check(amp.shard_ratio > 1.60 && amp.shard_ratio < 1.80, "3-of-5 amplification near 1.67x");

    // Refuses resealing into existing directory.
    expect_throw([&] { (void)seal_and_shard(obj_dir, id, key, src, opts); },
                 "refuse reseal existing dir");

    // Direct open.
    auto direct_out = root / "direct.bin";
    (void)open_sealed(obj_dir, key, direct_out, opts);
    check(hash_file_streaming(direct_out) == src_hash, "direct open hash");

    // All 10 C(5,3) combinations.
    const std::array<std::array<int, 3>, 10> combos = {{
        {0, 1, 2}, {0, 1, 3}, {0, 1, 4}, {0, 2, 3}, {0, 2, 4},
        {0, 3, 4}, {1, 2, 3}, {1, 2, 4}, {1, 3, 4}, {2, 3, 4},
    }};
    for (std::size_t c = 0; c < combos.size(); ++c) {
      auto rec_out = root / ("rec-" + std::to_string(c) + ".bin");
      (void)reconstruct_and_open(obj_dir / "shards", obj_dir / "manifest.bin", key, combos[c],
                                 rec_out, opts);
      check(hash_file_streaming(rec_out) == src_hash, "RS 3-of-5 combination hash");
    }

    // Delete 2 shards (0 and 2), repair from {1, 3, 4}, then reconstruct using {0, 2, 4}.
    const auto s0_orig = hash_file_streaming(obj_dir / "shards" / "shard-0.bin");
    const auto s2_orig = hash_file_streaming(obj_dir / "shards" / "shard-2.bin");
    fs::remove(obj_dir / "shards" / "shard-0.bin");
    fs::remove(obj_dir / "shards" / "shard-2.bin");
    const std::array<int, 3> survivors = {1, 3, 4};
    repair_missing_shards(obj_dir / "shards", obj_dir / "manifest.bin", key, survivors);
    check(hash_file_streaming(obj_dir / "shards" / "shard-0.bin") == s0_orig, "repaired shard 0");
    check(hash_file_streaming(obj_dir / "shards" / "shard-2.bin") == s2_orig, "repaired shard 2");
    const std::array<int, 3> repaired_set = {0, 2, 4};
    auto repaired_out = root / "repaired-open.bin";
    (void)reconstruct_and_open(obj_dir / "shards", obj_dir / "manifest.bin", key, repaired_set,
                               repaired_out, opts);
    check(hash_file_streaming(repaired_out) == src_hash, "open from repaired shards");

    // Existing destination preservation on failure (wrong key).
    auto existing_dest = root / "precious.txt";
    {
      std::ofstream f(existing_dest, std::ios::binary | std::ios::trunc);
      f << "do-not-overwrite";
    }
    auto wrong_key = fresh_object_key();
    expect_throw([&] { (void)open_sealed(obj_dir, wrong_key, existing_dest, opts); },
                 "wrong key rejected");
    check(read_text(existing_dest) == "do-not-overwrite", "existing dest untouched on error");

    // Tampered shard rejected, destination preserved.
    flip_byte(obj_dir / "shards" / "shard-3.bin", 123);
    const std::array<int, 3> with_bad = {0, 1, 3};
    expect_throw(
        [&] {
          (void)reconstruct_and_open(obj_dir / "shards", obj_dir / "manifest.bin", key, with_bad,
                                     existing_dest, opts);
        },
        "tampered shard rejected");
    check(read_text(existing_dest) == "do-not-overwrite", "existing dest untouched on bad shard");
  }

  // 3. Ciphertext tamper, truncation, trailing bytes, wrong AAD, manifest tamper.
  {
    auto tdir = root / "tamper";
    fs::create_directories(tdir);
    auto src = tdir / "src.bin";
    write_pattern_file(src, 1200000, 99);
    auto key = fresh_object_key();
    auto id = fresh_object_id();
    auto aad = object_associated_data(id);
    auto ct = tdir / "valid.ct";
    tink_encrypt_file(src, ct, key, aad, opts);

    // Wrong AAD
    auto wrong_id = fresh_object_id();
    expect_throw(
        [&] { tink_decrypt_file(ct, tdir / "bad-aad.bin", key, object_associated_data(wrong_id), opts); },
        "wrong AAD");

    // Trailing 1 byte
    auto ct_trail1 = tdir / "trail1.ct";
    fs::copy_file(ct, ct_trail1);
    append_bytes(ct_trail1, {0x00});
    expect_throw([&] { tink_decrypt_file(ct_trail1, tdir / "out-trail1.bin", key, aad, opts); },
                 "trailing 1 byte rejected");

    // Trailing 16 bytes
    auto ct_trail16 = tdir / "trail16.ct";
    fs::copy_file(ct, ct_trail16);
    append_bytes(ct_trail16, std::vector<Byte>(16, 0xaa));
    expect_throw([&] { tink_decrypt_file(ct_trail16, tdir / "out-trail16.bin", key, aad, opts); },
                 "trailing 16 bytes rejected");

    // Truncated by 1 byte
    auto ct_trunc = tdir / "trunc.ct";
    fs::copy_file(ct, ct_trunc);
    fs::resize_file(ct_trunc, fs::file_size(ct_trunc) - 1);
    expect_throw([&] { tink_decrypt_file(ct_trunc, tdir / "out-trunc.bin", key, aad, opts); },
                 "truncated ciphertext rejected");

    // Flipped header byte (salt)
    auto ct_hdr = tdir / "hdr.ct";
    fs::copy_file(ct, ct_hdr);
    flip_byte(ct_hdr, 5);
    expect_throw([&] { tink_decrypt_file(ct_hdr, tdir / "out-hdr.bin", key, aad, opts); },
                 "tampered header rejected");

    // Flipped body byte
    auto ct_body = tdir / "body.ct";
    fs::copy_file(ct, ct_body);
    flip_byte(ct_body, 100);
    expect_throw([&] { tink_decrypt_file(ct_body, tdir / "out-body.bin", key, aad, opts); },
                 "tampered body rejected");

    // Manifest ceiling enforcement (4 GiB + 1 rejected).
    ObjectManifest fake_m{};
    fake_m.object_id = id;
    fake_m.plaintext_size = kMaxPlaintextBytes + 1;
    fake_m.ciphertext_size = kMaxPlaintextBytes + 100000;
    fake_m.stripe_chunk_bytes = kDefaultStripeChunkBytes;
    sign_manifest(fake_m, key);
    expect_throw([&] { verify_manifest(fake_m, key); }, "manifest > 4 GiB rejected");
  }

  // 4. Interrupted / resumable transfer & source mutation refusal.
  {
    auto rdir = root / "resumable";
    auto src = root / "resumable-src.bin";
    write_pattern_file(src, 300000, 777);
    const auto src_hash = hash_file_streaming(src);
    const auto key = fresh_object_key();
    const auto id = fresh_object_id();

    (void)seal_and_shard_resumable(rdir, id, key, src, opts, TransferPhase::Encrypted);
    auto cp = load_checkpoint(rdir);
    check(cp.phase == TransferPhase::Encrypted, "paused after Encrypted");
    check(!fs::exists(rdir / "ready"), "not ready before completion");

    // Resume cleanly.
    auto manifest = seal_and_shard_resumable(rdir, id, key, src, opts, TransferPhase::Completed);
    check(fs::exists(rdir / "ready"), "ready after resume");
    check(manifest.plaintext_sha256 == src_hash, "resumed manifest hash");
    auto out = root / "resumed-out.bin";
    (void)open_sealed(rdir, key, out, opts);
    check(hash_file_streaming(out) == src_hash, "resumed open hash");

    // Mutate source after interruption -> must refuse resume!
    auto rdir2 = root / "resumable-mutated";
    auto src2 = root / "resumable-src2.bin";
    write_pattern_file(src2, 200000, 888);
    const auto key2 = fresh_object_key();
    const auto id2 = fresh_object_id();
    (void)seal_and_shard_resumable(rdir2, id2, key2, src2, opts, TransferPhase::Encrypted);
    flip_byte(src2, 42);
    expect_throw(
        [&] { (void)seal_and_shard_resumable(rdir2, id2, key2, src2, opts, TransferPhase::Completed); },
        "mutated source refuses resume");
  }

#if defined(__unix__) || defined(__APPLE__)
  // 5. POSIX symlink refusal and sparse 4 GiB + 1 file ceiling enforcement.
  {
    auto sdir = root / "posix-checks";
    fs::create_directories(sdir);
    auto real_f = sdir / "real.bin";
    write_pattern_file(real_f, 128, 12);
    auto link_f = sdir / "link.bin";
    fs::create_symlink(real_f, link_f);
    auto key = fresh_object_key();
    auto id = fresh_object_id();
    auto aad = object_associated_data(id);
    expect_throw([&] { tink_encrypt_file(link_f, sdir / "out.ct", key, aad, opts); },
                 "symlink input refused");

    // Sparse file of exact size 4 GiB + 1 (0 disk blocks on APFS/ext4) must fail before I/O.
    auto over4g = sdir / "over-4gib.sparse";
    int fd = ::open(over4g.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd >= 0) {
      if (::ftruncate(fd, static_cast<off_t>(kMaxPlaintextBytes + 1ULL)) == 0) {
        ::close(fd);
        expect_throw([&] { tink_encrypt_file(over4g, sdir / "over.ct", key, aad, opts); },
                     "4 GiB + 1 file refused");
      } else {
        ::close(fd);
      }
      fs::remove(over4g, ec);
    }
  }

  // 6. Optional bidirectional cross-interop with real upstream Tink C++ helper binary.
  if (const char* helper_env = std::getenv("SEALED_TINK_HELPER_BIN");
      helper_env && helper_env[0] != '\0') {
    StreamOptions tink_opts = opts;
    tink_opts.backend = StreamBackend::TinkHelperProcess;
    tink_opts.tink_helper_path = helper_env;

    // OpenSSL encrypt -> real Tink C++ decrypt
    test_boundary_sizes(root, opts, tink_opts, "openssl-to-tink");
    // Real Tink C++ encrypt -> OpenSSL decrypt
    test_boundary_sizes(root, tink_opts, opts, "tink-to-openssl");
    // Real Tink C++ encrypt -> real Tink C++ decrypt
    test_boundary_sizes(root, tink_opts, tink_opts, "tink-to-tink");

    // Verify real Tink helper rejects trailing byte after final segment!
    auto tdir = root / "tink-trailing";
    fs::create_directories(tdir);
    auto src = tdir / "src.bin";
    write_pattern_file(src, kTinkFirstPlaintextSegmentBytes, 555);
    auto key = fresh_object_key();
    auto id = fresh_object_id();
    auto aad = object_associated_data(id);
    auto ct = tdir / "exact.ct";
    tink_encrypt_file(src, ct, key, aad, tink_opts);
    append_bytes(ct, {0x42});
    expect_throw([&] { tink_decrypt_file(ct, tdir / "bad.bin", key, aad, tink_opts); },
                 "Tink helper rejects trailing byte after exact final segment");
    std::cout << "tink-helper-bidirectional-interop-ok\n";
  }
#endif

  fs::remove_all(root, ec);
  std::cout << "streaming-files-engine-ok\n";
  return 0;
}
