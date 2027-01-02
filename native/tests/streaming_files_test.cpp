#include "sealed/streaming_files.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

#if defined(__unix__) || defined(__APPLE__)
#include <fcntl.h>
#include <sys/wait.h>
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

Bytes read_all_bytes(const fs::path& p) {
  std::ifstream in(p, std::ios::binary);
  check(static_cast<bool>(in), "read_all_bytes open");
  return Bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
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

std::string to_hex(View v) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string s;
  s.reserve(v.size() * 2);
  for (Byte b : v) {
    s.push_back(kHex[(b >> 4) & 0x0f]);
    s.push_back(kHex[b & 0x0f]);
  }
  return s;
}

Bytes from_hex(std::string_view hex) {
  check(hex.size() % 2 == 0, "hex even length");
  auto nibble = [](char c) -> Byte {
    if (c >= '0' && c <= '9') return static_cast<Byte>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<Byte>(10 + (c - 'a'));
    if (c >= 'A' && c <= 'F') return static_cast<Byte>(10 + (c - 'A'));
    std::exit(2);
  };
  Bytes out(hex.size() / 2);
  for (std::size_t i = 0; i < out.size(); ++i) {
    out[i] = static_cast<Byte>((nibble(hex[2 * i]) << 4) | nibble(hex[2 * i + 1]));
  }
  return out;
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

#if defined(__unix__) || defined(__APPLE__)
// Subprocess helper mode for real abrupt process termination (_Exit(71)) crash tests.
int run_crash_child(int argc, char** argv) {
  // Usage: --crash-child <mode> <work_dir> <src_or_shard_dir> <id_hex> <key_hex>
  if (argc != 7) return 64;
  const std::string_view mode = argv[2];
  const fs::path work_dir = argv[3];
  const fs::path src_or_obj = argv[4];
  const auto id_bytes = from_hex(argv[5]);
  const auto key_bytes = from_hex(argv[6]);
  check(id_bytes.size() == 16 && key_bytes.size() == 32, "child id/key lengths");
  ObjectId id{};
  std::copy_n(id_bytes.begin(), 16, id.begin());

  StreamOptions opts{};
  opts.backend = StreamBackend::OpenSSLStreaming;
  opts.stripe_chunk_bytes = 16384;

  if (mode == "after-encrypt") {
    (void)seal_and_shard_resumable(work_dir, id, key_bytes, src_or_obj, opts,
                                   TransferPhase::Encrypted);
    std::_Exit(71);
  }
  if (mode == "after-shard") {
    (void)seal_and_shard_resumable(work_dir, id, key_bytes, src_or_obj, opts,
                                   TransferPhase::Sharded);
    std::_Exit(71);
  }
  if (mode == "mid-download") {
    auto manifest = read_manifest_file(src_or_obj / "manifest.bin", key_bytes);
    auto dl = ResumableEncryptedDownload::open_or_create(work_dir, manifest, key_bytes);
    // Download shard 0 completely, shard 1 halfway, then abruptly terminate!
    auto s0 = read_all_bytes(src_or_obj / "shards" / "shard-0.bin");
    dl.append_shard_chunk(0, 0, s0);
    auto s1 = read_all_bytes(src_or_obj / "shards" / "shard-1.bin");
    const std::size_t half = s1.size() / 2;
    dl.append_shard_chunk(1, 0, View(s1.data(), half));
    std::_Exit(71);
  }
  return 65;
}

int spawn_crash_child(const char* self_exe, const char* mode, const fs::path& work_dir,
                      const fs::path& src_or_obj, const ObjectId& id, const ObjectKey& key) {
  const std::string work_s = work_dir.string();
  const std::string src_s = src_or_obj.string();
  const std::string id_hex = to_hex(id);
  const std::string key_hex = to_hex(key);
  pid_t pid = ::fork();
  check(pid >= 0, "fork crash child");
  if (pid == 0) {
    char* const argv[] = {
        const_cast<char*>(self_exe),
        const_cast<char*>("--crash-child"),
        const_cast<char*>(mode),
        const_cast<char*>(work_s.c_str()),
        const_cast<char*>(src_s.c_str()),
        const_cast<char*>(id_hex.c_str()),
        const_cast<char*>(key_hex.c_str()),
        nullptr,
    };
    ::execv(self_exe, argv);
    std::_Exit(127);
  }
  int status = 0;
  while (::waitpid(pid, &status, 0) < 0) {
  }
  check(WIFEXITED(status), "crash child exited normally via _Exit");
  return WEXITSTATUS(status);
}
#endif

}  // namespace

int main(int argc, char** argv) {
#if defined(__unix__) || defined(__APPLE__)
  if (argc >= 2 && std::string_view(argv[1]) == "--crash-child") {
    return run_crash_child(argc, argv);
  }
#endif

  const fs::path root = (argc > 1) ? fs::path(argv[1])
                                   : fs::temp_directory_path() / "sealed-streaming-files-test";
  std::error_code ec;
  fs::remove_all(root, ec);
  fs::create_directories(root);

  StreamOptions opts{};
  opts.backend = StreamBackend::OpenSSLStreaming;
  opts.stripe_chunk_bytes = 16384;  // Small chunk for multi-stripe tests in fast CI

  // 1. Tink AES256_GCM_HKDF_1MB boundary sizes (empty, 1B, exact segment boundaries, multi-segment).
  test_boundary_sizes(root, opts, opts, "openssl");

  // 2. Full seal_and_shard + all 10 C(5,3) combinations + shard repair + PublishPolicy checks.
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
    // Re-sign inconsistent layouts to exercise shape checks independently of the MAC.
    auto refuse = [&](auto edit) {
      auto bad = manifest;
      edit(bad);
      sign_manifest(bad, key);
      expect_throw([&] { verify_manifest(bad, key); }, "inconsistent authenticated layout");
    };
    refuse([](auto& m) { ++m.ciphertext_size; });
    refuse([](auto& m) { --m.stripe_count; });
    refuse([](auto& m) { ++m.stripe_count; });
    refuse([](auto& m) { m.stripe_count = UINT64_MAX; });
    refuse([](auto& m) { ++m.shard_sizes.back(); });
    auto amp = compute_amplification(manifest);
    check(amp.shard_ratio > 1.60 && amp.shard_ratio < 1.80, "3-of-5 amplification near 1.67x");

    // Refuses resealing into existing directory.
    expect_throw([&] { (void)seal_and_shard(obj_dir, id, key, src, opts); },
                 "refuse reseal existing dir");

    // Direct open (default NoClobber into fresh destination).
    auto direct_out = root / "direct.bin";
    (void)open_sealed(obj_dir, key, direct_out, opts);
    check(hash_file_streaming(direct_out) == src_hash, "direct open hash");

    // PublishPolicy::NoClobber (default) refuses overwriting existing destination!
    auto existing_dest = root / "precious.txt";
    {
      std::ofstream f(existing_dest, std::ios::binary | std::ios::trunc);
      f << "do-not-overwrite";
    }
    expect_throw([&] { (void)open_sealed(obj_dir, key, existing_dest, opts); },
                 "NoClobber refuses overwriting existing file");
    check(read_text(existing_dest) == "do-not-overwrite", "NoClobber preserved existing file");

    // Wrong key with OverwriteAuthorized still preserves existing destination!
    StreamOptions overwrite_opts = opts;
    overwrite_opts.publish_policy = PublishPolicy::OverwriteAuthorized;
    auto wrong_key = fresh_object_key();
    expect_throw([&] { (void)open_sealed(obj_dir, wrong_key, existing_dest, overwrite_opts); },
                 "wrong key rejected under OverwriteAuthorized");
    check(read_text(existing_dest) == "do-not-overwrite",
          "existing dest untouched on wrong key");

    // Explicitly authorized overwrite replaces destination atomically.
    (void)open_sealed(obj_dir, key, existing_dest, overwrite_opts);
    check(hash_file_streaming(existing_dest) == src_hash,
          "OverwriteAuthorized atomically replaced destination");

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
    {
      auto one = read_all_bytes(obj_dir / "shards" / "shard-1.bin");
      auto three = read_all_bytes(obj_dir / "shards" / "shard-3.bin");
      auto four = read_all_bytes(obj_dir / "shards" / "shard-4.bin");
      const std::array<View, 3> buffers{one, three, four};
      auto ram = reconstruct_in_memory(buffers, manifest, key, survivors);
      check(sealed::crypto::sha256(ram.view()) == src_hash, "volatile read verified");
      auto changed = manifest;
      changed.plaintext_size--;
      expect_throw([&] { (void)reconstruct_in_memory(buffers, changed, key, survivors); },
                   "modified manifest refused in memory");
      expect_throw([&] { (void)reconstruct_in_memory(buffers, manifest, wrong_key, survivors); },
                   "incorrect volatile key refused");
      three.at(0) ^= 1;
      expect_throw([&] { (void)reconstruct_in_memory(buffers, manifest, key, survivors); },
                   "corrupted volatile shard refused");
    }
    repair_missing_shards(obj_dir / "shards", obj_dir / "manifest.bin", key, survivors);
    check(hash_file_streaming(obj_dir / "shards" / "shard-0.bin") == s0_orig, "repaired shard 0");
    check(hash_file_streaming(obj_dir / "shards" / "shard-2.bin") == s2_orig, "repaired shard 2");
    const std::array<int, 3> repaired_set = {0, 2, 4};
    auto repaired_out = root / "repaired-open.bin";
    (void)reconstruct_and_open(obj_dir / "shards", obj_dir / "manifest.bin", key, repaired_set,
                               repaired_out, opts);
    check(hash_file_streaming(repaired_out) == src_hash, "open from repaired shards");

    // Tampered shard rejected, destination preserved.
    auto bad_shard_dest = root / "bad-shard-dest.txt";
    {
      std::ofstream f(bad_shard_dest, std::ios::binary | std::ios::trunc);
      f << "preserve-me";
    }
    flip_byte(obj_dir / "shards" / "shard-3.bin", 123);
    const std::array<int, 3> with_bad = {0, 1, 3};
    expect_throw(
        [&] {
          (void)reconstruct_and_open(obj_dir / "shards", obj_dir / "manifest.bin", key, with_bad,
                                     bad_shard_dest, overwrite_opts);
        },
        "tampered shard rejected");
    check(read_text(bad_shard_dest) == "preserve-me", "existing dest untouched on bad shard");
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

    auto wrong_id = fresh_object_id();
    expect_throw(
        [&] {
          tink_decrypt_file(ct, tdir / "bad-aad.bin", key, object_associated_data(wrong_id), opts);
        },
        "wrong AAD");

    auto ct_trail1 = tdir / "trail1.ct";
    fs::copy_file(ct, ct_trail1);
    append_bytes(ct_trail1, {0x00});
    expect_throw([&] { tink_decrypt_file(ct_trail1, tdir / "out-trail1.bin", key, aad, opts); },
                 "trailing 1 byte rejected");

    auto ct_trail16 = tdir / "trail16.ct";
    fs::copy_file(ct, ct_trail16);
    append_bytes(ct_trail16, std::vector<Byte>(16, 0xaa));
    expect_throw([&] { tink_decrypt_file(ct_trail16, tdir / "out-trail16.bin", key, aad, opts); },
                 "trailing 16 bytes rejected");

    auto ct_trunc = tdir / "trunc.ct";
    fs::copy_file(ct, ct_trunc);
    fs::resize_file(ct_trunc, fs::file_size(ct_trunc) - 1);
    expect_throw([&] { tink_decrypt_file(ct_trunc, tdir / "out-trunc.bin", key, aad, opts); },
                 "truncated ciphertext rejected");

    auto ct_hdr = tdir / "hdr.ct";
    fs::copy_file(ct, ct_hdr);
    flip_byte(ct_hdr, 5);
    expect_throw([&] { tink_decrypt_file(ct_hdr, tdir / "out-hdr.bin", key, aad, opts); },
                 "tampered header rejected");

    auto ct_body = tdir / "body.ct";
    fs::copy_file(ct, ct_body);
    flip_byte(ct_body, 100);
    expect_throw([&] { tink_decrypt_file(ct_body, tdir / "out-body.bin", key, aad, opts); },
                 "tampered body rejected");

    ObjectManifest fake_m{};
    fake_m.object_id = id;
    fake_m.plaintext_size = kMaxPlaintextBytes + 1;
    fake_m.ciphertext_size = kMaxPlaintextBytes + 100000;
    fake_m.stripe_chunk_bytes = kDefaultStripeChunkBytes;
    sign_manifest(fake_m, key);
    expect_throw([&] { verify_manifest(fake_m, key); }, "manifest > 4 GiB rejected");
  }

  // 4. Authenticated TransferCheckpoint, corrupted object.ct refusal, missing checkpoint refusal,
  //    and mutated source refusal.
  {
    auto rdir = root / "resumable";
    auto src = root / "resumable-src.bin";
    write_pattern_file(src, 300000, 777);
    const auto src_hash = hash_file_streaming(src);
    const auto key = fresh_object_key();
    const auto id = fresh_object_id();

    (void)seal_and_shard_resumable(rdir, id, key, src, opts, TransferPhase::Encrypted);
    auto cp = load_checkpoint(rdir, key);
    check(cp.phase == TransferPhase::Encrypted, "paused after Encrypted");
    check(cp.ciphertext_size > 0 && cp.ciphertext_sha256 == hash_file_streaming(rdir / "object.ct"),
          "authenticated checkpoint binds committed object.ct digest");
    check(!fs::exists(rdir / "ready"), "not ready before completion");

    // Wrong key fails checkpoint HMAC verification.
    auto wrong_key = fresh_object_key();
    expect_throw([&] { (void)load_checkpoint(rdir, wrong_key); },
                 "wrong key rejected on checkpoint load");

    // Tampered checkpoint.bin fails HMAC verification!
    auto rdir_bad_ckpt = root / "resumable-bad-ckpt";
    fs::copy(rdir, rdir_bad_ckpt, fs::copy_options::recursive);
    flip_byte(rdir_bad_ckpt / "checkpoint.bin", 25);
    expect_throw(
        [&] {
          (void)seal_and_shard_resumable(rdir_bad_ckpt, id, key, src, opts,
                                         TransferPhase::Completed);
        },
        "tampered checkpoint HMAC rejected");

    // Corrupted object.ct before resume fails closed (refuses blind reuse)!
    auto rdir_bad_ct = root / "resumable-bad-ct";
    fs::copy(rdir, rdir_bad_ct, fs::copy_options::recursive);
    flip_byte(rdir_bad_ct / "object.ct", 64);
    expect_throw(
        [&] {
          (void)seal_and_shard_resumable(rdir_bad_ct, id, key, src, opts,
                                         TransferPhase::Completed);
        },
        "corrupted object.ct refused on resume");

    // Missing checkpoint.bin in populated work_dir fails closed!
    auto rdir_no_ckpt = root / "resumable-no-ckpt";
    fs::copy(rdir, rdir_no_ckpt, fs::copy_options::recursive);
    fs::remove(rdir_no_ckpt / "checkpoint.bin");
    expect_throw(
        [&] {
          (void)seal_and_shard_resumable(rdir_no_ckpt, id, key, src, opts,
                                         TransferPhase::Completed);
        },
        "missing checkpoint in populated work_dir refused");

    // Clean resume succeeds!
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
        [&] {
          (void)seal_and_shard_resumable(rdir2, id2, key2, src2, opts, TransferPhase::Completed);
        },
        "mutated source refuses resume");
  }

  // 5. ResumableEncryptedDownload: chunked encrypted partials, corrupt partial purge & retry,
  //    crash-tail trim, tampered download.ckpt refusal, zero plaintext partials!
  {
    auto src = root / "dl-src.bin";
    write_pattern_file(src, 350000, 31415);
    const auto src_hash = hash_file_streaming(src);
    const auto key = fresh_object_key();
    const auto id = fresh_object_id();
    auto src_obj = root / "dl-source-obj";
    auto manifest = seal_and_shard(src_obj, id, key, src, opts);

    auto dl_dir = root / "dl-stage";
    auto s0 = read_all_bytes(src_obj / "shards" / "shard-0.bin");
    auto s2 = read_all_bytes(src_obj / "shards" / "shard-2.bin");
    auto s4 = read_all_bytes(src_obj / "shards" / "shard-4.bin");

    {
      auto dl = ResumableEncryptedDownload::open_or_create(dl_dir, manifest, key);
      // Stream shard 0 in 13 KiB chunks; stop halfway!
      std::size_t off = 0;
      const std::size_t stop_at = s0.size() / 2;
      while (off < stop_at) {
        const std::size_t take = std::min<std::size_t>(13312, stop_at - off);
        dl.append_shard_chunk(0, off, View(s0.data() + off, take));
        off += take;
      }
      check(dl.shard_offset(0) == stop_at && !dl.shard_verified(0),
            "partial encrypted shard offset persisted");
      // Simulate uncommitted trailing bytes left on disk by a crash between write() and ckpt!
      append_bytes(dl_dir / "shards" / "shard-0.bin.part", {0xde, 0xad, 0xbe, 0xef});
    }

    // Reopen -> trims uncommitted crash tail back to exact checkpoint offset and resumes!
    {
      auto dl = ResumableEncryptedDownload::open_or_create(dl_dir, manifest, key);
      const auto resume_off = dl.shard_offset(0);
      check(resume_off == s0.size() / 2, "reopen preserved exact checkpoint offset");
      check(fs::file_size(dl_dir / "shards" / "shard-0.bin.part") == resume_off,
            "reopen trimmed uncommitted crash tail on .part");
      dl.append_shard_chunk(0, resume_off, View(s0.data() + resume_off, s0.size() - resume_off));
      check(dl.shard_verified(0) && dl.verified_shard_count() == 1,
            "shard 0 verified and committed after resume");

      // Feed corrupted shard 2 -> must reject on final byte, purge corrupt .part, reset offset=0!
      auto s2_bad = s2;
      s2_bad[17] ^= 0xff;
      expect_throw([&] { dl.append_shard_chunk(2, 0, s2_bad); },
                   "corrupted downloaded shard rejected and purged");
      check(dl.shard_offset(2) == 0 && !dl.shard_verified(2) &&
                !fs::exists(dl_dir / "shards" / "shard-2.bin.part"),
            "corrupted shard .part purged and offset reset to 0");

      // Re-download clean shard 2 and shard 4 -> 3 verified shards!
      dl.append_shard_chunk(2, 0, s2);
      dl.append_shard_chunk(4, 0, s4);
      check(dl.verified_shard_count() == 3, "3 encrypted shards verified");

      auto dl_out = root / "dl-recovered.bin";
      (void)dl.finalize_and_open(dl_out, opts);
      check(hash_file_streaming(dl_out) == src_hash, "resumable download recovered exact plaintext");
    }

    // The user may choose an occupied name after a download has completed.
    // A refused export must leave the verified shards reusable after reopening.
    const auto exports = root / "dl-exports";
    fs::create_directory(exports);
    const auto occupied = exports / "existing.bin";
    write_pattern_file(occupied, 123, 77);
    const auto original = read_all_bytes(occupied);
    const auto checkpoint = read_all_bytes(dl_dir / "download.ckpt");
    const auto export_count = [&] {
      return std::distance(fs::directory_iterator(exports), fs::directory_iterator{});
    };
    {
      auto dl = ResumableEncryptedDownload::open_or_create(dl_dir, manifest, key);
      bool refused = false;
      try {
        (void)dl.finalize_and_open(occupied, opts);
      } catch (const Error& e) {
        refused = std::string_view(e.what()).find("NoClobber") != std::string_view::npos;
      }
      check(refused && read_all_bytes(occupied) == original && export_count() == 1,
            "occupied export refused without modifying the file or leaving staging files");
      check(read_all_bytes(dl_dir / "download.ckpt") == checkpoint,
            "refused export preserves the download checkpoint");
    }
    {
      auto dl = ResumableEncryptedDownload::open_or_create(dl_dir, manifest, key);
      check(dl.verified_shard_count() == 3 && dl.shard_verified(0) && dl.shard_verified(2) &&
                dl.shard_verified(4) && export_count() == 1,
            "reopen retains the three verified shards without exporting");
      const auto fresh = exports / "chosen.bin";
      (void)dl.finalize_and_open(fresh, opts);
      check(hash_file_streaming(fresh) == src_hash && read_all_bytes(occupied) == original &&
                export_count() == 2,
            "explicit export to a fresh name succeeds without downloading again");
    }

    // Tampered download.ckpt fails closed!
    flip_byte(dl_dir / "download.ckpt", 10);
    expect_throw([&] { (void)ResumableEncryptedDownload::open_or_create(dl_dir, manifest, key); },
                 "tampered download.ckpt HMAC rejected");
  }

#if defined(__unix__) || defined(__APPLE__)
  // 6. Real subprocess abrupt-exit (_Exit(71)) crash-and-restart recovery across phases!
  {
    auto crash_root = root / "subprocess-crash";
    fs::create_directories(crash_root);
    auto src = crash_root / "src.bin";
    write_pattern_file(src, 420000, 9001);
    const auto src_hash = hash_file_streaming(src);
    const auto key = fresh_object_key();
    const auto id = fresh_object_id();

    // 6a. Subprocess exits abruptly right after Encrypted commit -> parent resumes to Completed!
    auto w1 = crash_root / "w-after-enc";
    check(spawn_crash_child(argv[0], "after-encrypt", w1, src, id, key) == 71,
          "subprocess crashed with exit 71 after Encrypted");
    check(load_checkpoint(w1, key).phase == TransferPhase::Encrypted && !fs::exists(w1 / "ready"),
          "post-crash checkpoint at Encrypted");
    auto m1 = seal_and_shard_resumable(w1, id, key, src, opts, TransferPhase::Completed);
    check(fs::exists(w1 / "ready") && m1.plaintext_sha256 == src_hash,
          "recovered cleanly after Encrypted subprocess crash");

    // 6b. Subprocess exits abruptly right after Sharded commit -> parent verifies shards & commits!
    auto w2 = crash_root / "w-after-shard";
    const auto id2 = fresh_object_id();
    check(spawn_crash_child(argv[0], "after-shard", w2, src, id2, key) == 71,
          "subprocess crashed with exit 71 after Sharded");
    check(load_checkpoint(w2, key).phase == TransferPhase::Sharded && !fs::exists(w2 / "ready"),
          "post-crash checkpoint at Sharded");
    auto m2 = seal_and_shard_resumable(w2, id2, key, src, opts, TransferPhase::Completed);
    check(fs::exists(w2 / "ready") && m2.plaintext_sha256 == src_hash,
          "recovered cleanly after Sharded subprocess crash");

    // 6c. Subprocess exits abruptly halfway through encrypted shard download -> parent resumes!
    auto dl_work = crash_root / "dl-crash";
    check(spawn_crash_child(argv[0], "mid-download", dl_work, w1, id, key) == 71,
          "subprocess crashed with exit 71 mid-download");
    auto dl = ResumableEncryptedDownload::open_or_create(dl_work, m1, key);
    check(dl.shard_verified(0) && !dl.shard_verified(1) && dl.shard_offset(1) > 0,
          "post-crash encrypted partial download state exact");
    auto s1 = read_all_bytes(w1 / "shards" / "shard-1.bin");
    auto s3 = read_all_bytes(w1 / "shards" / "shard-3.bin");
    const auto off1 = dl.shard_offset(1);
    dl.append_shard_chunk(1, off1, View(s1.data() + off1, s1.size() - off1));
    dl.append_shard_chunk(3, 0, s3);
    auto recovered = crash_root / "dl-crash-recovered.bin";
    (void)dl.finalize_and_open(recovered, opts);
    check(hash_file_streaming(recovered) == src_hash,
          "resumed encrypted download after subprocess crash matches SHA-256");
  }

  // 7. POSIX symlink refusal and sparse 4 GiB + 1 file ceiling enforcement.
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

  // 8. Bidirectional cross-interop + TOCTOU-free digest reporting with real upstream Tink helper.
  if (const char* helper_env = std::getenv("SEALED_TINK_HELPER_BIN");
      helper_env && helper_env[0] != '\0') {
    StreamOptions tink_opts = opts;
    tink_opts.backend = StreamBackend::TinkHelperProcess;
    tink_opts.tink_helper_path = helper_env;

    test_boundary_sizes(root, opts, tink_opts, "openssl-to-tink");
    test_boundary_sizes(root, tink_opts, opts, "tink-to-openssl");
    test_boundary_sizes(root, tink_opts, tink_opts, "tink-to-tink");

    // Full seal_and_shard + seal_and_shard_resumable through TinkHelperProcess (verifies STNR).
    auto tink_src = root / "tink-pipeline-src.bin";
    write_pattern_file(tink_src, 1300000, 1234);
    const auto tink_hash = hash_file_streaming(tink_src);
    const auto tkey = fresh_object_key();
    const auto tid = fresh_object_id();
    auto tobj = root / "tink-pipeline-obj";
    auto tm = seal_and_shard(tobj, tid, tkey, tink_src, tink_opts);
    check(tm.plaintext_sha256 == tink_hash && tm.plaintext_size == 1300000,
          "Tink helper single-pass seal_and_shard digest exact");
    auto tout = root / "tink-pipeline-out.bin";
    (void)open_sealed(tobj, tkey, tout, tink_opts);
    check(hash_file_streaming(tout) == tink_hash, "Tink helper open_sealed exact");

    auto tres_dir = root / "tink-resumable";
    const auto tid2 = fresh_object_id();
    (void)seal_and_shard_resumable(tres_dir, tid2, tkey, tink_src, tink_opts,
                                   TransferPhase::Encrypted);
    auto tm2 = seal_and_shard_resumable(tres_dir, tid2, tkey, tink_src, tink_opts,
                                        TransferPhase::Completed);
    check(tm2.plaintext_sha256 == tink_hash, "Tink helper resumable exact");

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
