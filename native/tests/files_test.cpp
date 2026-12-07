#include "sealed/files.hpp"

#include <array>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using sealed::files::Error;
using sealed::files::fresh_object_id;
using sealed::files::fresh_object_key;
using sealed::files::open_object;
using sealed::files::repair_and_open;
using sealed::files::seal_object;
using sealed::files::shard_object;

namespace {
void expect(bool ok, const char* name) {
  if (!ok) {
    throw std::runtime_error(std::string("files case failed: ") + name);
  }
  std::cout << "ok " << name << '\n';
}
void write_file(const fs::path& p, const std::string& data) {
  std::ofstream out(p, std::ios::binary | std::ios::trunc);
  out.write(data.data(), static_cast<std::streamsize>(data.size()));
}
std::string read_file(const fs::path& p) {
  std::ifstream in(p, std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(in), {});
}
}  // namespace

int main(int argc, char** argv) {
  const fs::path root = argc > 1 ? fs::path{argv[1]} : fs::temp_directory_path() / "sealed-v2-09-files";
  fs::remove_all(root);
  fs::create_directories(root);

  const std::string payload(100'000, '\x5a');
  write_file(root / "plain.bin", payload);
  auto key = fresh_object_key();
  auto id = fresh_object_id();
  auto manifest = seal_object(root / "object", id, key, root / "plain.bin");
  expect(fs::exists(root / "object" / "ready"), "persist before ready");
  expect(manifest.plaintext_size == payload.size() && manifest.segment_count >= 2, "segments");

  // Reseal into the same directory must fail (immutable encryption context).
  bool reseal = false;
  try {
    seal_object(root / "object", id, key, root / "plain.bin");
  } catch (const Error&) {
    reseal = true;
  }
  expect(reseal, "refuse reseal");

  write_file(root / "prior.bin", "keep-me");
  open_object(root / "object", key, root / "roundtrip.bin");
  expect(read_file(root / "roundtrip.bin") == payload, "roundtrip");

  // Failed open must not destroy an existing destination.
  {
    auto bad = root / "object-corrupt";
    fs::copy(root / "object", bad, fs::copy_options::recursive);
    auto bytes = read_file(bad / "object.ct");
    bytes[bytes.size() / 2] ^= 0xff;
    write_file(bad / "object.ct", bytes);
    write_file(root / "keep-dest.bin", "untouched");
    bool denied = false;
    try {
      open_object(bad, key, root / "keep-dest.bin");
    } catch (const std::exception&) {
      denied = true;
    }
    expect(denied && read_file(root / "keep-dest.bin") == "untouched", "dest preserved on failure");
  }

  {
    auto bad = root / "object-trunc";
    fs::copy(root / "object", bad, fs::copy_options::recursive);
    auto bytes = read_file(bad / "object.ct");
    bytes.pop_back();
    write_file(bad / "object.ct", bytes);
    bool denied = false;
    try {
      open_object(bad, key, root / "trunc.out");
    } catch (const std::exception&) {
      denied = true;
    }
    expect(denied && !fs::exists(root / "trunc.out"), "truncation rejected");
  }

  auto amp = shard_object(root / "object", key, root / "shards");
  expect(amp.shard_bytes > amp.ciphertext_bytes, "shard amplification");
  std::cout << "amplification plaintext=" << amp.plaintext_bytes
            << " ciphertext=" << amp.ciphertext_bytes << " shards=" << amp.shard_bytes << '\n';

  // All ten three-of-five combinations.
  const std::vector<std::array<int, 3>> combos = {
      {{0, 1, 2}}, {{0, 1, 3}}, {{0, 1, 4}}, {{0, 2, 3}}, {{0, 2, 4}},
      {{0, 3, 4}}, {{1, 2, 3}}, {{1, 2, 4}}, {{1, 3, 4}}, {{2, 3, 4}},
  };
  for (const auto& which : combos) {
    auto dest = root / ("repair-" + std::to_string(which[0]) + std::to_string(which[1]) +
                        std::to_string(which[2]) + ".bin");
    repair_and_open(root / "shards", key, id, which, dest);
    expect(read_file(dest) == payload, "repair combo");
  }

  std::string large(static_cast<std::size_t>(sealed::files::segment_plaintext) * 3 + 123, '\x21');
  write_file(root / "large.bin", large);
  auto key2 = fresh_object_key();
  auto id2 = fresh_object_id();
  auto m2 = seal_object(root / "object2", id2, key2, root / "large.bin");
  expect(m2.segment_count == 4, "four segments");
  open_object(root / "object2", key2, root / "large.out");
  expect(read_file(root / "large.out") == large, "large roundtrip");

  // Distinct seal contexts for the same key/id path produce different ciphertext.
  write_file(root / "same.bin", "identical-source");
  auto k = fresh_object_key();
  auto oid = fresh_object_id();
  auto a = seal_object(root / "seal-a", oid, k, root / "same.bin");
  auto b = seal_object(root / "seal-b", oid, k, root / "same.bin");
  expect(a.seal != b.seal && read_file(root / "seal-a" / "object.ct") !=
                                 read_file(root / "seal-b" / "object.ct"),
         "fresh seal context");

  std::cout << "files-harness-ok\n";
  return 0;
}
