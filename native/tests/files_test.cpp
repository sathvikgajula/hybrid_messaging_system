#include "sealed/files.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>

namespace fs = std::filesystem;
using sealed::files::Amplification;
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

  const std::string payload(100'000, '\x5a');  // >1 segment
  write_file(root / "plain.bin", payload);
  auto key = fresh_object_key();
  auto id = fresh_object_id();
  auto manifest = seal_object(root / "object", id, key, root / "plain.bin");
  expect(fs::exists(root / "object" / "ready"), "persist before ready");
  expect(manifest.plaintext_size == payload.size() && manifest.segment_count >= 2, "segments");

  open_object(root / "object", key, root / "roundtrip.bin");
  expect(read_file(root / "roundtrip.bin") == payload, "roundtrip");

  // Truncation / corruption fail closed.
  {
    auto bad = root / "object-trunc";
    fs::copy(root / "object", bad, fs::copy_options::recursive);
    auto ct = root / "object" / "object.ct";
    auto bytes = read_file(ct);
    bytes.pop_back();
    write_file(bad / "object.ct", bytes);
    bool denied = false;
    try {
      open_object(bad, key, root / "x.bin");
    } catch (const Error&) {
      denied = true;
    }
    expect(denied, "truncation rejected");
  }
  {
    auto bad = root / "object-corrupt";
    fs::copy(root / "object", bad, fs::copy_options::recursive);
    auto bytes = read_file(bad / "object.ct");
    bytes[bytes.size() / 2] ^= 0xff;
    write_file(bad / "object.ct", bytes);
    bool denied = false;
    try {
      open_object(bad, key, root / "y.bin");
    } catch (const Error&) {
      denied = true;
    }
    expect(denied, "corruption rejected");
  }

  Amplification amp = shard_object(root / "object", key, root / "shards");
  expect(amp.shard_bytes > amp.ciphertext_bytes, "shard amplification");
  std::cout << "amplification plaintext=" << amp.plaintext_bytes
            << " ciphertext=" << amp.ciphertext_bytes << " shards=" << amp.shard_bytes << '\n';

  // Repair from shards 0,2,4 and from 1,3,4.
  for (auto which : {std::array<int, 3>{0, 2, 4}, std::array<int, 3>{1, 3, 4}}) {
    auto dest = root / ("repair-" + std::to_string(which[0]) + ".bin");
    repair_and_open(root / "shards", key, id, which, dest);
    expect(read_file(dest) == payload, "repair");
  }

  // Interrupted multi-segment seal resume pattern: seal a larger buffer in one shot
  // (persist-before-send already required ready marker after full ciphertext).
  std::string large(static_cast<std::size_t>(sealed::files::segment_plaintext) * 3 + 123, '\x21');
  write_file(root / "large.bin", large);
  auto key2 = fresh_object_key();
  auto id2 = fresh_object_id();
  auto m2 = seal_object(root / "object2", id2, key2, root / "large.bin");
  expect(m2.segment_count == 4, "four segments");
  open_object(root / "object2", key2, root / "large.out");
  expect(read_file(root / "large.out") == large, "large roundtrip");

  std::cout << "files-harness-ok\n";
  return 0;
}
