// Native C++23 dependency-derived CycloneDX 1.5 SBOM generator & license policy verifier.
// Zero Python runtime or build dependency; works identically on Linux, macOS, and Windows.
//
// Parses checked-in manifests & lockfiles:
//   - .github/workflows/test.yml (pinned OpenSSL 3.5.10 & SQLCipher 4.21.0 commits)
//   - native/CMakeLists.txt (manifest hash)
//   - native/research/tink_helper/CMakeLists.txt (pinned tink-cc v2.4.0 URL & SHA-256)
//   - native/research/openmls/Cargo.lock (locked research-only Rust crates & checksums)
//   - native/research/pq_zk_admission/Cargo.lock (locked research-only Winterfell STARK crates)
//   - Optional --build-dir CMakeCache.txt (Opus target profile and available dependency versions)
// This inventories selected native inputs, not the finished application bundle.
//
// Enforces architectural license boundary: exits non-zero if any required or optional
// product component declares a prohibited copyleft license (AGPL / GPL-2 / GPL-3).

#include "sealed/codec.hpp"
#include "sealed/crypto.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;

namespace {

std::string read_text(const fs::path& p) {
  std::ifstream in(p, std::ios::binary);
  if (!in) throw std::runtime_error("cannot read file: " + p.string());
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

std::string sha256_file(const fs::path& p) {
  const std::string raw = read_text(p);
  const auto digest = sealed::crypto::sha256(
      sealed::crypto::View(reinterpret_cast<const sealed::crypto::Byte*>(raw.data()), raw.size()));
  return sealed::codec::hex_encode(digest);
}

std::string json_escape(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 8);
  for (unsigned char c : s) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
          out += buf;
        } else {
          out.push_back(static_cast<char>(c));
        }
    }
  }
  return out;
}

std::string utc_now_iso8601() {
  std::time_t now = std::time(nullptr);
  if (const char* env = std::getenv("SOURCE_DATE_EPOCH")) {
    const std::string_view text(env);
    std::uint64_t seconds{};
    const auto [end, ec] = std::from_chars(text.data(), text.data()+text.size(), seconds);
    // UTC 9999-12-31T23:59:59Z. Also reject platform-specific time_t overflow.
    if (ec != std::errc{} || end != text.data()+text.size() || seconds > 253402300799ULL ||
        static_cast<std::uint64_t>(static_cast<std::time_t>(seconds)) != seconds)
      throw std::runtime_error("invalid SOURCE_DATE_EPOCH");
    now = static_cast<std::time_t>(seconds);
  } else if (std::getenv("SEALED_REQUIRE_SOURCE_DATE_EPOCH")) {
    // Some platforms normalize an empty environment value to absent.
    throw std::runtime_error("required SOURCE_DATE_EPOCH missing");
  }
  std::tm tm_utc{};
#ifdef _WIN32
  if (gmtime_s(&tm_utc, &now) != 0) throw std::runtime_error("unsupported UTC timestamp");
#else
  if (!gmtime_r(&now, &tm_utc)) throw std::runtime_error("unsupported UTC timestamp");
#endif
  char buf[32];
  if (std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_utc) != 20)
    throw std::runtime_error("unsupported timestamp format");
  return std::string(buf);
}

struct Component {
  std::string type = "library";
  std::string name;
  std::string version;
  std::string scope;  // required | optional | excluded
  std::string license_id;
  std::string purl;
  std::string sha256;
  std::vector<std::pair<std::string, std::string>> props;
};

struct PinInfo {
  std::string version;
  std::string commit;
  std::string url;
  std::string sha256;
};

std::map<std::string, PinInfo> parse_workflow_pins(const std::string& text) {
  std::map<std::string, PinInfo> pins;
  std::smatch m;
  if (std::regex_search(text, m,
                        std::regex(R"(repository:\s*openssl/openssl[\r\n]+\s*ref:\s*([0-9a-f]{40}))"))) {
    pins["openssl"] = PinInfo{"3.5.10", m[1].str(), "", ""};
  }
  if (std::regex_search(text, m, std::regex(R"(sqlcipher/tarball/([0-9a-f]{40}))"))) {
    pins["sqlcipher"] = PinInfo{"4.21.0", m[1].str(), "", ""};
  }
  if (std::regex_search(text, m,
                        std::regex(R"(proverif([0-9.]+)\.tar\.gz[\s\S]{0,200}?([0-9a-f]{64}))"))) {
    pins["proverif"] = PinInfo{m[1].str(), "", "", m[2].str()};
  }
  return pins;
}

PinInfo parse_tink_pin(const std::string& text) {
  PinInfo pin;
  pin.version = "unknown";
  std::smatch m;
  if (std::regex_search(text, m, std::regex(R"(URL\s+(https://\S+))"))) {
    pin.url = m[1].str();
  }
  if (std::regex_search(text, m, std::regex(R"(URL_HASH\s+SHA256=([0-9a-f]{64}))"))) {
    pin.sha256 = m[1].str();
  }
  if (std::regex_search(text, m, std::regex(R"(tags/v([0-9.]+)\.zip)"))) {
    pin.version = m[1].str();
  }
  return pin;
}

std::map<std::string, std::string> parse_cmake_cache(const fs::path& build_dir) {
  std::map<std::string, std::string> out;
  const fs::path cache = build_dir / "CMakeCache.txt";
  if (!fs::is_regular_file(cache)) return out;
  std::ifstream in(cache);
  std::string line;
  while (std::getline(in, line)) {
    for (const char* prefix : {"NGHTTP2_VERSION:", "NGHTTP3_VERSION:", "Qt6_VERSION:", "Qt6Widgets_VERSION:",
                               "OPUS_VERSION:", "SEALED_SBOM_OPUS_PROFILE:INTERNAL="}) {
      if (line.rfind(prefix, 0) == 0) {
        const auto eq = line.find('=');
        const auto colon = line.find(':');
        if (eq != std::string::npos && colon != std::string::npos) {
          std::string val = line.substr(eq + 1);
          while (!val.empty() && (val.back() == '\r' || val.back() == '\n' || val.back() == ' ')) {
            val.pop_back();
          }
          if (!out.emplace(line.substr(0, colon), val).second)
            throw std::runtime_error("duplicate dependency entry in CMake cache");
        }
      }
    }
  }
  return out;
}

std::vector<Component> parse_cargo_lock(const fs::path& lock_path,
                                        const std::string& role,
                                        const std::string& manifest_rel,
                                        const std::string& root_pkg_name) {
  std::vector<Component> out;
  if (!fs::is_regular_file(lock_path)) return out;
  std::ifstream in(lock_path);
  std::string line;
  std::string name, version, checksum;
  bool in_pkg = false;

  auto flush = [&]() {
    if (in_pkg && !name.empty() && name != root_pkg_name) {
      Component c;
      c.name = name;
      c.version = version;
      c.scope = "excluded";
      c.purl = "pkg:cargo/" + name + "@" + version;
      c.sha256 = checksum;
      c.props.push_back({"sealed:role", role});
      c.props.push_back({"sealed:source_manifest", manifest_rel});
      out.push_back(std::move(c));
    }
    name.clear();
    version.clear();
    checksum.clear();
  };

  auto extract_quoted = [](const std::string& s) -> std::string {
    const auto q1 = s.find('"');
    if (q1 == std::string::npos) return {};
    const auto q2 = s.find('"', q1 + 1);
    if (q2 == std::string::npos) return {};
    return s.substr(q1 + 1, q2 - q1 - 1);
  };

  while (std::getline(in, line)) {
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
    if (line == "[[package]]") {
      flush();
      in_pkg = true;
    } else if (in_pkg) {
      if (line.rfind("name = ", 0) == 0) {
        name = extract_quoted(line);
      } else if (line.rfind("version = ", 0) == 0) {
        version = extract_quoted(line);
      } else if (line.rfind("checksum = ", 0) == 0) {
        checksum = extract_quoted(line);
      }
    }
  }
  flush();
  return out;
}

void write_component(std::ostream& os, const Component& c) {
  os << "    {\n";
  os << "      \"type\": \"" << json_escape(c.type) << "\",\n";
  os << "      \"name\": \"" << json_escape(c.name) << "\",\n";
  os << "      \"version\": \"" << json_escape(c.version) << "\",\n";
  os << "      \"scope\": \"" << json_escape(c.scope) << "\"";
  if (!c.license_id.empty()) {
    os << ",\n      \"licenses\": [{\"license\": {\"id\": \"" << json_escape(c.license_id) << "\"}}]";
  }
  if (!c.purl.empty()) {
    os << ",\n      \"purl\": \"" << json_escape(c.purl) << "\"";
  }
  if (!c.sha256.empty()) {
    os << ",\n      \"hashes\": [{\"alg\": \"SHA-256\", \"content\": \"" << json_escape(c.sha256) << "\"}]";
  }
  if (!c.props.empty()) {
    os << ",\n      \"properties\": [\n";
    for (std::size_t i = 0; i < c.props.size(); ++i) {
      os << "        {\"name\": \"" << json_escape(c.props[i].first) << "\", \"value\": \""
         << json_escape(c.props[i].second) << "\"}";
      if (i + 1 < c.props.size()) os << ",";
      os << "\n";
    }
    os << "      ]";
  }
  os << "\n    }";
}

}  // namespace

int main(int argc, char** argv) {
  try {
    fs::path repo_root;
    fs::path output_path;
    fs::path build_dir;
    bool verify = false;

    for (int i = 1; i < argc; ++i) {
      const std::string_view arg(argv[i]);
      if (arg == "--repo-root" && i + 1 < argc) {
        repo_root = argv[++i];
      } else if (arg == "--output" && i + 1 < argc) {
        output_path = argv[++i];
      } else if (arg == "--build-dir" && i + 1 < argc) {
        build_dir = argv[++i];
      } else if (arg == "--verify") {
        verify = true;
      } else if (arg == "--help") {
        std::cout << "usage: sealed-sbom-gen --repo-root <dir> --output <json> [--build-dir <dir>] [--verify]\n";
        return 0;
      } else {
        throw std::invalid_argument("unknown argument: " + std::string(arg));
      }
    }
    if (repo_root.empty() || output_path.empty()) {
      throw std::invalid_argument("required: --repo-root <dir> --output <json>");
    }

    const fs::path wf_path = repo_root / ".github" / "workflows" / "test.yml";
    const fs::path cmake_path = repo_root / "native" / "CMakeLists.txt";
    const fs::path tink_path = repo_root / "native" / "research" / "tink_helper" / "CMakeLists.txt";
    const fs::path cargo_path = repo_root / "native" / "research" / "openmls" / "Cargo.lock";
    const fs::path stark_cargo_path = repo_root / "native" / "research" / "pq_zk_admission" / "Cargo.lock";

    const auto wf_pins = parse_workflow_pins(read_text(wf_path));
    const auto tink_pin = parse_tink_pin(read_text(tink_path));
    const auto cache_vers = build_dir.empty() ? std::map<std::string, std::string>{} : parse_cmake_cache(build_dir);

    auto get_cache = [&](const std::string& k, const std::string& fallback) {
      auto it = cache_vers.find(k);
      return (it != cache_vers.end() && !it->second.empty()) ? it->second : fallback;
    };

    const PinInfo openssl_info = wf_pins.count("openssl") ? wf_pins.at("openssl") : PinInfo{">=3.5", "", "", ""};
    const PinInfo sqlcipher_info = wf_pins.count("sqlcipher") ? wf_pins.at("sqlcipher") : PinInfo{"4.21.0", "", "", ""};

    std::vector<Component> product;
    {
      Component c;
      c.name = "openssl";
      c.version = openssl_info.version;
      c.scope = "required";
      c.license_id = "Apache-2.0";
      c.purl = "pkg:github/openssl/openssl@" + (openssl_info.commit.empty() ? openssl_info.version : openssl_info.commit);
      c.props = {
          {"sealed:role", "product-crypto-transport"},
          {"sealed:pinned_commit", openssl_info.commit},
          {"sealed:capabilities", "ML-KEM-768,ML-DSA-65,TLS1.3,QUIC,AES-256-GCM,HKDF,Argon2id"},
      };
      product.push_back(std::move(c));
    }
    {
      Component c;
      c.name = "sqlcipher";
      c.version = sqlcipher_info.version;
      c.scope = "required";
      c.license_id = "BSD-3-Clause";
      c.purl = "pkg:github/sqlcipher/sqlcipher@" + (sqlcipher_info.commit.empty() ? sqlcipher_info.version : sqlcipher_info.commit);
      c.props = {
          {"sealed:role", "product-encrypted-vault-and-mailbox-posix"},
          {"sealed:pinned_commit", sqlcipher_info.commit},
      };
      product.push_back(std::move(c));
    }
    {
      Component c;
      c.name = "nghttp2";
      c.version = get_cache("NGHTTP2_VERSION", "system-pkg-config");
      c.scope = "optional";
      c.license_id = "MIT";
      c.purl = "pkg:github/nghttp2/nghttp2";
      c.props = {{"sealed:role", "product-http2-framing-posix"}};
      product.push_back(std::move(c));
    }
    {
      Component c;
      c.name = "nghttp3";
      c.version = get_cache("NGHTTP3_VERSION", "system-pkg-config");
      c.scope = "optional";
      c.license_id = "MIT";
      c.purl = "pkg:github/ngtcp2/nghttp3";
      c.props = {{"sealed:role", "product-http3-framing-posix"}};
      product.push_back(std::move(c));
    }
    {
      Component c;
      c.name = "qt6-widgets";
      c.version = get_cache("Qt6Widgets_VERSION", get_cache("Qt6_VERSION", "optional-system"));
      c.scope = "optional";
      c.license_id = "LGPL-3.0-only";
      c.props = {
          {"sealed:role", "optional-desktop-gui-dynamic-link"},
          {"sealed:lgpl_compliance_note", "Dynamic linking required for LGPL-3.0 compliance"},
      };
      product.push_back(std::move(c));
    }
    {
      Component c;
      c.name = "tink-cc";
      c.version = tink_pin.version;
      c.scope = "optional";
      c.license_id = "Apache-2.0";
      c.purl = "pkg:github/tink-crypto/tink-cc@v" + tink_pin.version;
      c.sha256 = tink_pin.sha256;
      c.props = {
          {"sealed:role", "isolated-helper-process-streaming-aead"},
          {"sealed:source_url", tink_pin.url},
      };
      product.push_back(std::move(c));
    }

    std::vector<Component> excluded;
    {
      // OPUS_VERSION may survive reconfiguration with media disabled. Only
      // the current CMake target profile authorizes use of a discovered version.
      const auto profile = get_cache("SEALED_SBOM_OPUS_PROFILE", "");
      const bool preview = profile == "bridge" || profile == "bridge-and-qt";
      const bool research = profile == "research";
      if (!build_dir.empty() && !preview && !research &&
          profile != "disabled" && profile != "unavailable") {
        throw std::runtime_error("missing or invalid Opus profile; reconfigure --build-dir");
      }
      Component c;
      c.name = "libopus";
      c.version = (preview || research) ? get_cache("OPUS_VERSION", "unknown") : "unknown";
      c.license_id = "BSD-3-Clause";
      c.purl = "pkg:github/xiph/opus";
      if (preview || build_dir.empty()) {
        c.scope = "optional";
        c.props = {{"sealed:role", "preview-media-call-pipeline"},
                   {"sealed:product_linkage", preview ? "configured-" + profile : "unspecified"}};
        product.push_back(std::move(c));
      } else {
        c.scope = "excluded";
        c.props = {{"sealed:role", "media-call-pipeline"},
                   {"sealed:product_linkage", research ? "research-only" : "not-configured"}};
        excluded.push_back(std::move(c));
      }
    }

    // Enforce product license boundary: reject prohibited copyleft (AGPL/GPL) in product targets.
    for (const auto& c : product) {
      for (const char* banned : {"AGPL", "GPL-2", "GPL-3"}) {
        if (c.license_id.find(banned) != std::string::npos &&
            c.license_id.find("LGPL") == std::string::npos) {
          throw std::runtime_error("POLICY VIOLATION: prohibited license " + c.license_id +
                                   " in product component " + c.name);
        }
      }
    }

    const auto cargo = parse_cargo_lock(cargo_path, "research-only-openmls",
                                        "native/research/openmls/Cargo.lock", "sealed_mls_trial");
    const auto stark_cargo = parse_cargo_lock(stark_cargo_path, "research-only-pq-stark",
                                              "native/research/pq_zk_admission/Cargo.lock",
                                              "sealed_pq_zk_admission");
    if (wf_pins.count("proverif")) {
      const auto& pv = wf_pins.at("proverif");
      Component c;
      c.type = "application";
      c.name = "proverif";
      c.version = pv.version;
      c.scope = "excluded";
      c.license_id = "GPL-2.0-or-later";
      c.sha256 = pv.sha256;
      c.props = {
          {"sealed:role", "ci-formal-verifier-not-shipped"},
          {"sealed:product_linkage", "none"},
      };
      excluded.push_back(std::move(c));
    }

    std::map<std::string, std::string> manifest_hashes{
        {".github/workflows/test.yml", sha256_file(wf_path)},
        {"native/CMakeLists.txt", sha256_file(cmake_path)},
        {"native/research/openmls/Cargo.lock", sha256_file(cargo_path)},
        {"native/research/tink_helper/CMakeLists.txt", sha256_file(tink_path)},
    };
    if (fs::is_regular_file(stark_cargo_path)) {
      manifest_hashes["native/research/pq_zk_admission/Cargo.lock"] = sha256_file(stark_cargo_path);
    }

    std::vector<Component> all = product;
    all.insert(all.end(), excluded.begin(), excluded.end());
    all.insert(all.end(), cargo.begin(), cargo.end());
    all.insert(all.end(), stark_cargo.begin(), stark_cargo.end());

    const auto timestamp = utc_now_iso8601();
    if (output_path.has_parent_path()) fs::create_directories(output_path.parent_path());
    std::ofstream out(output_path, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("cannot write output: " + output_path.string());

    out << "{\n";
    out << "  \"bomFormat\": \"CycloneDX\",\n";
    out << "  \"specVersion\": \"1.5\",\n";
    out << "  \"version\": 1,\n";
    out << "  \"metadata\": {\n";
    out << "    \"timestamp\": \"" << timestamp << "\",\n";
    out << "    \"tools\": [\n";
    out << "      {\"vendor\": \"Sealed\", \"name\": \"native/tools/sbom_gen.cpp\", \"version\": \"3.1.0\"}\n";
    out << "    ],\n";
    out << "    \"component\": {\n";
    out << "      \"type\": \"application\",\n";
    out << "      \"name\": \"sealed-v3-native\",\n";
    out << "      \"version\": \"3.0.0-dev\",\n";
    out << "      \"description\": \"Sealed V3 pure-post-quantum native C++23 core (zero Python runtime/build; D2b dev candidate; production activation gated)\"\n";
    out << "    },\n";
    out << "    \"properties\": [\n";
    std::vector<std::pair<std::string, std::string>> mprops;
    for (const auto& [k, v] : manifest_hashes) {
      mprops.push_back({"sealed:manifest_sha256:" + k, v});
    }
    mprops.push_back({"sealed:inventory_scope", "selected-native-manifests"});
    mprops.push_back({"sealed:opus_profile", get_cache("SEALED_SBOM_OPUS_PROFILE", "unspecified")});
    mprops.push_back({"sealed:product_component_count", std::to_string(product.size())});
    mprops.push_back({"sealed:research_openmls_crate_count", std::to_string(cargo.size())});
    mprops.push_back({"sealed:research_pq_stark_crate_count", std::to_string(stark_cargo.size())});
    mprops.push_back({"sealed:python_runtime_dependency", "none"});
    for (std::size_t i = 0; i < mprops.size(); ++i) {
      out << "      {\"name\": \"" << json_escape(mprops[i].first) << "\", \"value\": \""
          << json_escape(mprops[i].second) << "\"}";
      if (i + 1 < mprops.size()) out << ",";
      out << "\n";
    }
    out << "    ]\n";
    out << "  },\n";
    out << "  \"components\": [\n";
    for (std::size_t i = 0; i < all.size(); ++i) {
      write_component(out, all[i]);
      if (i + 1 < all.size()) out << ",";
      out << "\n";
    }
    out << "  ]\n";
    out << "}\n";
    out.flush();
    if (!out) throw std::runtime_error("failed flushing output");

    if (verify) {
      const std::string written = read_text(output_path);
      if (written.find("\"bomFormat\": \"CycloneDX\"") == std::string::npos ||
          written.find("\"specVersion\": \"1.5\"") == std::string::npos) {
        throw std::runtime_error("SBOM verification failed: missing CycloneDX 1.5 header");
      }
      std::set<std::string> req_names;
      for (const auto& c : all) {
        if (c.scope == "required") req_names.insert(c.name);
      }
      if (!req_names.count("openssl") || !req_names.count("sqlcipher")) {
        throw std::runtime_error("SBOM verification failed: missing required openssl/sqlcipher");
      }
      std::cout << "sbom-verify-ok components=" << all.size() << " required=[openssl, sqlcipher]\n";
    } else {
      std::cout << output_path.string() << '\n';
    }
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "sealed-sbom-gen FAIL: " << e.what() << '\n';
    return 1;
  }
}
