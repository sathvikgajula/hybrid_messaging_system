#pragma once

// Hardened cross-platform atomic file persistence & bounded symlink-safe reader (POSIX + Win32).
// Security invariants:
// - Exclusive temp creation: POSIX O_CREAT|O_EXCL|O_NOFOLLOW + fchmod; Win32 CreateFileW CREATE_NEW
//   with FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH (never follows reparse points).
// - Refuses symlink/reparse-point targets and parent directories before write or read.
// - Explicit durability flush (POSIX fsync(file) + checked fsync(parent dir); Win32 FlushFileBuffers
//   + MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)).
// - Explicit upper size bound prevents unbounded memory allocation on untrusted files.
// - Note: atomic replacement provides crash durability, NOT concurrency-safe monotonic state or
//   defense against offline disk-image snapshot rollback.

#include "sealed/crypto.hpp"

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <filesystem>
#include <stdexcept>
#include <string>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <process.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace sealed::fs_atomic {

inline constexpr std::size_t kDefaultMaxFileBytes = 64U * 1024U * 1024U;

namespace detail {
inline std::uint64_t next_temp_seq() noexcept {
  static std::atomic<std::uint64_t> seq{0};
  return ++seq;
}

#if defined(_WIN32)
inline void reject_reparse_point_win(const std::wstring& p) {
  const DWORD attrs = ::GetFileAttributesW(p.c_str());
  if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    throw std::runtime_error("fs_atomic: reparse point / symlink rejected");
  }
}
#else
inline void reject_symlink_posix(const std::filesystem::path& p) {
  struct stat st {};
  if (::lstat(p.c_str(), &st) == 0) {
    if (S_ISLNK(st.st_mode)) {
      throw std::runtime_error("fs_atomic: symlink path rejected");
    }
  } else if (errno != ENOENT) {
    throw std::runtime_error("fs_atomic: lstat failed");
  }
}
#endif
}  // namespace detail

inline void write_file_atomic(const std::filesystem::path& path, crypto::View data,
                              unsigned mode = 0600U,
                              std::size_t max_bytes = kDefaultMaxFileBytes) {
  if (path.empty()) {
    throw std::runtime_error("fs_atomic: empty path");
  }
  if (data.size() > max_bytes) {
    throw std::runtime_error("fs_atomic: data exceeds maximum allowed size");
  }
  if (path.has_parent_path()) {
    std::filesystem::create_directories(path.parent_path());
  }
  const auto seq = detail::next_temp_seq();

#if defined(_WIN32)
  (void)mode;
  if (path.has_parent_path()) {
    detail::reject_reparse_point_win(path.parent_path().wstring());
  }
  detail::reject_reparse_point_win(path.wstring());

  const std::wstring tmp =
      path.wstring() + L".tmp." + std::to_wstring(::_getpid()) + L"." + std::to_wstring(seq);
  HANDLE h = ::CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT |
                               FILE_FLAG_WRITE_THROUGH,
                           nullptr);
  if (h == INVALID_HANDLE_VALUE) {
    throw std::runtime_error("fs_atomic: exclusive CreateFileW temp file failed");
  }
  std::size_t off = 0;
  while (off < data.size()) {
    const DWORD chunk = static_cast<DWORD>(
        std::min<std::size_t>(data.size() - off, 16U * 1024U * 1024U));
    DWORD written = 0;
    if (!::WriteFile(h, data.data() + off, chunk, &written, nullptr) || written == 0) {
      ::CloseHandle(h);
      ::DeleteFileW(tmp.c_str());
      throw std::runtime_error("fs_atomic: WriteFile failed");
    }
    off += static_cast<std::size_t>(written);
  }
  if (!::FlushFileBuffers(h)) {
    ::CloseHandle(h);
    ::DeleteFileW(tmp.c_str());
    throw std::runtime_error("fs_atomic: FlushFileBuffers failed");
  }
  ::CloseHandle(h);

  detail::reject_reparse_point_win(path.wstring());
  if (!::MoveFileExW(tmp.c_str(), path.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
    ::DeleteFileW(tmp.c_str());
    throw std::runtime_error("fs_atomic: atomic MoveFileExW failed");
  }
#else
  if (path.has_parent_path()) {
    detail::reject_symlink_posix(path.parent_path());
  }
  detail::reject_symlink_posix(path);

  const std::filesystem::path tmp =
      path.string() + ".tmp." + std::to_string(::getpid()) + "." + std::to_string(seq);
  const int fd =
      ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, static_cast<mode_t>(mode));
  if (fd < 0) {
    throw std::runtime_error("fs_atomic: exclusive open temp file failed");
  }
  if (::fchmod(fd, static_cast<mode_t>(mode)) != 0) {
    ::close(fd);
    ::unlink(tmp.c_str());
    throw std::runtime_error("fs_atomic: fchmod temp file failed");
  }
  std::size_t off = 0;
  while (off < data.size()) {
    const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      ::unlink(tmp.c_str());
      throw std::runtime_error("fs_atomic: write temp file failed");
    }
    off += static_cast<std::size_t>(n);
  }
  if (::fsync(fd) != 0) {
    ::close(fd);
    ::unlink(tmp.c_str());
    throw std::runtime_error("fs_atomic: fsync temp file failed");
  }
  if (::close(fd) != 0) {
    ::unlink(tmp.c_str());
    throw std::runtime_error("fs_atomic: close temp file failed");
  }

  // Re-verify target is not a symlink immediately before rename.
  detail::reject_symlink_posix(path);
  if (::rename(tmp.c_str(), path.c_str()) != 0) {
    ::unlink(tmp.c_str());
    throw std::runtime_error("fs_atomic: atomic rename failed");
  }
  if (path.has_parent_path()) {
    const int dfd = ::open(path.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (dfd < 0) {
      throw std::runtime_error("fs_atomic: open parent directory for fsync failed");
    }
    const int sync_rc = ::fsync(dfd);
    const int sync_err = errno;
    ::close(dfd);
    if (sync_rc != 0 && sync_err != EINVAL && sync_err != EROFS) {
      throw std::runtime_error("fs_atomic: parent directory fsync failed");
    }
  }
#endif
}

inline crypto::Bytes read_file_bounded_no_symlink(const std::filesystem::path& path,
                                                  std::size_t max_bytes = kDefaultMaxFileBytes) {
  if (path.empty()) {
    throw std::runtime_error("fs_atomic: empty read path");
  }
#if defined(_WIN32)
  if (path.has_parent_path()) {
    detail::reject_reparse_point_win(path.parent_path().wstring());
  }
  detail::reject_reparse_point_win(path.wstring());
  HANDLE h = ::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (h == INVALID_HANDLE_VALUE) {
    throw std::runtime_error("fs_atomic: open read file failed");
  }
  BY_HANDLE_FILE_INFORMATION info{};
  if (!::GetFileInformationByHandle(h, &info) ||
      (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
    ::CloseHandle(h);
    throw std::runtime_error("fs_atomic: invalid file type or reparse point");
  }
  const std::uint64_t fsize =
      (static_cast<std::uint64_t>(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
  if (fsize > max_bytes) {
    ::CloseHandle(h);
    throw std::runtime_error("fs_atomic: file exceeds max_bytes bound");
  }
  crypto::Bytes out(static_cast<std::size_t>(fsize));
  std::size_t off = 0;
  while (off < out.size()) {
    const DWORD chunk = static_cast<DWORD>(
        std::min<std::size_t>(out.size() - off, 16U * 1024U * 1024U));
    DWORD got = 0;
    if (!::ReadFile(h, out.data() + off, chunk, &got, nullptr) || got == 0) {
      ::CloseHandle(h);
      throw std::runtime_error("fs_atomic: short read");
    }
    off += static_cast<std::size_t>(got);
  }
  ::CloseHandle(h);
  return out;
#else
  if (path.has_parent_path()) {
    detail::reject_symlink_posix(path.parent_path());
  }
  const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW);
  if (fd < 0) {
    throw std::runtime_error("fs_atomic: open read file failed (missing or symlink)");
  }
  struct stat st {};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
      static_cast<std::uint64_t>(st.st_size) > max_bytes) {
    ::close(fd);
    throw std::runtime_error("fs_atomic: file not regular or exceeds max_bytes bound");
  }
  crypto::Bytes out(static_cast<std::size_t>(st.st_size));
  std::size_t off = 0;
  while (off < out.size()) {
    const ssize_t n = ::read(fd, out.data() + off, out.size() - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      throw std::runtime_error("fs_atomic: read failed");
    }
    if (n == 0) break;
    off += static_cast<std::size_t>(n);
  }
  ::close(fd);
  if (off != out.size()) {
    throw std::runtime_error("fs_atomic: truncated read");
  }
  return out;
#endif
}

inline std::size_t cleanup_stale_temps(const std::filesystem::path& target_path) {
  if (!target_path.has_parent_path()) return 0;
  const auto dir = target_path.parent_path();
  std::error_code ec;
  if (!std::filesystem::exists(dir, ec)) return 0;
  const std::string prefix = target_path.filename().string() + ".tmp.";
  std::size_t removed = 0;
  for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
    const auto st = entry.symlink_status(ec);
    if (ec || std::filesystem::is_symlink(st) || !std::filesystem::is_regular_file(st)) continue;
    if (entry.path().filename().string().starts_with(prefix)) {
      if (std::filesystem::remove(entry.path(), ec)) ++removed;
    }
  }
  return removed;
}

}  // namespace sealed::fs_atomic
