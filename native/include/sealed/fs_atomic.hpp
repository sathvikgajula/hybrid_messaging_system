#pragma once

// Cross-platform atomic file persistence helper (POSIX + Win32).
// Writes bytes to a sibling temporary file, flushes to storage, atomically replaces the target,
// and fsyncs the parent directory on POSIX. Refuses symlink temp paths on POSIX (O_NOFOLLOW).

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
#include <io.h>
#include <process.h>
#include <stdio.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace sealed::fs_atomic {

namespace detail {
inline std::uint64_t next_temp_seq() noexcept {
  static std::atomic<std::uint64_t> seq{0};
  return ++seq;
}
}  // namespace detail

inline void write_file_atomic(const std::filesystem::path& path, crypto::View data,
                              unsigned mode = 0600U) {
  if (path.has_parent_path()) {
    std::filesystem::create_directories(path.parent_path());
  }
  const auto seq = detail::next_temp_seq();
#if defined(_WIN32)
  (void)mode;
  const std::wstring tmp =
      path.wstring() + L".tmp." + std::to_wstring(::_getpid()) + L"." + std::to_wstring(seq);
  FILE* fp = ::_wfopen(tmp.c_str(), L"wb");
  if (!fp) {
    throw std::runtime_error("fs_atomic: open temp file failed");
  }
  if (!data.empty() && ::fwrite(data.data(), 1, data.size(), fp) != data.size()) {
    ::fclose(fp);
    ::DeleteFileW(tmp.c_str());
    throw std::runtime_error("fs_atomic: write temp file failed");
  }
  if (::fflush(fp) != 0 || ::_commit(::_fileno(fp)) != 0) {
    ::fclose(fp);
    ::DeleteFileW(tmp.c_str());
    throw std::runtime_error("fs_atomic: commit temp file failed");
  }
  ::fclose(fp);
  if (!::MoveFileExW(tmp.c_str(), path.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
    ::DeleteFileW(tmp.c_str());
    throw std::runtime_error("fs_atomic: atomic rename failed");
  }
#else
  const std::filesystem::path tmp =
      path.string() + ".tmp." + std::to_string(::getpid()) + "." + std::to_string(seq);
  const int fd =
      ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, static_cast<mode_t>(mode));
  if (fd < 0) {
    throw std::runtime_error("fs_atomic: open temp file failed");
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
  ::close(fd);
  if (::rename(tmp.c_str(), path.c_str()) != 0) {
    ::unlink(tmp.c_str());
    throw std::runtime_error("fs_atomic: atomic rename failed");
  }
  if (path.has_parent_path()) {
    const int dfd = ::open(path.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (dfd >= 0) {
      (void)::fsync(dfd);
      ::close(dfd);
    }
  }
#endif
}

}  // namespace sealed::fs_atomic
