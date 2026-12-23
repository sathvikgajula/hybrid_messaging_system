#pragma once

#include <cerrno>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

namespace sealed::transport::detail {

// Return only sockets that will be closed on exec. On platforms without
// atomic socket flags, set the flag before binding, connecting or doing I/O.
inline int close_on_exec(int fd) noexcept {
  if (fd < 0) return -1;
  const int flags = ::fcntl(fd, F_GETFD);
  if (flags >= 0 && ::fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0) return fd;
  const int error = errno;
  ::close(fd);
  errno = error;
  return -1;
}

inline int ipv4_socket(int type) noexcept {
#ifdef SOCK_CLOEXEC
  return ::socket(AF_INET, type | SOCK_CLOEXEC, 0);
#else
  return close_on_exec(::socket(AF_INET, type, 0));
#endif
}

inline int accept_socket(int listener) noexcept {
#if defined(__linux__) && defined(SOCK_CLOEXEC)
  return ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
#else
  return close_on_exec(::accept(listener, nullptr, nullptr));
#endif
}

}  // namespace sealed::transport::detail
