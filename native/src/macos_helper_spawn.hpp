#pragma once

#include <crt_externs.h>
#include <fcntl.h>
#include <spawn.h>
#include <unistd.h>

namespace sealed::streaming_files::detail {

// Darwin lacks SOCK_CLOEXEC. A concurrent socket may still be between
// socket()/accept() and fcntl() when the streaming helper starts.
inline bool spawn_helper(pid_t& child, char* const argv[], int input, int output) {
  posix_spawnattr_t attributes;
  if (posix_spawnattr_init(&attributes) != 0) return false;
  posix_spawn_file_actions_t actions;
  if (posix_spawn_file_actions_init(&actions) != 0) {
    posix_spawnattr_destroy(&attributes);
    return false;
  }
  const bool ok =
      posix_spawnattr_setflags(&attributes, POSIX_SPAWN_CLOEXEC_DEFAULT) == 0 &&
      posix_spawn_file_actions_adddup2(&actions, input, STDIN_FILENO) == 0 &&
      posix_spawn_file_actions_adddup2(&actions, output, STDOUT_FILENO) == 0 &&
      posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) == 0 &&
      posix_spawn(&child, argv[0], &actions, &attributes, argv, *_NSGetEnviron()) == 0;
  posix_spawn_file_actions_destroy(&actions);
  posix_spawnattr_destroy(&attributes);
  return ok;
}

}  // namespace sealed::streaming_files::detail
