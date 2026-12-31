// Measure isolated OpenMLS trial processes with the same resource accounting on each run.
// The trial emits one CSV row on stdout. This driver emits a separate resource CSV on stderr.
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static std::int64_t micros(timeval t) {
  return static_cast<std::int64_t>(t.tv_sec) * 1000000 + t.tv_usec;
}

int main(int argc, char** argv) {
  if (argc != 2) return 64;
  std::fprintf(stderr, "leaves,user_us,system_us,process_peak_bytes\n");
  const char* sizes[] = {"32", "100", "500", "1000"};
  for (const auto* leaves : sizes) {
    const auto child = fork();
    if (child < 0) return 1;
    if (child == 0) {
      execl(argv[1], argv[1], leaves, static_cast<char*>(nullptr));
      _exit(127);
    }
    int status = 0;
    rusage usage{};
    pid_t result;
    do { result = wait4(child, &status, 0, &usage); } while (result < 0 && errno == EINTR);
    if (result != child || !WIFEXITED(status) || WEXITSTATUS(status) || usage.ru_maxrss <= 0) return 1;
#if defined(__APPLE__)
    const auto bytes = usage.ru_maxrss;
#elif defined(__linux__)
    const auto bytes = usage.ru_maxrss * 1024;
#else
#error "Check the platform units for ru_maxrss first."
#endif
    std::fprintf(stderr, "%s,%lld,%lld,%lld\n", leaves,
                 static_cast<long long>(micros(usage.ru_utime)),
                 static_cast<long long>(micros(usage.ru_stime)), static_cast<long long>(bytes));
  }
}
