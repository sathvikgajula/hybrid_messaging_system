#!/usr/bin/env bash
# Sourced only by the dedicated Android emulator driver. sys.boot_completed
# can precede Binder service registration. Retry only that exact condition,
# never an APK install, an instrumentation result or a permissions failure.
disable_trial_radio() {
  local radio=$1 service=$2 log rc deadline=$((SECONDS + 90))
  while :; do
    if log=$(device shell svc "$radio" disable 2>&1); then
      printf 'offline trial: disabled %s\n' "$radio"
      return 0
    else
      rc=$?
    fi
    log=${log//$'\r'/}
    if [[ "$log" != "cmd: Can't find service: $service" || $rc != 20 || $SECONDS -ge $deadline ]]; then
      printf 'offline trial: %s failed (%s) %s\n' "$radio" "$rc" "$log" >&2
      return "$rc"
    fi
    printf 'offline trial: waiting for %s service\n' "$service" >&2
    sleep 2
  done
}
