#!/usr/bin/env bash
# Private development only. No public bind, key upload, or automatic host trust.
set -euo pipefail
umask 077
export LC_ALL=C
root="$(cd "$(dirname "$0")/../.." && pwd)"
home="${SEALED_PREVIEW_HOME:-$HOME/.sealed-private-preview}"
[[ "$home" == /* ]] || { echo "Use an absolute SEALED_PREVIEW_HOME" >&2; exit 1; }
mkdir -p "$home"/{lan-keys,lan-peers,username-index}
fail() { echo "$*" >&2; exit 1; }
handle() {
  [[ "$1" =~ ^[a-z0-9_][a-z0-9_.-]{1,30}[a-z0-9_]$ && "$1" != *..* ]] || fail "Invalid normalized username"
}
address() {
  local n
  [[ "$1" =~ ^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.) ]] || fail "Private IPv4 required"
  [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || fail "Invalid IPv4"
  for n in ${1//./ }; do
    [[ "$n" == 0 || "$n" != 0* ]] && (( n <= 255 )) || fail "Invalid octet"
  done
  (( n > 0 && n < 255 )) || fail "Invalid host"
}
case "${1:-}" in
  export)
    handle "$2"
    dev="$(head -n 1 "$home/username-index/$2")"
    [[ "$dev" =~ ^[a-f0-9]{64}$ && $(wc -c < "$home/$2.vk") -eq 1952 ]] || fail "Missing public identity"
    mkdir "$3"
    printf '%s\n%s\n' "$2" "$dev" > "$3/contact"
    cp "$home/$2.vk" "$3/root.vk"
    (cd "$3"; openssl dgst -sha256 contact root.vk)
    ;;
  import)
    address "$3"
    [[ -f "$2/contact" && -f "$2/root.vk" && ! -L "$2/contact" && ! -L "$2/root.vk" ]] || fail "Invalid contact files"
    [[ $(wc -c < "$2/contact") -le 98 && $(wc -c < "$2/root.vk") -eq 1952 ]] || fail "Bad card lengths"
    snapshot=$(mktemp -d "$home/.contact.XXXXXXXX")
    trap 'rm -rf "$snapshot"' EXIT
    cp "$2/contact" "$2/root.vk" "$snapshot/"
    set -- import "$snapshot" "$3"
    [[ $(wc -c < "$2/root.vk") -eq 1952 ]] || fail "Bad key length"
    name="$(head -n 1 "$2/contact")"
    handle "$name"
    dev="$(sed -n '2p' "$2/contact")"
    [[ "$dev" =~ ^[a-f0-9]{64}$ ]] || fail "Invalid device"
    printf '%s\n%s\n' "$name" "$dev" | cmp -s - "$2/contact" || fail "Invalid contact"
    idx="$home/username-index/$name"
    key="$home/lan-keys/$dev"
    route="$home/lan-peers/$dev"
    for path in "$idx" "$key" "$route"; do
      [[ ! -e "$path" && ! -L "$path" ]] || fail "Existing identity or route. Refusing replacement."
    done
    (cd "$2"; openssl dgst -sha256 contact root.vk)
    echo "Compare BOTH hashes with the owner in person. Type verified to import @$name at $3." >&2
    read -r answer
    [[ "$answer" == verified ]] || fail "Canceled"
    set -C
    cat "$2/root.vk" > "$key"
    printf '%s\n' "$3" > "$route"
    printf '%s\n\n%s\n' "$dev" "$key" > "$idx"
    ;;
  run)
    address "$2"
    export SEALED_LAN_IP="$2" SEALED_PREVIEW_HOME="$home"
    export SEALED_PREVIEW_CLUSTER="${SEALED_PREVIEW_CLUSTER:-$home/cluster}"
    export SEALED_PREVIEW_MAILBOX_PORT=19460 SEALED_PREVIEW_TRANSPORT=mailbox SEALED_PREVIEW_ALLOW_SPOOL=0
    pki="$SEALED_PREVIEW_CLUSTER/pki"
    [[ -s "$pki/ca.crt" && -s "$pki/mailbox-1/spki.pin" ]] || fail "Provision the mailbox public CA and pin first"
    grep -Eq '^[a-fA-F0-9]{64}$' "$pki/mailbox-1/spki.pin" || fail "Invalid mailbox pin"
    app="${SEALED_DESKTOP_BIN:-$root/build/preview-package/Sealed.app/Contents/MacOS/Sealed}"
    [[ -x "$app" ]] || fail "Build the desktop preview or set SEALED_DESKTOP_BIN"
    exec "$app" "$home/personal"
    ;;
  *) fail "Use export USER NEW_DIRECTORY | import DIRECTORY PEER_IP | run LOCAL_IP" ;;
esac
