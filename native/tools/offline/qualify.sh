#!/usr/bin/env bash
# A trusted host runs this script after reviewing the exact checkout.
# 'prepare' is the only networked phase. 'run' requires the saved local image ID.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../../.."
[[ $(uname -sm) == "Linux x86_64" && $# == 2 && $2 == /* ]] || exit 64
work=$(mktemp -d)
container=''
finish(){
  if [[ -n $container ]]; then docker rm -f "$container" >/dev/null || :; fi
  rm -rf -- "$work"
}
trap finish EXIT
if [[ $1 == prepare ]]; then
  [[ ! -e $2 ]]
  mkdir "$work/tools"
  cp -L "$(command -v node)" "$work/tools/node"
  cp -R build/{provider,vault-dep} "$work/tools/"
  [[ -z $(find "$work/tools" ! -type f ! -type d -print -quit) ]]
  docker build -f .oss-scanner/Toolchain --iidfile "$work/id" "$work/tools"
  cp "$work/id" "$2"
  exit
fi
[[ $1 == run && ! -e $2 && -f ${SEALED_TOOLCHAIN_FILE:-} ]] || exit 64
base=$(cat "$SEALED_TOOLCHAIN_FILE")
[[ $base =~ ^sha256:[0-9a-f]{64}$ ]]
commit=$(git rev-parse HEAD)
tree=$(git rev-parse 'HEAD^{tree}')
[[ "$commit" == "${GITHUB_SHA:-$commit}" ]]
git diff --exit-code HEAD -- .oss-scanner native/tools/offline
git archive --format=tar "$commit" >"$work/source.tar"
source_hash=$(sha256sum "$work/source.tar" | cut -d' ' -f1)
# A private, content-derived tag selects the prebuilt toolchain without pulling.
tag="sealed-offline-toolchain:${base#sha256:}"
docker image tag "$base" "$tag"
[[ $(docker image inspect --format '{{.Id}}' "$tag") == "$base" ]]
docker build --no-cache --pull=false --network=none --build-arg "TOOLCHAIN=$tag" \
  --iidfile "$work/candidate" -f .oss-scanner/Dockerfile - <"$work/source.tar"
image=$(cat "$work/candidate")
[[ $image =~ ^sha256:[0-9a-f]{64}$ ]]
# Compare independently compiled native binaries and archives, not image IDs
# or variable test durations. Both inputs use the very same toolchain digest.
docker build --no-cache --pull=false --network=none --build-arg "TOOLCHAIN=$tag" \
  --iidfile "$work/repeat" -f .oss-scanner/Dockerfile - <"$work/source.tar"
repeat=$(cat "$work/repeat")
[[ $repeat =~ ^sha256:[0-9a-f]{64}$ ]]
for pass in candidate repeat; do
  id=$image
  if [[ $pass == repeat ]]; then id=$repeat; fi
  docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
    --read-only --user 10001:10001 --entrypoint /bin/bash "$id" -ec '
      cd /work/native
      shopt -s nullglob
      for file in sealed-* libsealed-*.a; do
        [[ -f "$file" && ! -L "$file" && ( -x "$file" || "$file" == *.a ) ]] || continue
        sha256sum -- "$file"
      done' > "$work/$pass.sha256"
done
test -s "$work/candidate.sha256"
cmp "$work/candidate.sha256" "$work/repeat.sha256"
container=$(docker create --network none --cap-drop ALL --security-opt no-new-privileges \
  --ulimit memlock=67108864:67108864 \
  --no-healthcheck --pids-limit 512 --memory 4g --memory-swap 4g --user 10001:10001 \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=512m,mode=1777 "$image")
[[ $(docker inspect --format '{{.HostConfig.NetworkMode}} {{.HostConfig.Privileged}}' "$container") == 'none false' ]]
# No guest output becomes a runner command.
docker start -a "$container" >"$work/worker.log" 2>&1 || {
  # Include early failing test names even when later cases succeed.
  grep -E 'Test +#[0-9]+: .*\*\*\*(Failed|Timeout|Exception)' "$work/worker.log" | \
    cut -c1-180 | sed 's/^/case | /' >&2 || :
  tail -50 "$work/worker.log" | sed 's/^/worker | /' >&2
  exit 1
}
[[ $(docker inspect --format '{{.State.ExitCode}} {{.State.OOMKilled}}' "$container") == '0 false' ]]
mkdir "$2"
cp "$work/candidate.sha256" "$2/payload.sha256"
for f in inventory.json results.xml; do docker cp "$container:/work/results/$f" "$2/$f"; done
docker cp "$container:/opt/packages.tsv" "$2/packages.tsv"
# Append the second image ID after source_hash to keep earlier coordinates stable.
ctx=("$commit" "$tree" "${GITHUB_RUN_ID:?}" "${GITHUB_RUN_ATTEMPT:?}" "${base#sha256:}" "${image#sha256:}" "$source_hash" "${repeat#sha256:}")
pin=$(node native/tools/offline/grade.mjs seal "$2" "$work/repeat.sha256" "${ctx[@]}")
printf 'SEALED_OFFLINE_RECEIPT %s %s\n' "$pin" "${ctx[*]}"
node native/tools/offline/grade.mjs grade "$2" "$pin" "${ctx[@]}"
