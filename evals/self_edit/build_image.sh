#!/usr/bin/env bash
# Build the eval image. Run fetch_vendor.sh and make_blocks.py first.
#
# Behind an HTTPS proxy with its own CA (as in a sandboxed cloud session), set HTTPS_PROXY and
# EXTRA_CA_FILE; the CA is used only by the build stages and is not in the final image. Set BASE to
# pull the same pinned base image from a registry mirror.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
TAG="${1:-sib-self-edit:0.172.0}"

for f in "$HERE/vendor/codex/bin/codex" "$HERE/vendor/models.json" "$HERE/build/registry.json"; do
  [ -e "$f" ] || { echo "missing $f: run fetch_vendor.sh and make_blocks.py first" >&2; exit 1; }
done

rm -rf "$HERE/build/extra-ca" && mkdir -p "$HERE/build/extra-ca"
if [ -n "${EXTRA_CA_FILE:-}" ]; then cp "$EXTRA_CA_FILE" "$HERE/build/extra-ca/extra-ca.crt"; fi

NETWORK=()
if [ -n "${HTTPS_PROXY:-}" ]; then NETWORK=(--network host); fi

BASE_ARG=()
if [ -n "${BASE:-}" ]; then BASE_ARG=(--build-arg "BASE=$BASE"); fi

docker build "${NETWORK[@]}" "${BASE_ARG[@]}" --build-arg "HTTPS_PROXY=${HTTPS_PROXY:-}" \
  -f "$HERE/image/Dockerfile" -t "$TAG" "$ROOT"
docker image inspect --format '{{.Id}}' "$TAG"
