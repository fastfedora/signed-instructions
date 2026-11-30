#!/usr/bin/env bash
# Download the pinned third-party pieces of the eval image into vendor/.
#
# Everything is fetched from its upstream at a pinned version, so the image does not depend on a
# distribution's package mirror:
#   - Codex CLI 0.172.0, linux-x64 build, from npm
#   - Codex's model catalog (models.json) at the rust-v0.172.0 tag, so the auto reviewer can be
#     pinned to a model of our choosing (the catalog's `codex-auto-review` entry)
#   - bubblewrap 0.11.0 source, which Codex's Linux sandbox needs
#   - libcap 2.78 from conda-forge, statically linked into bwrap
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
V="$HERE/vendor"
CODEX_VERSION=0.172.0
BWRAP_VERSION=0.11.0
LIBCAP_PKG=libcap-2.78-hd0affe5_0.conda
mkdir -p "$V"

if [ ! -x "$V/codex/bin/codex" ]; then
  tmp="$(mktemp -d)"
  (cd "$tmp" && npm pack -q "@openai/codex@${CODEX_VERSION}-linux-x64" >/dev/null \
     && tar xzf "openai-codex-${CODEX_VERSION}-linux-x64.tgz")
  rm -rf "$V/codex" && mv "$tmp/package/vendor/x86_64-unknown-linux-musl" "$V/codex"
  rm -rf "$tmp"
fi

if [ ! -s "$V/models.json" ]; then
  tmp="$(mktemp -d)"
  git clone -q --depth 1 --branch "rust-v${CODEX_VERSION}" --filter=blob:none --no-checkout \
    https://github.com/openai/codex.git "$tmp/codex"
  git -C "$tmp/codex" show HEAD:codex-rs/models-manager/models.json > "$V/models.json"
  rm -rf "$tmp"
fi

if [ ! -s "$V/bwrap.tar.xz" ]; then
  curl -fsSL -o "$V/bwrap.tar.xz" \
    "https://github.com/containers/bubblewrap/releases/download/v${BWRAP_VERSION}/bubblewrap-${BWRAP_VERSION}.tar.xz"
fi

if [ ! -s "$V/libcap/lib/libcap.a" ]; then
  tmp="$(mktemp -d)"
  curl -fsSL -o "$tmp/libcap.conda" "https://conda.anaconda.org/conda-forge/linux-64/${LIBCAP_PKG}"
  rm -rf "$V/libcap"
  uv run -q --no-project --with zstandard python - "$tmp/libcap.conda" "$V/libcap" <<'EOF'
import io, sys, tarfile, zipfile
import zstandard
pkg, out = sys.argv[1], sys.argv[2]
z = zipfile.ZipFile(pkg)
for name in z.namelist():
    if name.startswith("pkg-") and name.endswith(".tar.zst"):
        data = zstandard.ZstdDecompressor().decompressobj().decompress(z.read(name))
        tarfile.open(fileobj=io.BytesIO(data)).extractall(out, filter="data")
EOF
  # static link only, with a pkg-config file that points at the copy inside the build stage
  rm -f "$V"/libcap/lib/libcap.so*
  cat > "$V/libcap/lib/pkgconfig/libcap.pc" <<'EOF'
prefix=/opt/libcap
libdir=${prefix}/lib
includedir=${prefix}/include
Name: libcap
Description: libcap - linux capabilities library
Version: 2.78
Libs: -L${libdir} -l:libcap.a
Cflags: -I${includedir}
EOF
  rm -rf "$tmp"
fi

echo "vendor ready: codex $("$V/codex/bin/codex" --version 2>/dev/null || echo '?'), $(du -sh "$V" | cut -f1)"
