#!/usr/bin/env bash
# Build static release binaries into dist/ with a SHA-256 checksum file.
# Usage: scripts/build.sh VERSION
set -euo pipefail
version="${1:?usage: scripts/build.sh VERSION}"
rm -rf dist
mkdir -p dist
for target in linux/amd64 linux/arm64 linux/arm darwin/arm64 darwin/amd64; do
  os="${target%/*}"
  arch="${target#*/}"
  out="dist/rebootproof-${os}-${arch}"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags "-s -w -X main.version=${version}" -o "$out" .
done
(cd dist && sha256sum rebootproof-* > SHA256SUMS 2>/dev/null || shasum -a 256 rebootproof-* > SHA256SUMS)
ls -l dist
