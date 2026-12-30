#!/usr/bin/env bash
set -euo pipefail

for arch in amd64 arm64; do
  target="dist/linux-$arch"
  mkdir -p "$target/docs"
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -o "$target/rdp-sni-router" .
  cp config.example.yaml "$target/config.yaml"
  cp README.md "$target/"
  cp docs/design.md "$target/docs/"
  tar -C "$target" -czf "dist/rdp-sni-router-linux-$arch.tar.gz" rdp-sni-router config.yaml README.md docs/design.md
done
