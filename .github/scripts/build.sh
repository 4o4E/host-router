#!/usr/bin/env bash
set -euo pipefail

for arch in amd64 arm64; do
  target="dist/linux-$arch"
  mkdir -p "$target/docs"
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -o "$target/host-router" .
  cp config.example.yaml "$target/config.yaml"
  cp smb.example.yaml "$target/"
  cp README.md "$target/"
  cp docs/design.md "$target/docs/"
  tar -C "$target" -czf "dist/host-router-linux-$arch.tar.gz" host-router config.yaml smb.example.yaml README.md docs/design.md
done
