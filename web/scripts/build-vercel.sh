#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 unkernel contributors
set -euo pipefail

release=v0.3.0-261211-8c60aa6
base_url="https://github.com/pithings/unkernel/releases/download/$release"
assets=$(mktemp -d)
trap 'rm -rf -- "$assets"' EXIT

for file in unkernel.wasm distros.json alpine.erofs debian.erofs virgl.mjs virgl.wasm kwvk-naga.wasm; do
  curl --fail --silent --show-error --location --retry 3 "$base_url/$file" --output "$assets/$file"
done

NITRO_PRESET=vercel KW_KERNEL="$assets/unkernel.wasm" KW_DISTROS="$assets" \
  KW_GL="$assets" KW_VK="$assets" pnpm build:web

mkdir -p .vercel
rm -rf -- .vercel/output
mv web/.vercel/output .vercel/output
