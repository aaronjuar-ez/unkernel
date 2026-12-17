#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
set -eu

fail() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

case "$(uname -m)" in
    aarch64|arm64|x86_64) ;;
    *) fail "A 64-bit ARM or x86 Linux OS is required." ;;
esac
[ "$(uname -s)" = Linux ] || fail "Linux is required."
[ "$(getconf LONG_BIT)" = 64 ] || fail "A 64-bit userland is required."
[ "$(id -u)" = 0 ] || fail "Run this installer with sudo."

if ! command -v docker >/dev/null 2>&1; then
    docker_install=$(mktemp)
    trap 'rm -f "$docker_install"' 0
    curl -fsSL https://get.docker.com -o "$docker_install"
    sh "$docker_install"
fi

docker_version=$(docker version --format '{{.Server.Version}}') || fail "Could not reach the Docker daemon."
docker_major=${docker_version%%.*}
[ "$docker_major" -ge 28 ] || fail "Docker 28+ is required to keep localhost-published ports off the LAN."

# The default bridge must remain IPv4-only so global LAN IPv6 is unreachable.
bridge_ipv6=$(docker network inspect --format '{{.EnableIPv6}}' bridge)
[ "$bridge_ipv6" = false ] || fail "Docker's default bridge must be IPv4-only."

image=ghcr.io/aaronjuar-ez/unkernel-relay:latest
name=unkernel-relay
docker pull "$image"
if docker container inspect "$name" >/dev/null 2>&1; then
    docker rm -f "$name"
fi
docker run -d --name "$name" --restart unless-stopped --network bridge \
    --memory 128m -p 127.0.0.1:8790:8080 \
    -e TRUST_CLOUDFLARE_INGRESS=1 -e BLOCK_SELF_PUBLIC_IP=1 \
    -e "BLOCKED_CIDRS=${BLOCKED_CIDRS:-}" "$image"

attempt=0
while [ "$attempt" -lt 20 ]; do
    if curl -fsS --max-time 2 http://127.0.0.1:8790/healthz >/dev/null 2>&1; then
        printf 'OK: unkernel relay is ready at http://127.0.0.1:8790\n'
        exit 0
    fi
    attempt=$((attempt + 1))
    sleep 1
done
fail "Relay did not become ready; see: sudo docker logs $name"
