# unkernel Wisp relay

This is a TCP-only Wisp v1 relay. It accepts WebSockets at `/` and serves
`GET /healthz`. Terminate TLS at the host's ingress and set
`KW_WISP=wss://wisp.ajuarez.net/` in the website's build environment.

| Environment variable | Default | Meaning |
| --- | --- | --- |
| `PORT` | `8080` | HTTP listen port |
| `EXTRA_ORIGINS` | empty | Comma-separated exact origins, in addition to `https://unkernel.ajuarez.net`; no wildcards |
| `ALLOW_PORTS` | empty | Optional comma-separated allowlist; empty permits any TCP port unless denied |
| `DENY_PORTS` | `25` | Comma-separated denylist, taking precedence over the allowlist |
| `MAX_CONNECTIONS_PER_IP` | `4` | Concurrent WebSockets |
| `MAX_STREAMS_PER_IP` | `32` | Concurrent TCP streams across the IP's WebSockets |
| `BYTES_PER_SECOND_PER_IP` | `2097152` | Shared ingress and egress token refill rate |
| `BURST_BYTES_PER_IP` | `33554432` | Shared burst allowance |
| `TRUST_AZURE_INGRESS` | off | Set to `1` only when Azure Container Apps ingress is the sole entry point; trust the rightmost IP Azure appends to X-Forwarded-For |
| `TRUST_CLOUDFLARE_INGRESS` | off | Set to `1` only when Cloudflare ingress is the sole entry point; require one valid `CF-Connecting-IP` header. Mutually exclusive with Azure trust |
| `BLOCK_SELF_PUBLIC_IP` | off | Set to `1` to discover and block the relay's own public egress IPs using Cloudflare's HTTPS trace service, at startup and every 10 minutes. Each address family is blocked until verified and if its refresh fails |
| `BLOCKED_CIDRS` | empty | Extra comma-separated IPv4/IPv6 CIDRs to deny, including public addresses routed back to the local network |

On Azure, use one replica for these in-memory limits, HTTP ingress targeting
`PORT`, and a DNS-only record so Azure sees the original client IP. Do not
expose the container directly when trusting forwarded headers. Origin checks
restrict browsers, but are not authentication for non-browser clients.
Use authenticated ingress if the relay is intended to be private.

Use the Container Apps Consumption plan with 0 minimum and 1 maximum
replica, 0.25 vCPU, 0.5 GiB, and no log destination. The relay workflow
publishes an image tagged with its commit SHA to
`ghcr.io/aaronjuar-ez/unkernel-relay` for Linux amd64 and arm64 after changes land on `main`. Make
the GHCR package public after its first publish, then deploy the SHA tag
without registry credentials. Do not provision Azure Container Registry.

## Raspberry Pi with Cloudflare Tunnel

On a 64-bit Raspberry Pi (or x86-64 Linux) with host `cloudflared`, run:

```sh
curl -fsSL https://raw.githubusercontent.com/aaronjuar-ez/unkernel/main/relay/install-pi.sh | sudo sh
```

The installer uses Docker 28 or newer (installs Docker when missing), binds
only to `127.0.0.1:8790`, and requires an IPv4-only default bridge so global
LAN IPv6 stays unreachable. Keep the host and default bridge peers trusted:
they can reach the relay directly, without Cloudflare setting the client IP.
The relay blocks private destinations and the observed public IPv4 to guard
against NAT hairpinning. Include any other locally routed public addresses in
`BLOCKED_CIDRS` (pass it through `sudo env BLOCKED_CIDRS=… sh` instead of
`sudo sh`). `/healthz` is not ready until public IP detection succeeds.
Run the installer again to pull an update; it does not schedule auto-updates.

On the existing tunnel, configure a public HTTP route from
`wisp.ajuarez.net` to `http://127.0.0.1:8790` and its DNS record. Preserve
the original `CF-Connecting-IP` header. Verify `https://wisp.ajuarez.net/healthz`
and try `?wisp=wss://wisp.ajuarez.net/` on the site before setting production
`KW_WISP=wss://wisp.ajuarez.net/` and rebuilding the Vercel deployment.

For a local test, run these commands from the repository root:

```sh
docker build -t unkernel-relay relay
docker build --target test -t unkernel-relay-test relay
docker run --rm -d --name unkernel-relay -p 127.0.0.1:8080:8080 unkernel-relay
curl -fsS http://127.0.0.1:8080/healthz
docker run --rm unkernel-relay-test
docker run --rm --network container:unkernel-relay unkernel-relay-test node smoke.mjs
docker stop unkernel-relay
```
