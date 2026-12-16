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

On Azure, use one replica for these in-memory limits, HTTP ingress targeting
`PORT`, and a DNS-only record so Azure sees the original client IP. Do not
expose the container directly when trusting forwarded headers. Origin checks
restrict browsers, but are not authentication for non-browser clients.
Use authenticated ingress if the relay is intended to be private.

Use the Container Apps Consumption plan with 0 minimum and 1 maximum
replica, 0.25 vCPU, 0.5 GiB, and no log destination. The relay workflow
publishes an image tagged with its commit SHA to
`ghcr.io/aaronjuar-ez/unkernel-relay` after changes land on `main`. Make
the GHCR package public after its first publish, then deploy the SHA tag
without registry credentials. Do not provision Azure Container Registry.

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
