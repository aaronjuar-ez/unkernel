// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
import { Resolver } from "node:dns/promises";
import { createServer } from "node:http";
import { connect, isIP } from "node:net";
import { WebSocketServer } from "ws";
import { Budget, clientIP, createEgressPolicy, watchTCPIdle } from "./policy.mjs";

const env = process.env;
const csv = (value) => (value ?? "").split(",").map((s) => s.trim()).filter(Boolean);
function integer(name, value, max) {
  const n = Number(value);
  if (!/^\d+$/.test(value) || !Number.isSafeInteger(n) || n < 1 || n > max) {
    throw new Error(`Invalid ${name}: expected an integer from 1 to ${max}`);
  }
  return n;
}
const limit = (name, fallback, max = 2 ** 31 - 1) => integer(name, env[name] ?? fallback, max);
const ports = (name, fallback) => new Set(csv(env[name] ?? fallback).map((p) => integer(name, p, 65535)));
const port = limit("PORT", "8080", 65535);
const allowedPorts = ports("ALLOW_PORTS");
const deniedPorts = ports("DENY_PORTS", "25");
const origins = new Set(["https://unkernel.ajuarez.net", ...csv(env.EXTRA_ORIGINS)]);
for (const origin of origins) {
  const url = new URL(origin);
  if (url.origin !== origin || !["http:", "https:"].includes(url.protocol)) throw new Error("Invalid origin in EXTRA_ORIGINS");
}
const peerLimit = limit("MAX_CONNECTIONS_PER_IP", "4", 128);
const streamLimit = limit("MAX_STREAMS_PER_IP", "32", 128);
const byteRate = limit("BYTES_PER_SECOND_PER_IP", "2097152");
const byteBurst = limit("BURST_BYTES_PER_IP", "33554432");
const trustAzureIngress = env.TRUST_AZURE_INGRESS === "1";
const trustCloudflareIngress = env.TRUST_CLOUDFLARE_INGRESS === "1";
if (trustAzureIngress && trustCloudflareIngress) {
  throw new Error("TRUST_AZURE_INGRESS and TRUST_CLOUDFLARE_INGRESS are mutually exclusive");
}
const blockSelfPublicIP = env.BLOCK_SELF_PUBLIC_IP === "1";
const egress = createEgressPolicy({ blockedCIDRs: csv(env.BLOCKED_CIDRS), blockSelfPublicIP });
const peers = new Map();
const maxDataPayload = 64 * 1024;
const windowSize = 4;
let totalStreams = 0;
const CONNECT = 1, DATA = 2, CONTINUE = 3, CLOSE = 4;
const CLOSED = 0x02, NETWORK_ERROR = 0x03, INVALID = 0x41, UNREACHABLE = 0x42;
const REFUSED = 0x44, TIMEOUT = 0x47, BLOCKED = 0x48, THROTTLED = 0x49;

const server = createServer({ requestTimeout: 10000, headersTimeout: 10000 }, (req, res) => {
  if (req.method === "GET" && req.url === "/healthz") {
    const ready = egress.ready();
    res.writeHead(ready ? 200 : 503, { "Content-Type": "text/plain" }).end(ready ? "ok\n" : "public IP unavailable\n");
  } else {
    res.writeHead(404).end();
  }
});
const wss = new WebSocketServer({ noServer: true, maxPayload: maxDataPayload + 5, perMessageDeflate: false });

function reject(socket, status) {
  socket.once("error", () => socket.destroy());
  socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
}

server.on("upgrade", (req, socket, head) => {
  if (req.url !== "/") return reject(socket, "404 Not Found");
  if (!origins.has(req.headers.origin)) return reject(socket, "403 Forbidden");
  const ip = clientIP(req, trustAzureIngress, trustCloudflareIngress);
  if (!ip) return reject(socket, "403 Forbidden");
  let peer = peers.get(ip);
  if (wss.clients.size >= 128 || (peer ? peer.connections >= peerLimit : peers.size >= 4096)) {
    return reject(socket, "429 Too Many Requests");
  }
  wss.handleUpgrade(req, socket, head, (ws) => {
    if (!peer) {
      peer = { connections: 0, streams: 0, budget: new Budget(byteRate, byteBurst), idleSince: 0 };
      peers.set(ip, peer);
    }
    peer.connections++;
    session(ws, peer);
  });
});

const live = new WeakSet();
setInterval(() => {
  for (const ws of wss.clients) {
    if (ws.isPaused) continue;
    if (!live.delete(ws)) ws.terminate();
    else ws.ping();
  }
  const expire = Date.now() - Math.max(60000, 1000 * byteBurst / byteRate);
  for (const [ip, peer] of peers) {
    if (!peer.connections && peer.idleSince < expire) peers.delete(ip);
  }
}, 30000).unref();

function session(ws, peer) {
  const streams = new Map();
  const credit = Buffer.alloc(4);
  const inbound = [];
  let inboundBytes = 0, inboundTimer;
  credit.writeUInt32LE(windowSize);
  live.add(ws);
  ws.on("pong", () => live.add(ws));
  ws.on("error", () => ws.terminate());
  ws.on("close", () => {
    clearTimeout(inboundTimer);
    for (const st of streams.values()) close(st);
    if (--peer.connections === 0) peer.idleSince = Date.now();
  });

  function send(type, id, payload, callback) {
    if (ws.readyState !== ws.OPEN) return;
    if (ws.bufferedAmount > 1024 * 1024) return ws.terminate();
    const packet = Buffer.allocUnsafe(5 + payload.length);
    packet.writeUInt8(type);
    packet.writeUInt32LE(id, 1);
    payload.copy(packet, 5);
    ws.send(packet, callback);
  }

  function close(st, reason) {
    if (streams.get(st.id) !== st) return;
    streams.delete(st.id);
    totalStreams--;
    peer.streams--;
    clearTimeout(st.readTimer);
    st.resolver?.cancel();
    st.socket?.destroy();
    if (reason) send(CLOSE, st.id, Buffer.from([reason]));
  }

  function write(st, payload) {
    st.socket.write(payload, (err) => {
      if (err) return close(st, NETWORK_ERROR);
      if (--st.pending === 0 && st.credit === 0 && streams.get(st.id) === st) {
        st.credit = windowSize;
        send(CONTINUE, st.id, credit);
      }
    });
  }

  function read(st) {
    if (st.sending || st.readTimer || ws.readyState !== ws.OPEN || streams.get(st.id) !== st) return;
    const size = Math.min(st.socket.readableLength, maxDataPayload, peer.budget.burst);
    if (!size) return void st.socket.read(0);
    function retry(ms) {
      st.readTimer = setTimeout(() => {
        st.readTimer = undefined;
        read(st);
      }, ms);
    }
    if (ws.bufferedAmount > 512 * 1024) return retry(20);
    if (!peer.budget.take(size)) return retry(peer.budget.retryIn(size));
    const chunk = st.socket.read(size);
    st.sending = true;
    send(DATA, st.id, chunk, (err) => {
      if (err) return ws.terminate();
      st.sending = false;
      read(st);
    });
  }

  async function open(id, payload) {
    const rejectStream = (reason) => send(CLOSE, id, Buffer.from([reason]));
    if (payload.length < 4 || payload.length > 256) return rejectStream(INVALID);
    if (payload[0] !== 1) return rejectStream(BLOCKED);
    const port = payload.readUInt16LE(1);
    if (!port || deniedPorts.has(port) || (allowedPorts.size && !allowedPorts.has(port))) return rejectStream(BLOCKED);
    const host = payload.toString("utf8", 3);
    const literal = isIP(host) !== 0;
    const name = host.replace(/\.$/, "");
    if (!literal && (!name || name.split(".").some((label) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label)))) {
      return rejectStream(INVALID);
    }
    if (peer.streams >= streamLimit || totalStreams >= 128) return rejectStream(THROTTLED);
    const st = { id, credit: windowSize, pending: 0, queue: [], resolver: null, socket: null };
    streams.set(id, st);
    totalStreams++;
    peer.streams++;

    try {
      let candidates = [host];
      if (!literal) {
        st.resolver = new Resolver({ timeout: 2500, tries: 2 });
        const results = await Promise.allSettled([st.resolver.resolve4(name), st.resolver.resolve6(name)]);
        candidates = results.flatMap((result) => result.status === "fulfilled" ? result.value : []);
      }
      if (streams.get(id) !== st) return;
      if (!candidates.length) return close(st, UNREACHABLE);
      const target = candidates.map(egress.target).find(Boolean);
      if (!target) return close(st, BLOCKED);
      const socket = st.socket = connect({ ...target, port, autoSelectFamily: false });
      watchTCPIdle(socket,
        () => st.readTimer || st.sending || inbound.some((entry) => entry.uploadId === id),
        () => close(st, TIMEOUT));
      socket.on("error", (err) => close(st, err.code === "ECONNREFUSED" ? REFUSED : NETWORK_ERROR));
      socket.on("end", () => close(st, CLOSED));
      socket.on("close", () => close(st, CLOSED));
      socket.on("readable", () => read(st));
      for (const chunk of st.queue.splice(0)) write(st, chunk);
    } catch {
      close(st, UNREACHABLE);
    }
  }

  function onPacket(packet) {
    const id = packet.readUInt32LE(1);
    const st = streams.get(id);
    const payload = packet.subarray(5);
    if (!id) return ws.close(1002);
    switch (packet[0]) {
      case CONNECT:
        if (st) return ws.close(1002);
        void open(id, payload);
        break;
      case DATA:
        if (!st) return;
        if (st.credit === 0) return close(st, THROTTLED);
        st.credit--;
        st.pending++;
        if (st.socket) write(st, payload);
        else st.queue.push(payload);
        break;
      case CLOSE:
        if (st) close(st);
        break;
      default:
        ws.close(1002);
    }
  }

  function drainInbound() {
    if (ws.readyState !== ws.OPEN) return;
    while (inbound.length) {
      const entry = inbound[0];
      const size = Math.min(entry.remaining, peer.budget.burst);
      if (!peer.budget.take(size)) {
        ws.pause();
        inboundTimer = setTimeout(() => {
          inboundTimer = undefined;
          drainInbound();
        }, peer.budget.retryIn(size));
        return;
      }
      entry.remaining -= size;
      if (entry.remaining) continue;
      inbound.shift();
      inboundBytes -= entry.packet.length;
      onPacket(entry.packet);
      if (ws.readyState !== ws.OPEN) return;
    }
    if (ws.isPaused) {
      live.add(ws);
      ws.resume();
    }
  }

  ws.on("message", (packet, binary) => {
    if (!binary || packet.length < 5) return ws.close(1002);
    inboundBytes += packet.length;
    if (inboundBytes > windowSize * (maxDataPayload + 5)) return ws.terminate();
    const uploadId = packet[0] === DATA ? packet.readUInt32LE(1) : 0;
    inbound.push({ packet, remaining: packet.length, uploadId });
    if (!inboundTimer) drainInbound();
  });

  send(CONTINUE, 0, credit);
}

if (blockSelfPublicIP) {
  void egress.refresh();
  setInterval(() => void egress.refresh(), 10 * 60 * 1000).unref();
}
server.listen(port, "0.0.0.0", () => console.log(`Wisp relay listening on port ${port}`));
