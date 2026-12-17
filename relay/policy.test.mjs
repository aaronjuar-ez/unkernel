// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { Socket } from "node:net";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { Budget, clientIP, createEgressPolicy, publicIP, watchTCPIdle } from "./policy.mjs";

test("egress rejects non-public, mapped private, and platform addresses", () => {
  for (const ip of [
    "0.0.0.0", "10.0.0.1", "100.100.100.200", "127.0.0.1", "169.254.169.254",
    "168.63.129.16", "172.16.0.1", "192.168.0.1", "224.0.0.1", "255.255.255.255",
    "::", "::1", "::ffff:127.0.0.1", "::ffff:a9fe:a9fe", "64:ff9b::a9fe:a9fe",
    "fd00:ec2::254", "fe80::1%eth0", "ff02::1", "2002:7f00:1::", "not-an-ip",
  ]) assert.equal(publicIP(ip), null, ip);

  assert.deepEqual(publicIP("1.1.1.1"), { host: "1.1.1.1", family: 4 });
  assert.deepEqual(publicIP("::ffff:1.1.1.1"), { host: "1.1.1.1", family: 4 });
  assert.deepEqual(publicIP("2606:4700::1111"), { host: "2606:4700::1111", family: 6 });
});

test("only trust the immediate peer or the value appended by Azure ingress", () => {
  const request = { socket: { remoteAddress: "::ffff:10.0.0.1" }, headers: { "x-forwarded-for": "203.0.113.1, 198.51.100.2" } };
  assert.equal(clientIP(request, false), "10.0.0.1");
  assert.equal(clientIP(request, true), "198.51.100.2");
  assert.equal(clientIP({ ...request, headers: {} }, true), null);
});

test("Cloudflare ingress requires exactly one valid CF-Connecting-IP", () => {
  const request = {
    socket: { remoteAddress: "10.0.0.1" },
    headers: { "cf-connecting-ip": "::ffff:203.0.113.1", "x-forwarded-for": "198.51.100.2" },
  };
  assert.equal(clientIP(request, false, true), "203.0.113.1");
  assert.equal(clientIP(request, false), "10.0.0.1");
  assert.equal(clientIP(request, true), "198.51.100.2");
  for (const raw of [undefined, "", "invalid", "fe80::1%eth0", "1.1.1.1, 8.8.8.8", ["1.1.1.1", "8.8.8.8"]]) {
    request.headers["cf-connecting-ip"] = raw;
    assert.equal(clientIP(request, false, true), null);
  }
});

test("the relay refuses to trust Azure and Cloudflare ingress together", () => {
  const server = fileURLToPath(new URL("./server.mjs", import.meta.url));
  const result = spawnSync(process.execPath, [server], {
    env: { ...process.env, TRUST_AZURE_INGRESS: "1", TRUST_CLOUDFLARE_INGRESS: "1" },
    encoding: "utf8",
    timeout: 5000,
  });
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stderr, /mutually exclusive/);
});

test("egress also rejects configured IPv4, IPv6, and mapped CIDRs", () => {
  const egress = createEgressPolicy({ blockedCIDRs: ["8.8.8.0/24", "2606:4700:1::/48", "::ffff:9.9.9.0/120"] });
  assert.equal(egress.ready(), true);
  for (const ip of ["8.8.8.8", "::ffff:8.8.8.8", "2606:4700:1::42", "9.9.9.9", "192.168.0.1"]) {
    assert.equal(egress.target(ip), null, ip);
  }
  assert.deepEqual(egress.target("1.1.1.1"), { host: "1.1.1.1", family: 4 });
  assert.throws(() => createEgressPolicy({ blockedCIDRs: ["8.8.8.8"] }));
});

test("self-IP detection gates each address family and refreshes the blocked address", async () => {
  const ownIP = { 4: "8.8.8.8", 6: "invalid" };
  const egress = createEgressPolicy({
    blockSelfPublicIP: true,
    detect: async (family) => {
      if (ownIP[family] === null) throw new Error("lookup failed");
      return ownIP[family];
    },
  });
  assert.equal(egress.ready(), false);
  assert.equal(egress.target("1.1.1.1"), null);
  await egress.refresh();
  assert.equal(egress.ready(), true);
  assert.equal(egress.target("::ffff:8.8.8.8"), null);
  assert.deepEqual(egress.target("1.1.1.1"), { host: "1.1.1.1", family: 4 });
  assert.equal(egress.target("2606:4700::1111"), null);

  ownIP[4] = "9.9.9.9";
  ownIP[6] = "2606:4700:0:0::1111";
  await egress.refresh();
  assert.equal(egress.target("9.9.9.9"), null);
  assert.deepEqual(egress.target("8.8.8.8"), { host: "8.8.8.8", family: 4 });
  assert.equal(egress.target("2606:4700::1111"), null);
  assert.deepEqual(egress.target("2606:4700::1001"), { host: "2606:4700::1001", family: 6 });

  ownIP[4] = "2606:4700::1111";
  ownIP[6] = null;
  await egress.refresh();
  assert.equal(egress.ready(), false);
  assert.equal(egress.target("1.1.1.1"), null);
  assert.equal(egress.target("2606:4700::1001"), null);
});

test("a shared byte budget enforces the burst and refills at the configured rate", () => {
  let now = 0;
  const budget = new Budget(100, 200, () => now);
  assert.equal(budget.take(201), false);
  assert.equal(budget.take(200), true);
  now = 100;
  assert.equal(budget.take(11), false);
  assert.equal(budget.retryIn(11), 10);
  assert.equal(budget.take(10), true);
  now = 10_000;
  assert.equal(budget.take(201), false);
  assert.equal(budget.take(200), true);
});

test("a queued upload does not trigger a TCP idle close", (t) => {
  const socket = new Socket();
  t.after(() => socket.destroy());
  const inbound = [{ uploadId: 1 }];
  const idle = t.mock.fn();
  const setTimeout = t.mock.method(socket, "setTimeout");
  watchTCPIdle(socket, () => inbound.some((entry) => entry.uploadId === 1), idle);
  socket.emit("timeout");
  assert.equal(idle.mock.callCount(), 0);
  assert.equal(setTimeout.mock.callCount(), 2);
});

test("an idle timeout still fires after multiple throttled timeouts", (t) => {
  const socket = new Socket();
  t.after(() => socket.destroy());
  let throttled = true;
  const idle = t.mock.fn();
  watchTCPIdle(socket, () => throttled, idle);
  socket.emit("timeout");
  socket.emit("timeout");
  assert.equal(idle.mock.callCount(), 0);
  throttled = false;
  socket.emit("timeout");
  assert.equal(idle.mock.callCount(), 1);
});
