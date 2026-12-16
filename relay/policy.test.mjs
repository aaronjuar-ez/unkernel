// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
import assert from "node:assert/strict";
import { Socket } from "node:net";
import test from "node:test";
import { Budget, clientIP, publicIP, watchTCPIdle } from "./policy.mjs";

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
