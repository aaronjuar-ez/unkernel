// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
import { isIP } from "node:net";
import { performance } from "node:perf_hooks";
import ipaddr from "ipaddr.js";

const v4Blocked = [
  "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
  "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
  "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
  "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "168.63.129.16/32",
].map((cidr) => ipaddr.parseCIDR(cidr));
const v6Global = ipaddr.parseCIDR("2000::/3");
const v6Blocked = ["2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"].map((cidr) => ipaddr.parseCIDR(cidr));

export function parseIP(value) {
  if (!isIP(value) || value.includes("%")) return null;
  return ipaddr.process(value);
}

export function publicIP(value) {
  const ip = parseIP(value);
  if (!ip) return null;
  if (ip.kind() === "ipv4") {
    if (v4Blocked.some((cidr) => ip.match(cidr))) return null;
    return { host: ip.toString(), family: 4 };
  }
  if (!ip.match(v6Global) || v6Blocked.some((cidr) => ip.match(cidr))) return null;
  return { host: ip.toString(), family: 6 };
}

export function clientIP(request, trustAzureIngress, trustCloudflareIngress = false) {
  const raw = trustCloudflareIngress
    ? request.headers["cf-connecting-ip"]
    : trustAzureIngress
    ? request.headers["x-forwarded-for"]?.split(",").at(-1)?.trim()
    : request.socket.remoteAddress;
  return typeof raw === "string" ? parseIP(raw)?.toString() ?? null : null;
}

async function detectPublicIP(family) {
  const host = family === 4 ? "1.1.1.1" : "[2606:4700:4700::1111]";
  const response = await fetch(`https://${host}/cdn-cgi/trace`, {
    redirect: "error",
    signal: AbortSignal.timeout(5000),
  });
  if (!response.ok) return null;
  return (await response.text()).match(/^ip=(\S+)$/m)?.[1] ?? null;
}

export function createEgressPolicy({ blockedCIDRs = [], blockSelfPublicIP = false, detect = detectPublicIP } = {}) {
  const blocked = blockedCIDRs.map((cidr) => {
    const [address] = cidr.split("/");
    if (isIP(address) && !address.includes("%")) {
      const [ip, bits] = ipaddr.parseCIDR(cidr);
      if (ip.kind() !== "ipv6" || !ip.isIPv4MappedAddress()) return [ip, bits];
      if (bits >= 96) return [ip.toIPv4Address(), bits - 96];
    }
    throw new Error(`Invalid BLOCKED_CIDRS entry: ${cidr}`);
  });
  const self = new Map();
  return {
    async refresh() {
      if (!blockSelfPublicIP) return;
      await Promise.all([4, 6].map(async (family) => {
        let ip;
        try {
          ip = publicIP(await detect(family));
        } catch {
          // Leave this address family blocked until it can be verified.
        }
        if (ip?.family === family) self.set(family, ip.host);
        else self.delete(family);
      }));
    },
    ready() {
      return !blockSelfPublicIP || self.size > 0;
    },
    target(value) {
      const target = publicIP(value);
      if (!target) return null;
      if (blockSelfPublicIP && (!self.has(target.family) || self.get(target.family) === target.host)) return null;
      const ip = ipaddr.parse(target.host);
      return blocked.some((cidr) => ip.kind() === cidr[0].kind() && ip.match(cidr)) ? null : target;
    },
  };
}

export function watchTCPIdle(socket, isThrottled, onIdle) {
  const timeout = 60000;
  socket.setTimeout(timeout);
  socket.on("timeout", () => {
    if (isThrottled()) socket.setTimeout(timeout);
    else onIdle();
  });
}

export class Budget {
  constructor(rate, burst, now = () => performance.now()) {
    this.rate = rate;
    this.burst = this.tokens = burst;
    this.now = now;
    this.updated = now();
  }

  take(bytes) {
    const now = this.now();
    this.tokens = Math.min(this.burst, this.tokens + (now - this.updated) * this.rate / 1000);
    this.updated = now;
    if (bytes > this.tokens) return false;
    this.tokens -= bytes;
    return true;
  }

  retryIn(bytes) {
    return Math.max(1, Math.ceil((bytes - this.tokens) * 1000 / this.rate));
  }
}
