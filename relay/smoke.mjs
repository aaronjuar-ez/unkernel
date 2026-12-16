// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
import assert from "node:assert/strict";
import test from "node:test";
import WebSocket from "ws";

const url = process.argv[2] ?? "ws://127.0.0.1:8080/";
const origin = "https://unkernel.ajuarez.net";

function packet(type, id, payload) {
  const data = Buffer.alloc(5 + payload.length);
  data[0] = type;
  data.writeUInt32LE(id, 1);
  payload.copy(data, 5);
  return data;
}

function exchange(host, payload, streamType) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, { origin, handshakeTimeout: 5000 });
    let greeted = false, body = "";
    const timer = setTimeout(() => finish(new Error(`No complete Wisp response for ${host}`)), 15000);
    function finish(err, result) {
      clearTimeout(timer);
      ws.terminate();
      if (err) reject(err);
      else resolve(result);
    }
    ws.on("error", (err) => finish(err));
    ws.on("close", () => finish(new Error("Relay disconnected before closing the stream")));
    ws.on("message", (data) => {
      if (!greeted) {
        if (data.length !== 9 || data[0] !== 3 || data.readUInt32LE(1) !== 0 || !data.readUInt32LE(5)) {
          return finish(new Error("Expected the Wisp v1 stream-zero CONTINUE"));
        }
        greeted = true;
        const dest = Buffer.alloc(3 + Buffer.byteLength(host));
        dest[0] = streamType;
        dest.writeUInt16LE(80, 1);
        dest.write(host, 3);
        ws.send(packet(1, 1, dest));
        if (payload) ws.send(packet(2, 1, Buffer.from(payload)));
      } else if (data.readUInt32LE(1) === 1) {
        if (data[0] === 2) body += data.subarray(5).toString();
        if (data[0] === 4) finish(null, { body, reason: data[5] });
      }
    });
  });
}

test("reject a wrong Origin with HTTP 403", async () => {
  await new Promise((resolve, reject) => {
    const ws = new WebSocket(url, { origin: `${origin}.invalid`, handshakeTimeout: 5000 });
    ws.on("unexpected-response", (_, response) => {
      response.resume();
      if (response.statusCode === 403) resolve();
      else reject(new Error(`Expected 403, got ${response.statusCode}`));
    });
    ws.on("error", reject);
    ws.on("open", () => {
      ws.terminate();
      reject(new Error("Wrong Origin upgraded"));
    });
  });
});

for (const addr of ["127.0.0.1", "169.254.169.254", "::ffff:127.0.0.1"]) {
  test(`block ${addr}`, async () => {
    assert.deepEqual(await exchange(addr, null, 1), { body: "", reason: 0x48 });
  });
}

test("reject UDP", async () => {
  assert.deepEqual(await exchange("example.com", null, 2), { body: "", reason: 0x48 });
});

test("fetch http://example.com through Wisp", async () => {
  const result = await exchange("example.com", "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n", 1);
  assert.equal(result.reason, 0x02, `Wisp CLOSE reason 0x${result.reason.toString(16)}`);
  assert.match(result.body, /^HTTP\/1\.[01] 200\b/);
  assert.match(result.body, /<title>Example Domain<\/title>/i);
  if (process.env.SMOKE_BYTE_BURST) {
    assert.ok(Buffer.byteLength(result.body) > Number(process.env.SMOKE_BYTE_BURST), "response should exceed one burst");
    assert.match(result.body, /<\/html>/i);
  }
});
