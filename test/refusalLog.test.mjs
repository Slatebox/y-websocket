// Refusal logging: one line per refused connection, reason code only, repeats
// rate limited. Unit tests on the limiter (fake clock) plus a real relay whose
// log lines are captured.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const WS = require("ws");

const PUBLIC_KEY = "pk_test_refusal";
const SECRET_KEY = "sk_test_refusal_" + Math.random().toString(36).slice(2);
process.env.API_KEYS = JSON.stringify([
  { name: "slatebox", publicKey: PUBLIC_KEY, secretKey: SECRET_KEY },
]);
delete process.env.MONGO_URL;
delete process.env.RELAY_ALLOW_LEGACY;

const { createRefusalLog, cleanCode } = require("../bin/refusalLog.js");
const { createRelay } = require("../bin/relay.js");
const { docs } = require("../bin/utils.js");
const { signRoomToken } = require("../src/auth/roomToken.js");
const createHmacAuthToken = require("../src/auth/createHmacAuthToken.js");

const fakeClock = () => {
  let t = 1_000_000;
  return { now: () => t, advance: (ms) => (t += ms) };
};

test("first refusal logs at once; repeats in the window are held and summarized", () => {
  const clock = fakeClock();
  const lines = [];
  const rl = createRefusalLog({ windowMs: 60000, log: (l) => lines.push(l), now: clock.now, timers: false });

  assert.equal(rl.refused({ reason: "token_room", code: 4403, mode: "v2" }), true);
  for (let i = 0; i < 9; i++) {
    clock.advance(100);
    assert.equal(rl.refused({ reason: "token_room", code: 4403, mode: "v2" }), false);
  }
  assert.deepEqual(lines, ["relay auth: refused reason=token_room close=4403 mode=v2"]);

  rl.flush();
  assert.equal(lines.length, 1, "window not over yet: nothing flushed");

  clock.advance(60000);
  rl.flush();
  assert.deepEqual(lines.slice(1), [
    "relay auth: refused reason=token_room close=4403 mode=v2 repeats=9 window=60s",
  ]);

  // A new window logs the first refusal again.
  assert.equal(rl.refused({ reason: "token_room", code: 4403, mode: "v2" }), true);
  assert.equal(lines.length, 3);
});

test("a refusal after the window (no flush in between) reports the held repeats first", () => {
  const clock = fakeClock();
  const lines = [];
  const rl = createRefusalLog({ windowMs: 1000, log: (l) => lines.push(l), now: clock.now, timers: false });
  rl.refused({ reason: "legacy_disabled", code: 4401, mode: "legacy" });
  rl.refused({ reason: "legacy_disabled", code: 4401, mode: "legacy" });
  clock.advance(1500);
  rl.refused({ reason: "legacy_disabled", code: 4401, mode: "legacy" });
  assert.deepEqual(lines, [
    "relay auth: refused reason=legacy_disabled close=4401 mode=legacy",
    "relay auth: refused reason=legacy_disabled close=4401 mode=legacy repeats=1 window=1s",
    "relay auth: refused reason=legacy_disabled close=4401 mode=legacy",
  ]);
});

test("different reasons are limited separately; a quiet window logs no summary", () => {
  const clock = fakeClock();
  const lines = [];
  const rl = createRefusalLog({ windowMs: 1000, log: (l) => lines.push(l), now: clock.now, timers: false });
  rl.refused({ reason: "token_room", code: 4403, mode: "v2" });
  rl.refused({ reason: "token_expired", code: 4401, mode: "v2" });
  rl.refused({ reason: "legacy_disabled", code: 4401, mode: "legacy" });
  assert.equal(lines.length, 3);
  clock.advance(1000);
  rl.flush();
  assert.equal(lines.length, 3, "no repeats, so no summary lines");
});

test("close() flushes pending summaries", () => {
  const lines = [];
  const rl = createRefusalLog({ windowMs: 60000, log: (l) => lines.push(l) });
  rl.refused({ reason: "token_room", code: 4403, mode: "v2" });
  rl.refused({ reason: "token_room", code: 4403, mode: "v2" });
  rl.close();
  assert.deepEqual(lines, [
    "relay auth: refused reason=token_room close=4403 mode=v2",
    "relay auth: refused reason=token_room close=4403 mode=v2 repeats=1 window=60s",
  ]);
});

test("anything that is not a short code is logged as 'other', never verbatim", () => {
  const lines = [];
  const rl = createRefusalLog({ log: (l) => lines.push(l), timers: false });
  const secretish = "sk_live_" + "x".repeat(60);
  rl.refused({ reason: secretish, code: 4401, mode: "bearer=abc" });
  rl.refused({ reason: "Token eyJhbGciOi.payload", code: "4401", mode: "v2" });
  assert.deepEqual(lines, [
    "relay auth: refused reason=other close=4401 mode=none",
    "relay auth: refused reason=other close=0 mode=v2",
  ]);
  assert.equal(cleanCode("token_room"), "token_room");
  assert.equal(cleanCode(undefined), "other");
  rl.close();
});

// --- a real relay ---------------------------------------------------------

let relay;
let baseUrl;
const lines = [];
const warnings = [];
const sockets = [];
let origWarn;

before(async () => {
  // Anything else written with console.warn during these tests is caught too,
  // so a second per-connection line (as the legacy path used to print) fails.
  origWarn = console.warn;
  console.warn = (...a) => warnings.push(a.join(" "));
  relay = createRelay({
    refusalLog: createRefusalLog({ windowMs: 60000, log: (l) => lines.push(l) }),
  });
  const addr = await relay.listen(0, "127.0.0.1");
  baseUrl = `ws://127.0.0.1:${addr.port}`;
});

after(async () => {
  console.warn = origWarn;
  for (const ws of sockets) ws.terminate();
  await relay.close();
  for (const doc of docs.values()) {
    doc.awareness.destroy();
    doc.destroy();
  }
  docs.clear();
});

const closeCode = (room, query) =>
  new Promise((resolve) => {
    const ws = new WS(`${baseUrl}/${room}?${new URLSearchParams(query)}`);
    sockets.push(ws);
    ws.on("close", (code) => resolve(code));
    ws.on("error", () => {});
  });

/** Open a refused socket that keeps sending messages until the server closes it. */
const chattyRefused = (room, query) =>
  new Promise((resolve) => {
    const ws = new WS(`${baseUrl}/${room}?${new URLSearchParams(query)}`);
    sockets.push(ws);
    ws.on("open", () => {
      for (let i = 0; i < 20; i++) ws.send(new Uint8Array([0, 0, 1, 0]));
    });
    ws.on("close", (code) => resolve(code));
    ws.on("error", () => {});
  });

const allText = () => lines.concat(warnings).join("\n");

test("a refused connection logs one line, however many messages it sent", async () => {
  lines.length = 0;
  warnings.length = 0;
  const otherRoom = "room_other_" + Math.random().toString(36).slice(2);
  const tok = signRoomToken({ publicKey: PUBLIC_KEY, secretKey: SECRET_KEY, room: otherRoom, role: "write" });
  const code = await chattyRefused("room_a", { token: tok });
  assert.equal(code, 4403);
  assert.deepEqual(lines, ["relay auth: refused reason=token_room close=4403 mode=v2"]);
  assert.deepEqual(warnings, []);
  assert.ok(!allText().includes(tok), "token never logged");
  assert.ok(!allText().includes(PUBLIC_KEY), "public key never logged");
  assert.ok(!allText().includes("room_a"), "room never logged");
});

test("reconnect loops are rate limited: many refused connections, one line", async () => {
  lines.length = 0;
  warnings.length = 0;
  const tok = signRoomToken({ publicKey: PUBLIC_KEY, secretKey: SECRET_KEY, room: "room_x", role: "write" });
  for (let i = 0; i < 8; i++) {
    assert.equal(await closeCode("room_loop", { token: tok }), 4403);
  }
  // token_room was already logged in this window by the previous test.
  assert.deepEqual(lines, []);
  assert.deepEqual(warnings, []);
});

test("a legacy refusal logs exactly one line, with no bearer or key", async () => {
  lines.length = 0;
  warnings.length = 0;
  const { authToken, timestamp } = createHmacAuthToken(PUBLIC_KEY, SECRET_KEY);
  for (let i = 0; i < 3; i++) {
    assert.equal(await closeCode("room_legacy", { bearer: authToken, timestamp }), 4401);
  }
  assert.deepEqual(lines, ["relay auth: refused reason=legacy_disabled close=4401 mode=legacy"]);
  assert.deepEqual(warnings, [], "no second per-connection legacy line");
  assert.ok(!allText().includes(authToken), "bearer never logged");
  assert.ok(!allText().includes(SECRET_KEY));
});

test("missing credentials log mode=none; closing the relay flushes the held repeats", async () => {
  lines.length = 0;
  assert.equal(await closeCode("room_none", {}), 4401);
  assert.equal(await closeCode("room_none", {}), 4401);
  assert.deepEqual(lines, ["relay auth: refused reason=missing_credentials close=4401 mode=none"]);
  relay.refusalLog.close();
  assert.ok(lines.includes("relay auth: refused reason=missing_credentials close=4401 mode=none repeats=1 window=60s"));
  assert.ok(lines.includes("relay auth: refused reason=token_room close=4403 mode=v2 repeats=8 window=60s"));
  assert.ok(lines.includes("relay auth: refused reason=legacy_disabled close=4401 mode=legacy repeats=2 window=60s"));
});

test("at most maxLines are printed per window; the rest are held and summarized when it rolls", () => {
  const clock = fakeClock();
  const lines = [];
  const rl = createRefusalLog({ windowMs: 1000, maxLines: 3, log: (l) => lines.push(l), now: clock.now, timers: false });

  // ten distinct reasons -> ten would-be immediate lines, but the window ceiling is three.
  for (let i = 0; i < 10; i++) rl.refused({ reason: "r" + i, code: 1009, mode: "none" });
  assert.equal(lines.length, 3, "only maxLines lines are printed in the window");

  clock.advance(1001);
  rl.refused({ reason: "later", code: 1009, mode: "none" });
  assert.ok(lines.some((l) => l.includes("log capped") && l.includes("held back=7")), "the roll reports how many were held back");
});
