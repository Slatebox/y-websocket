// Relay auth tests: a real relay on a random port, an in-memory org secret
// (API_KEYS env), y-websocket clients and raw ws sockets.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import * as Y from "yjs";
import * as encoding from "lib0/encoding";
import * as awarenessProtocol from "y-protocols/awareness";
import { WebsocketProvider } from "../src/y-websocket.js";

const require = createRequire(import.meta.url);
const WS = require("ws");

const PUBLIC_KEY = "pk_test_relay";
const SECRET_KEY = "sk_test_relay_" + Math.random().toString(36).slice(2);
process.env.API_KEYS = JSON.stringify([
  { name: "slatebox", publicKey: PUBLIC_KEY, secretKey: SECRET_KEY },
]);
delete process.env.MONGO_URL;
delete process.env.RELAY_ALLOW_LEGACY;

const { createRelay } = require("../bin/relay.js");
const { docs, connContext, READER_AWARENESS_MAX_BYTES, READER_AWARENESS_PER_SECOND } = require("../bin/utils.js");
const { signRoomToken } = require("../src/auth/roomToken.js");
const createHmacAuthToken = require("../src/auth/createHmacAuthToken.js");

let relay;
let baseUrl;
const cleanups = [];

before(async () => {
  relay = createRelay();
  const addr = await relay.listen(0, "127.0.0.1");
  baseUrl = `ws://127.0.0.1:${addr.port}`;
});

after(async () => {
  for (const fn of cleanups.reverse()) {
    try { fn(); } catch (e) {}
  }
  await relay.close();
  // In-memory docs live for the process lifetime; their awareness timers
  // would keep the test process alive.
  for (const doc of docs.values()) {
    doc.awareness.destroy();
    doc.destroy();
  }
  docs.clear();
});

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let roomSeq = 0;
const newRoom = () => `room_${process.pid}_${++roomSeq}_${Math.random().toString(36).slice(2, 8)}`;
const token = (room, role, extra = {}) =>
  signRoomToken({ publicKey: PUBLIC_KEY, secretKey: SECRET_KEY, room, role, ...extra });

const waitFor = async (fn, ms = 3000) => {
  const start = Date.now();
  while (Date.now() - start < ms) {
    if (fn()) return true;
    await sleep(20);
  }
  return false;
};

/** y-websocket client that resolves once synced. */
const connectProvider = async (room, params) => {
  const doc = new Y.Doc();
  const provider = new WebsocketProvider(baseUrl, room, doc, {
    WebSocketPolyfill: WS,
    params,
    disableBc: true,
    maxBackoffTime: 100000,
  });
  cleanups.push(() => {
    provider.destroy();
    provider.awareness.destroy();
    doc.destroy();
  });
  const synced = await waitFor(() => provider.synced);
  assert.ok(synced, "provider should sync");
  return { doc, provider };
};

/** Raw socket: resolves with the close code, or "open" once the server sends a frame. */
const rawOutcome = (room, query) =>
  new Promise((resolve) => {
    const ws = new WS(`${baseUrl}/${room}?${new URLSearchParams(query)}`);
    cleanups.push(() => ws.terminate());
    let gotMessage = false;
    ws.on("message", () => {
      if (!gotMessage) {
        gotMessage = true;
        resolve({ outcome: "open", ws });
      }
    });
    ws.on("close", (code, reason) => {
      if (!gotMessage) resolve({ outcome: "closed", code, reason: String(reason) });
    });
    ws.on("error", () => {});
  });

const serverConns = (room) => {
  const doc = docs.get(room);
  return doc ? Array.from(doc.conns.keys()) : [];
};

test("v2 write token can read and write", async () => {
  const room = newRoom();
  const a = await connectProvider(room, { token: token(room, "write") });
  a.doc.getMap("m").set("seed", "from-a");
  const b = await connectProvider(room, { token: token(room, "write") });
  assert.ok(await waitFor(() => b.doc.getMap("m").get("seed") === "from-a"), "b reads a's write");
  b.doc.getMap("m").set("reply", "from-b");
  assert.ok(await waitFor(() => a.doc.getMap("m").get("reply") === "from-b"), "a receives b's write");
  assert.equal(docs.get(room).getMap("m").get("reply"), "from-b", "server doc holds b's write");
});

test("v2 read token can read but its updates never reach peers or the document", async () => {
  const room = newRoom();
  const writer = await connectProvider(room, { token: token(room, "write") });
  writer.doc.getMap("m").set("before", 1);
  const reader = await connectProvider(room, { token: token(room, "read") });
  assert.ok(await waitFor(() => reader.doc.getMap("m").get("before") === 1), "reader gets existing state");
  writer.doc.getMap("m").set("after", 2);
  assert.ok(await waitFor(() => reader.doc.getMap("m").get("after") === 2), "reader gets live updates");

  let denied = null;
  reader.provider.on("permission-denied", (e) => { denied = e; });
  const origWarn = console.warn;
  const warnings = [];
  console.warn = (...args) => warnings.push(args.join(" "));
  try {
    reader.doc.getMap("m").set("evil", "x");
    reader.doc.getMap("m").delete("before");
    await sleep(400);
  } finally {
    console.warn = origWarn;
  }

  assert.equal(writer.doc.getMap("m").get("evil"), undefined, "peer never sees reader write");
  assert.equal(writer.doc.getMap("m").get("before"), 1, "peer never sees reader delete");
  const serverDoc = docs.get(room);
  assert.equal(serverDoc.getMap("m").get("evil"), undefined, "server doc never applies reader write");
  assert.equal(serverDoc.getMap("m").get("before"), 1);

  // A late joiner gets the document without the reader's edits.
  const late = await connectProvider(room, { token: token(room, "write") });
  assert.equal(late.doc.getMap("m").get("evil"), undefined);
  assert.equal(late.doc.getMap("m").get("after"), 2);

  const readerConn = serverConns(room).find((c) => connContext.get(c).role === "read");
  const ctx = connContext.get(readerConn);
  assert.ok(ctx.droppedUpdates >= 1, "relay counted the dropped update");
  assert.equal(ctx.denied, true, "permission-denied sent");
  assert.ok(
    warnings.some((w) => w.includes("Permission denied") && w.includes("read-only")),
    "client received y-protocols permission-denied"
  );
  assert.ok(reader.provider.wsconnected, "reader socket stays open");
});

test("a reader's empty sync step 2 on connect is not a write attempt", async () => {
  const room = newRoom();
  await connectProvider(room, { token: token(room, "write") });
  await connectProvider(room, { token: token(room, "read") });
  await sleep(100);
  const readerConn = serverConns(room).find((c) => connContext.get(c).role === "read");
  assert.equal(connContext.get(readerConn).denied, false);
});

test("token for another room is refused with 4403", async () => {
  const room = newRoom();
  const res = await rawOutcome(room, { token: token(newRoom(), "write") });
  assert.equal(res.outcome, "closed");
  assert.equal(res.code, 4403);
  assert.equal(docs.has(room), false, "no doc created for refused socket");
});

test("expired token is refused with 4401", async () => {
  const room = newRoom();
  const exp = Math.floor(Date.now() / 1000) - 61 - 5;
  const res = await rawOutcome(room, { token: token(room, "write", { exp }) });
  assert.equal(res.outcome, "closed");
  assert.equal(res.code, 4401);
  assert.equal(res.reason, "token_expired");
});

test("token within the 60 s skew window is accepted", async () => {
  const room = newRoom();
  const exp = Math.floor(Date.now() / 1000) - 30;
  const res = await rawOutcome(room, { token: token(room, "read", { exp }) });
  assert.equal(res.outcome, "open");
});

test("tampered token is refused with 4401", async () => {
  const room = newRoom();
  const good = token(room, "read");
  const [payloadB64, sig] = good.split(".");

  // 1) flip a signature character
  const flipped = sig.slice(0, -2) + (sig.at(-2) === "A" ? "B" : "A") + sig.at(-1);
  let res = await rawOutcome(room, { token: `${payloadB64}.${flipped}` });
  assert.equal(res.outcome, "closed");
  assert.equal(res.code, 4401);
  assert.equal(res.reason, "token_signature");

  // 2) upgrade the role in the payload, keep the old signature
  const payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString());
  payload.role = "write";
  const forged = Buffer.from(JSON.stringify(payload)).toString("base64url");
  res = await rawOutcome(room, { token: `${forged}.${sig}` });
  assert.equal(res.code, 4401);
  assert.equal(res.reason, "token_signature");

  // 3) signed with a different secret
  const other = signRoomToken({ publicKey: PUBLIC_KEY, secretKey: "wrong", room, role: "write" });
  res = await rawOutcome(room, { token: other });
  assert.equal(res.code, 4401);

  // 4) unknown public key: not an allowed issuer, refused before any lookup
  const unknown = signRoomToken({ publicKey: "nobody", secretKey: SECRET_KEY, room, role: "write" });
  res = await rawOutcome(room, { token: unknown });
  assert.equal(res.code, 4401);
  assert.equal(res.reason, "token_issuer");

  // 5) garbage and no credentials at all
  res = await rawOutcome(room, { token: "not-a-token" });
  assert.equal(res.code, 4401);
  res = await rawOutcome(room, {});
  assert.equal(res.code, 4401);
  assert.equal(res.reason, "missing_credentials");
});

test("legacy bearer is accepted (write) only with the RELAY_ALLOW_LEGACY=true override", async () => {
  process.env.RELAY_ALLOW_LEGACY = "true";
  try {
  const room = newRoom();
  const { authToken, timestamp } = createHmacAuthToken(PUBLIC_KEY, SECRET_KEY);
  const logs = [];
  const origLog = console.log;
  console.log = (...args) => { logs.push(args.join(" ")); };
  let a;
  try {
    a = await connectProvider(room, { bearer: authToken, timestamp });
  } finally {
    console.log = origLog;
  }
  const b = await connectProvider(room, { token: token(room, "write") });
  a.doc.getMap("m").set("legacy", true);
  assert.ok(await waitFor(() => b.doc.getMap("m").get("legacy") === true), "legacy write reaches peers");
  const line = logs.find((l) => l.includes("legacy bearer accepted"));
  assert.ok(line, "legacy connection is logged");
  assert.ok(!line.includes(authToken) && !line.includes(SECRET_KEY), "log carries no secrets");

  // bad legacy hash is still refused
  const bad = Buffer.from(`${PUBLIC_KEY}:nothash`).toString("base64");
  const res = await rawOutcome(room, { bearer: bad, timestamp });
  assert.equal(res.code, 4401);
  assert.equal(res.reason, "bearer_signature");
  } finally {
    delete process.env.RELAY_ALLOW_LEGACY;
  }
});

test("legacy bearer is refused by default (RELAY_ALLOW_LEGACY unset)", async () => {
  delete process.env.RELAY_ALLOW_LEGACY;
  const room = newRoom();
  const { authToken, timestamp } = createHmacAuthToken(PUBLIC_KEY, SECRET_KEY);
  const res = await rawOutcome(room, { bearer: authToken, timestamp });
  assert.equal(res.outcome, "closed");
  assert.equal(res.code, 4401);
  assert.equal(res.reason, "legacy_disabled");
  assert.equal(docs.has(room), false, "no doc created for refused socket");
});

test("legacy bearer is refused when RELAY_ALLOW_LEGACY=false", async () => {
  process.env.RELAY_ALLOW_LEGACY = "false";
  try {
    const room = newRoom();
    const { authToken, timestamp } = createHmacAuthToken(PUBLIC_KEY, SECRET_KEY);
    const res = await rawOutcome(room, { bearer: authToken, timestamp });
    assert.equal(res.outcome, "closed");
    assert.equal(res.code, 4401);
    assert.equal(res.reason, "legacy_disabled");
    // v2 still works with legacy off
    const ok = await rawOutcome(room, { token: token(room, "read") });
    assert.equal(ok.outcome, "open");
  } finally {
    delete process.env.RELAY_ALLOW_LEGACY;
  }
});

test("oversized awareness from a reader is dropped; small presence is applied", async () => {
  const room = newRoom();
  const writer = await connectProvider(room, { token: token(room, "write") });
  const res = await rawOutcome(room, { token: token(room, "read") });
  assert.equal(res.outcome, "open");
  const ws = res.ws;

  const sendAwareness = (clientID, state) => {
    const d = new Y.Doc();
    d.clientID = clientID;
    const aw = new awarenessProtocol.Awareness(d);
    aw.setLocalState(state);
    const update = awarenessProtocol.encodeAwarenessUpdate(aw, [clientID]);
    const enc = encoding.createEncoder();
    encoding.writeVarUint(enc, 1); // messageAwareness
    encoding.writeVarUint8Array(enc, update);
    ws.send(encoding.toUint8Array(enc));
    aw.destroy();
    return update.length;
  };

  const bigId = 900001;
  const bigLen = sendAwareness(bigId, { user: { name: "x".repeat(READER_AWARENESS_MAX_BYTES + 100) } });
  assert.ok(bigLen > READER_AWARENESS_MAX_BYTES);
  const smallId = 900002;
  sendAwareness(smallId, { user: { name: "viewer", color: "#123456" } });

  assert.ok(
    await waitFor(() => writer.provider.awareness.getStates().has(smallId)),
    "small reader presence reaches peers"
  );
  await sleep(100);
  assert.equal(docs.get(room).awareness.getStates().has(bigId), false, "relay dropped oversized awareness");
  assert.equal(writer.provider.awareness.getStates().has(bigId), false, "peer never sees oversized awareness");
  const readerConn = serverConns(room).find((c) => connContext.get(c).role === "read");
  assert.equal(connContext.get(readerConn).droppedAwareness, 1);
});

test("a token signed by another organization's key is refused for every room", async () => {
  const OTHER_PK = "pk_other_org";
  const OTHER_SK = "sk_other_org_" + Math.random().toString(36).slice(2);
  const saved = process.env.API_KEYS;
  // The other org's secret is known to the relay (as the Mongo organizations fallback
  // would know it): its signature verifies, but it is not an allowed issuer.
  process.env.API_KEYS = JSON.stringify([
    ...JSON.parse(saved),
    { name: "acme", publicKey: OTHER_PK, secretKey: OTHER_SK },
  ]);
  try {
    const room = newRoom();
    const forged = signRoomToken({ publicKey: OTHER_PK, secretKey: OTHER_SK, room, role: "write" });
    let res = await rawOutcome(room, { token: forged });
    assert.equal(res.outcome, "closed");
    assert.equal(res.code, 4401);
    assert.equal(res.reason, "token_issuer");
    assert.equal(docs.has(room), false, "no doc created for a foreign issuer");

    // Listed explicitly in RELAY_TOKEN_ISSUERS, the same key is accepted.
    process.env.RELAY_TOKEN_ISSUERS = ` ${OTHER_PK} , pk_unused`;
    res = await rawOutcome(room, { token: forged });
    assert.equal(res.outcome, "open");
  } finally {
    process.env.API_KEYS = saved;
    delete process.env.RELAY_TOKEN_ISSUERS;
  }
});

test("a v2 socket is closed with 4401 when its token runs out (exp + skew)", async () => {
  const room = newRoom();
  // 59 s past exp: inside the 60 s skew, so accepted, and the session ends ~1 s later.
  const exp = Math.floor(Date.now() / 1000) - 59;
  const res = await rawOutcome(room, { token: token(room, "write", { exp }) });
  assert.equal(res.outcome, "open");
  const closed = await new Promise((resolve) => {
    const t = setTimeout(() => resolve(null), 4000);
    res.ws.on("close", (code, reason) => {
      clearTimeout(t);
      resolve({ code, reason: String(reason) });
    });
  });
  assert.ok(closed, "the relay closed the socket when the token ran out");
  assert.equal(closed.code, 4401);
  assert.equal(closed.reason, "token_expired");
  assert.ok(await waitFor(() => serverConns(room).length === 0), "the connection left the room");
});

test("a reader cannot set or remove another client's presence", async () => {
  const room = newRoom();
  const writer = await connectProvider(room, { token: token(room, "write") });
  writer.provider.awareness.setLocalStateField("user", { name: "writer" });
  const writerId = writer.doc.clientID;
  const observer = await connectProvider(room, { token: token(room, "write") });
  assert.ok(await waitFor(() => observer.provider.awareness.getStates().get(writerId)?.user?.name === "writer"));

  const res = await rawOutcome(room, { token: token(room, "read") });
  assert.equal(res.outcome, "open");
  const ws = res.ws;
  const sendAwareness = (clientID, state, clock = 100) => {
    const update = (() => {
      const enc = encoding.createEncoder();
      encoding.writeVarUint(enc, 1);
      encoding.writeVarUint(enc, clientID);
      encoding.writeVarUint(enc, clock);
      encoding.writeVarString(enc, JSON.stringify(state));
      return encoding.toUint8Array(enc);
    })();
    const enc = encoding.createEncoder();
    encoding.writeVarUint(enc, 1); // messageAwareness
    encoding.writeVarUint8Array(enc, update);
    ws.send(encoding.toUint8Array(enc));
  };

  // The reader's own presence (its first client ID) goes through.
  const ownId = 910001;
  sendAwareness(ownId, { user: { name: "viewer" } });
  assert.ok(await waitFor(() => observer.provider.awareness.getStates().has(ownId)), "own presence reaches peers");

  // Renaming the writer, then removing it (state null), are both dropped.
  sendAwareness(writerId, { user: { name: "spoofed" } }, 1000);
  sendAwareness(writerId, null, 1001);
  await sleep(200);
  assert.equal(observer.provider.awareness.getStates().get(writerId)?.user?.name, "writer", "writer's name unchanged");
  assert.equal(docs.get(room).awareness.getStates().get(writerId)?.user?.name, "writer", "relay kept the writer's state");
  const readerConn = serverConns(room).find((c) => connContext.get(c).role === "read");
  assert.equal(connContext.get(readerConn).droppedAwareness, 2);
});

test("a reader's awareness is rate limited", async () => {
  const room = newRoom();
  const res = await rawOutcome(room, { token: token(room, "read") });
  assert.equal(res.outcome, "open");
  const ownId = 920001;
  for (let i = 0; i < READER_AWARENESS_PER_SECOND + 20; i++) {
    const enc = encoding.createEncoder();
    encoding.writeVarUint(enc, 1);
    encoding.writeVarUint(enc, ownId);
    encoding.writeVarUint(enc, i + 1);
    encoding.writeVarString(enc, JSON.stringify({ cursor: { x: i, y: i } }));
    const u = encoding.toUint8Array(enc);
    const m = encoding.createEncoder();
    encoding.writeVarUint(m, 1);
    encoding.writeVarUint8Array(m, u);
    res.ws.send(encoding.toUint8Array(m));
  }
  const readerConn = () => serverConns(room).find((c) => connContext.get(c).role === "read");
  assert.ok(await waitFor(() => readerConn() && connContext.get(readerConn()).droppedAwareness >= 20));
  assert.equal(connContext.get(readerConn()).droppedAwareness, 20);
});

test("a socket that floods messages while its auth runs is closed (1008)", async () => {
  let release;
  const gate = new Promise((r) => { release = r; });
  const slow = createRelay({
    lookup: async () => {
      await gate;
      return { secretKey: SECRET_KEY, rotate: null };
    },
  });
  const addr = await slow.listen(0, "127.0.0.1");
  try {
    const room = newRoom();
    const ws = new WS(`ws://127.0.0.1:${addr.port}/${room}?token=${encodeURIComponent(token(room, "write"))}`);
    ws.on("error", () => {});
    await new Promise((r) => ws.on("open", r));
    const closed = new Promise((resolve) => ws.on("close", (code, reason) => resolve({ code, reason: String(reason) })));
    for (let i = 0; i < 200; i++) ws.send(new Uint8Array([0, 0, 1, 0]));
    const res = await Promise.race([closed, sleep(3000).then(() => null)]);
    release();
    assert.ok(res, "socket closed");
    assert.equal(res.code, 1008);
    assert.equal(res.reason, "auth_pending_overflow");
    await sleep(50);
    assert.equal(docs.has(room), false, "the flooding socket never joined the room");
  } finally {
    release();
    await slow.close();
  }
});
