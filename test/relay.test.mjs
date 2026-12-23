// Relay auth tests: a real relay on a random port, an in-memory org secret
// (API_KEYS env), y-websocket clients and raw ws sockets.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import * as Y from "yjs";
import * as encoding from "lib0/encoding";
import * as awarenessProtocol from "y-protocols/awareness";
import { WebsocketProvider } from "../src/y-websocket.js";
import net from "node:net";

const require = createRequire(import.meta.url);
const WS = require("ws");

const PUBLIC_KEY = "pk_test_relay";
const SECRET_KEY = "sk_test_relay_" + Math.random().toString(36).slice(2);
process.env.API_KEYS = JSON.stringify([
  { name: "slatebox", publicKey: PUBLIC_KEY, secretKey: SECRET_KEY },
]);
delete process.env.MONGO_URL;
delete process.env.RELAY_ALLOW_LEGACY;

const { createRelay, own } = require("../bin/relay.js");
const { docs, connContext, READER_AWARENESS_MAX_BYTES, READER_AWARENESS_PER_SECOND } = require("../bin/utils.js");
const { signRoomToken } = require("../src/auth/roomToken.js");
const createHmacAuthToken = require("../src/auth/createHmacAuthToken.js");

let relay;
let baseUrl;
const cleanups = [];

// Safety for the public repo: if this file is ever orphaned (its caller gone, e.g. a timed-out CI
// run), never let it spin forever holding connections. Unref'd, so a clean finish still exits at once;
// it fires only if the process is otherwise kept alive past the cap.
const watchdog = setTimeout(() => {
  console.error("relay.test watchdog: forcing exit after 5 minutes");
  process.exit(1);
}, 5 * 60 * 1000);
if (watchdog.unref) watchdog.unref();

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

test("many waiting messages past the count cap close the socket (1008)", async () => {
  let release;
  const gate = new Promise((r) => { release = r; });
  const slow = createRelay({
    maxMessages: 64, // force the count cap low so it trips without sending hundreds of frames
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
    assert.equal(docs.has(room), false, "the refused socket never joined the room");
  } finally {
    release();
    await slow.close();
  }
});

test("every socket has an error listener, so an error on one closes only that socket", async () => {
  const room = newRoom();
  const bystander = await connectProvider(room, { token: token(room, "write") });
  bystander.doc.getMap("m").set("seed", 1);
  await waitFor(() => serverConns(room).length >= 1);
  const conn = serverConns(room)[0];

  // The relay's listener closes just this socket.
  conn.emit("error", new RangeError("Max payload size exceeded"));

  const late = await connectProvider(room, { token: token(room, "write") });
  assert.ok(
    await waitFor(() => late.doc.getMap("m").get("seed") === 1, 5000),
    "the relay still serves new connections after an error on one socket"
  );
});

// --- Message size, parts, waiting sockets: a bad message closes only its own socket, the cap is low
// --- until a connection is authenticated, and too many parts or waiters are refused.

test("the server is built with a low frame cap; an authenticated socket is raised to the big-slate cap", async () => {
  assert.equal(relay.wss.options.maxPayload, 256 * 1024, "unauthenticated frames are capped low (256 KB)");
  const room = newRoom();
  const writer = await connectProvider(room, { token: token(room, "write") });
  const reader = await connectProvider(room, { token: token(room, "read") });
  await sleep(100);
  for (const role of ["write", "read"]) {
    const conn = serverConns(room).find((c) => connContext.get(c).role === role);
    assert.ok(conn, `${role} connection present`);
    assert.equal(conn._receiver._maxPayload, 48 * 1024 * 1024, `${role} cap raised for a big first sync`);
  }
  void writer; void reader;
});

test("an oversized frame from an unauthenticated socket closes only that socket; the relay keeps serving", async () => {
  const room = newRoom();
  const bystander = await connectProvider(room, { token: token(room, "write") });
  bystander.doc.getMap("m").set("before", "ok");

  // A raw socket with no token sends a 2 MB frame (over the 1 MB unauthenticated cap): only it closes.
  const big = new WS(`${baseUrl}/${room}`);
  cleanups.push(() => big.terminate());
  const bigClosed = new Promise((resolve) => big.on("close", (code) => resolve(code)));
  big.on("error", () => {});
  big.on("open", () => big.send(Buffer.alloc(2 * 1024 * 1024, 1)));
  const code = await Promise.race([bigClosed, sleep(3000).then(() => "stayed-open")]);
  assert.notEqual(code, "stayed-open", "the oversized socket is closed");

  // The relay is still up: the other person stays connected and a fresh writer still syncs.
  assert.ok(bystander.provider.wsconnected, "the other connection is untouched");
  const late = await connectProvider(room, { token: token(room, "write") });
  assert.ok(await waitFor(() => late.doc.getMap("m").get("before") === "ok"), "the relay still serves new connections");
});

test("an authenticated writer can upload a first sync larger than the unauthenticated cap", async () => {
  const room = newRoom();
  const doc = new Y.Doc();
  const nodes = doc.getMap("nodes");
  doc.transact(() => {
    for (let i = 0; i < 2600; i++) nodes.set("n" + i, "x".repeat(600)); // encoded well over the 1 MB cap
  });
  assert.ok(Y.encodeStateAsUpdate(doc).length > 1024 * 1024, "the first sync is over the unauthenticated cap");
  const client = new WebsocketProvider(baseUrl, room, doc, { WebSocketPolyfill: WS, disableBc: true, params: { token: token(room, "write") } });
  cleanups.push(() => { client.destroy(); doc.destroy(); });
  assert.ok(await waitFor(() => client.synced, 8000), "the large slate syncs");
  assert.ok(await waitFor(() => docs.get(room) && docs.get(room).getMap("nodes").size === 2600, 8000), "the server received every note");
});

// Client->server frames are masked; a zero mask key leaves the payload as-is. These build one binary
// message left unfinished (FIN never set), so the receiver keeps every part.
const binStart = (n) => Buffer.from([0x02, 0x80 | n, 0, 0, 0, 0, ...Array(n).fill(1)]);
const contPart = (n) => Buffer.from([0x00, 0x80 | n, 0, 0, 0, 0, ...Array(n).fill(1)]);
const inParts = (count) => Buffer.concat([binStart(1), ...Array(Math.max(0, count - 1)).fill(contPart(1))]);

const rawRelay = async (opts) => {
  const r = createRelay(opts);
  const addr = await r.listen(0, "127.0.0.1");
  cleanups.push(() => r.close());
  return { relay: r, url: `ws://127.0.0.1:${addr.port}` };
};
const openSocket = (url, room, params = {}, wsOpts) =>
  new Promise((resolve) => {
    const ws = new WS(`${url}/${room}?${new URLSearchParams({ token: token(room, "write"), ...params })}`, wsOpts);
    cleanups.push(() => ws.terminate());
    ws.on("error", () => {});
    const closed = new Promise((r) => ws.on("close", (c) => r(c)));
    ws.on("open", () => resolve({ ws, closed }));
    ws.on("close", (c) => resolve({ ws, closed: Promise.resolve(c), refused: true }));
  });

test("a message split into too many parts is cut; a few parts are fine, and the relay keeps serving", async () => {
  const { url } = await rawRelay({ partsAuthed: 8 });
  const room = newRoom();
  const a = await openSocket(url, room);
  await sleep(100);
  a.ws._socket.write(inParts(4)); // under the limit
  await sleep(200);
  assert.equal(a.ws.readyState, WS.OPEN, "a message in a few parts is allowed");

  const b = await openSocket(url, room);
  await sleep(100);
  b.ws._socket.write(inParts(40)); // over the limit of 8
  assert.ok(await Promise.race([b.closed.then(() => true), sleep(3000).then(() => false)]), "too many parts cuts the socket");

  const c = await openSocket(url, room);
  await sleep(100);
  assert.equal(c.ws.readyState, WS.OPEN, "the relay still serves after cutting a bad socket");
});

test("a socket that never finishes signing in is cut, and only so many may wait at once", async () => {
  const { relay } = await rawRelay({ lookup: () => new Promise(() => {}), authTimeoutMs: 400, maxPending: 2 });
  const url = `ws://127.0.0.1:${relay.server.address().port}`;
  const room = newRoom();
  await openSocket(url, room); // hangs in auth, holds a waiting slot
  await openSocket(url, room); // second waiting slot
  await openSocket(url, room); // third is past the ceiling
  await sleep(150);
  assert.equal(relay.pendingCount(), 2, "the third waiter is refused, not admitted");
  assert.ok(await waitFor(() => relay.pendingCount() === 0, 2000), "waiting sockets are cut after the timeout");
});

// --- The relay-wide ceiling on unfinished messages, one person's share of it, that the slowest
// --- (least-progress) big sender is the one dropped, and that the held-bytes tally returns to zero.

// One unfinished binary frame declaring `declared` bytes but sending only `sent`, so the socket
// keeps `sent` bytes in hand without ever completing a message.
const heldFrame = (declared, sent) =>
  Buffer.concat([Buffer.from([0x82, 0xfe, (declared >> 8) & 0xff, declared & 0xff, 0, 0, 0, 0]), Buffer.alloc(sent, 1)]);

const portOf = (url) => Number(new URL(url).port);
// A raw upgrade with a websocket version ws cannot accept: ws aborts the handshake and never calls the
// handleUpgrade callback -- the way that used to lose a waiting place for good.
const badHandshake = (port) => new Promise((resolve) => {
  const s = net.connect(port, "127.0.0.1", () => {
    s.write("GET /r HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
      "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\nSec-WebSocket-Version: 99\r\n\r\n");
  });
  const done = () => { try { s.destroy(); } catch (e) {} resolve(); };
  s.on("data", done); s.on("close", () => resolve()); s.on("error", () => resolve());
});
// A complete masked binary frame of n bytes (n <= 65535, zero mask key), so it counts as a whole message.
// Filled with 0x00 so its first byte reads as a SYNC message (type 0), the kind the pending cap bounds --
// not awareness (type 1), which the relay keeps-newest and never counts.
const fullFrame = (n) => Buffer.concat([Buffer.from([0x82, 0xfe, (n >> 8) & 0xff, n & 0xff, 0, 0, 0, 0]), Buffer.alloc(n, 0)]);
// A complete masked binary AWARENESS frame (type 1) of n payload bytes, 64-bit length so n can near the
// 256 KB cap. The relay keeps only the newest of these and never counts it toward the message cap, but its
// bytes DO count toward PENDING_MAX_BYTES, so an oversized one still refuses the socket.
const awareFrame = (n) => {
  const hdr = Buffer.alloc(14);
  hdr[0] = 0x82; hdr[1] = 0xff; hdr.writeBigUInt64BE(BigInt(n), 2); // mask key (bytes 10-13) left zero
  const payload = Buffer.alloc(n, 0); payload[0] = 0x01; // type 1 = awareness
  return Buffer.concat([hdr, payload]);
};

const connectProviderTo = async (url, room, role) => {
  const doc = new Y.Doc();
  const provider = new WebsocketProvider(url, room, doc, { WebSocketPolyfill: WS, params: { token: token(room, role) }, disableBc: true, maxBackoffTime: 100000 });
  cleanups.push(() => { provider.destroy(); doc.destroy(); });
  await waitFor(() => provider.synced, 5000);
  return { doc, provider };
};

test("the relay-wide in-flight ceiling sheds a lone over-ceiling upload, and the relay stays up", async () => {
  // A tiny ceiling so a single big first sync trips it deterministically. In production the ceiling
  // (450 MB) is far above one slate, so a lone large slate always fits; this only forces the path.
  const small = createRelay({ inflightMaxBytes: 3 * 1024 * 1024 });
  const addr = await small.listen(0, "127.0.0.1");
  const url = `ws://127.0.0.1:${addr.port}`;
  cleanups.push(() => small.close());

  const connectTo = async (room, role) => {
    const doc = new Y.Doc();
    const provider = new WebsocketProvider(url, room, doc, { WebSocketPolyfill: WS, disableBc: true, params: { token: token(room, role) }, maxBackoffTime: 100000 });
    cleanups.push(() => { provider.destroy(); doc.destroy(); });
    return { doc, provider };
  };

  // A first sync (~4 MB) larger than the whole ceiling.
  const seed = new Y.Doc();
  const sn = seed.getMap("nodes");
  let i = 0;
  while (Y.encodeStateAsUpdate(seed).length < 4 * 1024 * 1024) {
    seed.transact(() => { for (let k = 0; k < 2000; k++) sn.set("n" + i++, "x".repeat(600)); });
  }
  const bigRoom = newRoom();
  const big = await connectTo(bigRoom, "write");
  Y.applyUpdate(big.doc, Y.encodeStateAsUpdate(seed)); // triggers the oversized upload (and retries)

  // A normal writer on the same relay still works: proof the relay kept serving and ordinary
  // traffic is untouched while the big upload is shed over and over.
  const okRoom = newRoom();
  const a = await connectTo(okRoom, "write");
  a.doc.getMap("m").set("hello", "world");
  const b = await connectTo(okRoom, "write");
  assert.ok(await waitFor(() => b.doc.getMap("m").get("hello") === "world", 6000), "normal traffic flows while the big upload is shed");

  // The oversized upload never lands on the server doc: it is dropped before any message completes.
  await sleep(500);
  const served = docs.get(bigRoom);
  assert.ok(!served || served.getMap("nodes").size < 100, "the over-ceiling upload is shed, not applied");
});

test("when several stalled big senders are held, the least-progressed is evicted first and one still making progress keeps its place", async () => {
  // Ceiling just above a few big senders; a short progress window so stalled senders are spotted fast.
  // Four stalled senders (as one person opening many connections would be) plus one that keeps moving.
  const { url } = await rawRelay({ evictFloorBytes: 2000, inflightMaxBytes: 20000, progressWindowMs: 150 });
  const room = newRoom();
  const stalled = [];
  for (let k = 0; k < 4; k++) stalled.push(await openSocket(url, room));
  const moving = await openSocket(url, room);
  await sleep(120); // all signed in
  // Each stalled sender opens a big (3000 B) unfinished frame, then goes quiet; the honest one too.
  for (const s of stalled) s.ws._socket.write(heldFrame(60000, 3000));
  moving.ws._socket.write(heldFrame(60000, 3000)); // the honest sender starts its big message too
  await sleep(300); // everyone idle past the window; ~16000 held < 20000, nobody dropped yet
  assert.equal(stalled.filter((s) => s.ws.readyState === WS.OPEN).length, 4, "nothing is dropped below the ceiling");
  assert.equal(moving.ws.readyState, WS.OPEN, "nothing is dropped below the ceiling");
  // The honest sender keeps making progress; each push over the ceiling evicts a stalled one, not it.
  for (let w = 0; w < 4; w++) { moving.ws._socket.write(Buffer.alloc(3000, 1)); await sleep(80); }
  assert.equal(moving.ws.readyState, WS.OPEN, "the sender still making progress is never the one dropped");
  assert.ok(await waitFor(() => stalled.filter((s) => s.ws.readyState !== WS.OPEN).length >= 2, 2000),
    "stalled senders (no progress) are the ones dropped to make room");
});

test("many half-sent messages just under the single-message cap stay within the ceiling, while an ordinary mid-flight edit is never cut", async () => {
  // Every hold is well under the 1 MB message cap but at or above the evict floor (3 KB here), as
  // ~850 signed-in sockets each holding ~900 KB would be. The ceiling must still shed them. One hold
  // below the floor stands in for an ordinary edit mid-flight and must never be dropped.
  const { url } = await rawRelay({ evictFloorBytes: 3000, inflightMaxBytes: 24000, progressWindowMs: 150 });
  const room = newRoom();
  const ordinary = await openSocket(url, room);
  const senders = [];
  for (let k = 0; k < 10; k++) senders.push(await openSocket(url, room));
  await sleep(120); // all signed in
  ordinary.ws._socket.write(heldFrame(60000, 800)); // ~1 KB held: below the floor
  for (const s of senders) s.ws._socket.write(heldFrame(60000, 4000)); // ~4 KB each: sub-BIG, evictable
  // ~41 KB attempted, ceiling 24 KB: the sub-BIG senders is shed until under it.
  assert.ok(await waitFor(() => senders.filter((s) => s.ws.readyState !== WS.OPEN).length >= 3, 2500),
    "sub-BIG half-sent messages are evicted once the ceiling is reached");
  assert.equal(ordinary.ws.readyState, WS.OPEN, "a hold below the floor (an ordinary edit) is never cut");
});

test("the held-bytes tally returns to exactly zero once sockets finish and close", async () => {
  const { relay, url } = await rawRelay({});
  const room = newRoom();
  const a = await connectProviderTo(url, room, "write");
  a.doc.getMap("nodes").set("x", "y".repeat(4000));
  const b = await connectProviderTo(url, room, "write");
  assert.ok(await waitFor(() => b.doc.getMap("nodes").get("x"), 4000));
  a.provider.destroy(); b.provider.destroy();
  assert.ok(await waitFor(() => relay.inflightBytes() === 0, 3000), "the tally comes back to zero");
});

// --- The careful idle-room reclaim under memory pressure. `docs` is one process-wide map (one relay
// --- in production), so each test clears it first to see only its own rooms. Pressure is injected
// --- (heapUsed / heapLimitBytes) so nothing has to allocate hundreds of MB.
// roomSweepMs is huge so the automatic timer never fires during a test (one relay shares the global
// `docs` with the others here); each test drives the sweep itself with relay.sweepIdleRooms().
// memVeryHighFrac: 2 keeps these in the ordinary pressure tier (the very-high tier has its own test);
// used/limit is 1.0 here, always below 2, so grace stays roomEmptyGraceMs and the target stays memLowFrac.
const underPressure = (extra = {}) => rawRelay({
  heapUsed: () => 1e9, heapLimitBytes: 1e9, memHighFrac: 0.1, memLowFrac: 0.05, memVeryHighFrac: 2, roomEmptyGraceMs: 20, roomSweepMs: 1e9, ...extra,
});
// Start a sweeper test from a clean, timer-free slate: destroy any rooms left by earlier tests (so
// their awareness timers don't leak and hang process exit), then empty the shared map.
const resetDocs = () => { for (const d of docs.values()) { try { d.awareness.destroy(); d.destroy(); } catch (e) {} } docs.clear(); };

test("a room with people in it is never dropped, whatever the memory says", async () => {
  resetDocs();
  const { relay, url } = await underPressure();
  const room = newRoom();
  const a = await connectProviderTo(url, room, "write");
  a.doc.getMap("nodes").set("x", "y".repeat(3000));
  await sleep(60);
  assert.equal(relay.sweepIdleRooms(), 0, "nothing is dropped while someone is connected, even under pressure");
  assert.ok(docs.has(room), "the occupied room stays");
});

test("under pressure the longest-empty room is dropped first, and only as many as needed", async () => {
  resetDocs();
  let used = 0; // start with no pressure, so the staggering sweeps only stamp emptiness
  const { relay, url } = await rawRelay({
    heapUsed: () => used, heapLimitBytes: 10000, memHighFrac: 0.66, memLowFrac: 0.65, roomEmptyGraceMs: 30, roomSweepMs: 1e9,
  });
  const names = [newRoom(), newRoom(), newRoom()];
  const ps = [];
  for (const n of names) { const p = await connectProviderTo(url, n, "write"); p.doc.getMap("nodes").set("k", "v".repeat(3000)); ps.push(p); }
  // empty them oldest-first, stamping each emptiness at a distinct time via a no-pressure sweep
  for (let k = 0; k < 3; k++) { ps[k].provider.disconnect(); await sleep(60); relay.sweepIdleRooms(); }
  await sleep(40); // all now empty past the 30 ms grace
  used = 6601; // just over the high mark; need = 6601 - 6500 = 101 B, less than one room, so exactly one goes
  assert.equal(relay.sweepIdleRooms(), 1, "only enough rooms to get back under the mark");
  assert.ok(!docs.has(names[0]), "the longest-empty room went first");
  assert.ok(docs.has(names[1]) && docs.has(names[2]), "newer-empty rooms are kept");
});

test("a page returning to a dropped room re-sends its state, and the room matches", async () => {
  resetDocs();
  const { relay, url } = await underPressure();
  const room = newRoom();
  const a = await connectProviderTo(url, room, "write");
  a.doc.getMap("nodes").set("x", "hello");
  await sleep(60);
  a.provider.disconnect(); // a's own doc still holds "x"
  await sleep(40); relay.sweepIdleRooms();          // stamp empty
  await sleep(30); assert.ok(relay.sweepIdleRooms() >= 1); // past grace + pressure: dropped
  assert.ok(!docs.has(room), "the empty room was dropped under pressure");
  a.provider.connect(); // the page returns with its state
  assert.ok(await waitFor(() => docs.get(room) && docs.get(room).getMap("nodes").get("x") === "hello", 4000),
    "the returning page rebuilt the room and both sides match");
});

test("a fresh page joining right after a drop gets a sound room and loses nothing", async () => {
  resetDocs();
  const { relay, url } = await underPressure();
  const room = newRoom();
  const a = await connectProviderTo(url, room, "write");
  a.doc.getMap("nodes").set("seed", "1");
  await sleep(60);
  a.provider.destroy();
  await sleep(40); relay.sweepIdleRooms();
  await sleep(30); relay.sweepIdleRooms();
  assert.ok(!docs.has(room), "dropped while empty");
  const b = await connectProviderTo(url, room, "write"); // getYDoc re-creates the room
  b.doc.getMap("nodes").set("after", "2");
  assert.ok(await waitFor(() => docs.get(room) && docs.get(room).getMap("nodes").get("after") === "2", 4000),
    "the re-created room is sound: the new page reads and writes normally");
});

test("under very high pressure the grace shrinks, so a freshly emptied room is reclaimed that the long grace would keep", async () => {
  resetDocs();
  // Ordinary grace is a full minute; the very-high tier (used/limit 1.0 >= 0.5) uses the 30 ms grace.
  const { relay, url } = await rawRelay({
    heapUsed: () => 1e9, heapLimitBytes: 1e9,
    memHighFrac: 0.1, memLowFrac: 0.05, memVeryHighFrac: 0.5, memVeryHighLowFrac: 0.05,
    roomEmptyGraceMs: 60000, roomHighGraceMs: 30, roomSweepMs: 1e9,
  });
  const room = newRoom();
  const a = await connectProviderTo(url, room, "write");
  a.doc.getMap("nodes").set("x", "y".repeat(2000));
  await sleep(60);
  a.provider.destroy(); // room goes empty; it has been empty far less than the 60 s ordinary grace
  await sleep(40); relay.sweepIdleRooms();   // first pass marks it empty
  await sleep(40); const dropped = relay.sweepIdleRooms(); // now past the 30 ms high grace
  assert.ok(dropped >= 1, "the very-high tier's short grace reclaims a room the ordinary grace would still hold");
  assert.ok(!docs.has(room), "the freshly emptied room was dropped under very high pressure");
});

test("every way a sign-in attempt ends gives its waiting place back, so a later sign-in still gets a place", async () => {
  const { relay, url } = await rawRelay({ maxPending: 4 });
  const port = portOf(url);
  // The refused-handshake way (ws aborts, no callback): 4x the ceiling. Without the fix each loses its
  // place, pendingCount sticks at the ceiling, and a good person is refused with 503 ever after.
  for (let i = 0; i < 16; i++) await badHandshake(port);
  assert.ok(await waitFor(() => relay.pendingCount() === 0, 2000), "refused handshakes keep no waiting place");
  // The refused-token way: also 4x the ceiling.
  for (let i = 0; i < 16; i++) { const o = await openSocket(url, newRoom(), { token: "nope" }); await o.closed; }
  assert.ok(await waitFor(() => relay.pendingCount() === 0, 2000), "refused tokens keep no waiting place");
  // After every refusal above, a good person still gets in.
  const a = await connectProviderTo(url, newRoom(), "write");
  assert.ok(a.provider.synced, "a good connection still signs in after earlier refusals");
});

test("a refused socket is terminated quickly, not left to linger holding what it sent", async () => {
  const { relay, url } = await rawRelay({ closeWaitMs: 150 });
  const o = await openSocket(url, newRoom(), { token: "nope" });
  // Never answer the server's close frame: without the terminate timer ws would hold the socket ~30 s.
  if (o.ws._socket) o.ws._socket.pause();
  assert.ok(await waitFor(() => relay.socketCount() === 0, 3000), "the refused socket is gone soon after closeWaitMs");
});

test("too much sent before sign-in is cut by the low pre-auth cap", async () => {
  // Auth is held open so the frames arrive while still unsigned; 300 KB is over the 256 KB pre-auth cap.
  const { url } = await rawRelay({ lookup: () => new Promise((r) => setTimeout(() => r({ secretKey: SECRET_KEY, rotate: null }), 400)) });
  const room = newRoom();
  const o = await openSocket(url, room);
  for (let i = 0; i < 5; i++) o.ws._socket.write(fullFrame(60000)); // 5 x ~60 KB = ~300 KB > 256 KB
  const code = await o.closed;
  assert.equal(code, 1008, "an over-cap pre-sign-in sender is closed with auth_pending_overflow");
});

test("an oversized kept presence frame before sign-in is refused (its bytes count toward the cap)", async () => {
  // One awareness frame just under the ws frame cap but over PENDING_MAX_BYTES once its per-message cost is
  // added: proves the kept presence frame's bytes count and an oversized one refuses the socket.
  const { url } = await rawRelay({ lookup: () => new Promise((r) => setTimeout(() => r({ secretKey: SECRET_KEY, rotate: null }), 400)) });
  const o = await openSocket(url, newRoom());
  o.ws._socket.write(awareFrame(262000)); // < 256 KB ws cap, but 262000 + overhead > 256 KB
  const code = await o.closed;
  assert.equal(code, 1008, "an oversized presence frame is closed with auth_pending_overflow");
});

test("large presence frames replace, not accumulate, so a mover is not refused by bytes", async () => {
  // Two ~200 KB awareness updates during a slow sign-in: if their bytes added up (400 KB) the socket would
  // overflow; because the kept frame is replaced, only the newest ~200 KB counts and the page signs in.
  const { url } = await rawRelay({ lookup: () => new Promise((r) => setTimeout(() => r({ secretKey: SECRET_KEY, rotate: null }), 1200)) });
  const room = newRoom();
  const doc = new Y.Doc();
  const provider = new WebsocketProvider(url, room, doc, { WebSocketPolyfill: WS, params: { token: token(room, "write") }, disableBc: true, maxBackoffTime: 100000 });
  cleanups.push(() => { provider.destroy(); provider.awareness.destroy(); doc.destroy(); });
  let i = 0;
  const big = setInterval(() => { try { provider.awareness.setLocalStateField("blob", "x".repeat(200000) + i); } catch (e) {} if (++i >= 3) clearInterval(big); }, 150);
  const synced = await waitFor(() => provider.synced, 4000);
  clearInterval(big);
  assert.ok(synced, "a mover sending large presence frames replaces the kept one and still signs in");
});

test("a room joined and left between sweeps keeps its full grace (the empty mark is set at leave, not before)", async () => {
  resetDocs();
  const { relay, url } = await rawRelay({
    heapUsed: () => 1e9, heapLimitBytes: 1e9, memHighFrac: 0.1, memLowFrac: 0.05, memVeryHighFrac: 2,
    roomEmptyGraceMs: 1500, roomSweepMs: 1e9,
  });
  const room = newRoom();
  const a = await connectProviderTo(url, room, "write");
  a.doc.getMap("nodes").set("x", "1");
  a.provider.destroy();
  relay.sweepIdleRooms();            // marks the room empty "now"
  await sleep(1700);                 // now older than the 1.5 s grace: a stale mark would make it eligible
  const b = await connectProviderTo(url, room, "write"); // a brief visit between sweeps
  b.doc.getMap("nodes").set("y", "2");
  await sleep(50);
  b.provider.destroy();
  await sleep(50);
  const dropped = relay.sweepIdleRooms();
  assert.equal(dropped, 0, "the brief visit reset the empty clock, so the room keeps its full grace");
  assert.ok(docs.has(room), "the room is still resident right after a short visit");
});

// A person who only moves the pointer (or drags/draws) while the key check is slow -- exactly a release
// restart, when everyone reconnects at once -- sends a stream of awareness frames (the engine throttles
// to ~25/s). These must NOT count toward the pending limit, or an honest client is refused and loops.
test("a moving pointer during a slow sign-in is not refused: awareness frames do not fill the pending cap", async () => {
  const { url } = await rawRelay({ lookup: async () => { await sleep(1500); return { secretKey: SECRET_KEY }; } });
  const room = newRoom();
  const doc = new Y.Doc();
  const provider = new WebsocketProvider(url, room, doc, { WebSocketPolyfill: WS, params: { token: token(room, "write") }, disableBc: true, maxBackoffTime: 100000 });
  cleanups.push(() => { provider.destroy(); provider.awareness.destroy(); doc.destroy(); });
  // Send awareness WHILE the 1.5s key check runs: >64 frames (every 20ms) -- enough to overflow the
  // 64-message pending cap if they were counted.
  let x = 0;
  const mover = setInterval(() => { try { provider.awareness.setLocalStateField("cursor", { x: x++, y: x, zoom: 1 }); } catch (e) {} }, 20);
  const synced = await waitFor(() => provider.synced, 5000);
  clearInterval(mover);
  assert.ok(synced, "an honest client that only moves the pointer during a slow key check still signs in");
});

// A slow (but bounded) key check -- what a release restart causes when everyone reconnects at once --
// must still sign in: the auth timeout is a cut for sockets that never finish, set well above an honest
// slow check, not a cut for our own slow lookup.
test("a slow but bounded key check still signs in (the auth timeout is not tripped by a real slow lookup)", async () => {
  const { url } = await rawRelay({ authTimeoutMs: 2000, lookup: () => new Promise((r) => setTimeout(() => r({ secretKey: SECRET_KEY, rotate: null }), 700)) });
  const room = newRoom();
  const doc = new Y.Doc();
  const provider = new WebsocketProvider(url, room, doc, { WebSocketPolyfill: WS, params: { token: token(room, "write") }, disableBc: true, maxBackoffTime: 100000 });
  cleanups.push(() => { provider.destroy(); provider.awareness.destroy(); doc.destroy(); });
  assert.ok(await waitFor(() => provider.synced, 4000), "a 700ms key check under a 2s budget signs in");
});

// Someone who keeps editing (each note finished, each drag dropped = one sync message) through a slow
// key check must not be refused: the pending message cap sits well above an honest burst, with the
// 256 KB byte cap as the real bound. A brisk burst of edits during a held-open sign-in still signs in.
test("a burst of honest edits during a slow sign-in is not refused (message cap has headroom)", async () => {
  const { url } = await rawRelay({ lookup: () => new Promise((r) => setTimeout(() => r({ secretKey: SECRET_KEY, rotate: null }), 1200)) });
  const room = newRoom();
  const doc = new Y.Doc();
  const nodes = doc.getMap("nodes");
  const provider = new WebsocketProvider(url, room, doc, { WebSocketPolyfill: WS, params: { token: token(room, "write") }, disableBc: true, maxBackoffTime: 100000 });
  cleanups.push(() => { provider.destroy(); provider.awareness.destroy(); doc.destroy(); });
  // ~80 discrete edits while the key check runs -- more than a person could do in that time, still under cap.
  let n = 0;
  const editor = setInterval(() => { doc.transact(() => nodes.set("n" + n, { id: "n" + n, text: "edit " + n })); if (++n >= 80) clearInterval(editor); }, 12);
  const synced = await waitFor(() => provider.synced, 4000);
  clearInterval(editor);
  assert.ok(synced, "a burst of honest edits during a slow key check still signs in");
});

// own(m): ws hands a received frame as a view onto its socket chunk; `own` must return an exact-size
// standalone copy so a held frame does not keep that whole chunk resident. Strings (text frames) pass
// through untouched -- Buffer.copy would throw on a string.
test("own() de-slices a frame to its own bytes and passes strings through", () => {
  const big = Buffer.allocUnsafeSlow(64 * 1024);
  const view = big.subarray(10, 13); // a 3-byte view sharing big's 64 KB backing store
  assert.equal(view.buffer.byteLength, big.buffer.byteLength, "precondition: the view shares the big backing store");
  const copy = own(view);
  assert.equal(copy.length, 3);
  assert.ok(copy.buffer.byteLength <= 3 + 8, "the copy's backing store is its own small allocation, not the 64 KB chunk");
  assert.notEqual(copy.buffer, view.buffer);
  assert.equal(copy[0], view[0]);
  assert.equal(own("a text frame"), "a text frame"); // string passes through unchanged
});

// A text frame (ws delivers it as a string) arriving before sign-in must not throw out of the message
// handler; the socket is handled like any other and the relay keeps serving.
const textFrame = (s) => { const p = Buffer.from(s, "utf8"); return Buffer.concat([Buffer.from([0x81, 0x80 | p.length, 0, 0, 0, 0]), p]); };
test("a text frame before sign-in is handled like any other", async () => {
  const { url } = await rawRelay({ lookup: () => new Promise((r) => setTimeout(() => r({ secretKey: SECRET_KEY, rotate: null }), 300)) });
  const o = await openSocket(url, newRoom());
  o.ws._socket.write(textFrame("hello before auth")); // delivered to buffer() as a string
  await sleep(150);
  // the relay is still up: a normal client connects and syncs
  const c = await connectProviderTo(url, newRoom(), "write");
  assert.ok(c.provider.synced, "the relay keeps serving after a pre-auth text frame");
});

// Many tiny sync frames each batched into the same TCP write as a 60 KB presence frame -- the shape where,
// before own(), each held tiny frame kept its whole ~60 KB chunk resident. Here we assert the behaviour that
// is deterministic in-process (the socket is not refused -- its counted bytes stay under the cap -- and the
// relay keeps serving); own()'s de-slicing itself is proven by the unit test above, and the real held-memory
// figure (~9 MB -> ~0.1 MB) is measured out-of-process in the review harness, since an in-process client
// shares send/receive buffers with the relay and can't isolate its retention.
test("tiny frames batched with big ones are accepted and the relay keeps serving", async () => {
  const { url, relay } = await rawRelay({ lookup: () => new Promise((r) => setTimeout(() => r({ secretKey: SECRET_KEY, rotate: null }), 1500)) });
  const o = await openSocket(url, newRoom());
  const tiny = fullFrame(3); // 3-byte sync frame (counted)
  const big = awareFrame(60000); // 60 KB presence frame (kept-newest)
  for (let i = 0; i < 150; i++) o.ws._socket.write(Buffer.concat([tiny, big])); // tiny + big in one write -> one chunk
  await sleep(400);
  assert.equal(relay.socketCount(), 1, "the socket is not refused: its counted bytes stay under the cap");
  const c = await connectProviderTo(url, newRoom(), "write");
  assert.ok(c.provider.synced, "the relay keeps serving");
});
