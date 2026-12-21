// Access control messages: a real relay on a random port, y-websocket clients, signed messages.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import * as Y from "yjs";
import { WebsocketProvider } from "../src/y-websocket.js";

const require = createRequire(import.meta.url);
const WS = require("ws");
const PUBLIC_KEY = "pk_test_access";
const SECRET_KEY = "sk_test_access_" + Math.random().toString(36).slice(2);
process.env.API_KEYS = JSON.stringify([
  { name: "slatebox", publicKey: PUBLIC_KEY, secretKey: SECRET_KEY },
  { name: "another", publicKey: "pk_other", secretKey: "sk_other" },
]);
delete process.env.MONGO_URL;
delete process.env.RELAY_ALLOW_LEGACY;

const { createRelay } = require("../bin/relay.js");
const { docs } = require("../bin/utils.js");
const { signRoomToken, parseRoomToken } = require("../src/auth/roomToken.js");
const { createAccessControl, signControlMessage, verifyControlMessage, MAX_MESSAGE_BYTES } = require("../src/auth/accessControl.js");

const AWAY_MS = 600;
const GRACE_MS = 500;
let relay;
let http;
let ws;
const cleanups = [];
const start = async (port = 0) => {
  relay = createRelay({ access: createAccessControl({ awayMs: AWAY_MS, graceMs: GRACE_MS }) });
  const addr = await relay.listen(port, "127.0.0.1");
  http = `http://127.0.0.1:${addr.port}`;
  ws = `ws://127.0.0.1:${addr.port}`;
  return addr.port;
};
const forgetDocs = () => {
  for (const doc of docs.values()) { doc.awareness.destroy(); doc.destroy(); }
  docs.clear();
};
before(() => start());
after(async () => {
  for (const fn of cleanups.reverse()) { try { fn(); } catch (e) { /* gone */ } }
  await relay.close();
  forgetDocs();
});

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const seconds = () => Math.floor(Date.now() / 1000);
let seq = 0;
const newRoom = () => `access_${process.pid}_${++seq}`;
const pass = (room, role = "write", extra = {}) => {
  const token = signRoomToken({ publicKey: PUBLIC_KEY, secretKey: SECRET_KEY, room, role, ...extra });
  return { token, n: parseRoomToken(token).payload.n };
};
const until = async (fn, ms = 3000) => {
  const from = Date.now();
  while (Date.now() - from < ms) { if (fn()) return Date.now() - from; await sleep(10); }
  return null;
};
const join = async (room, token) => {
  const doc = new Y.Doc();
  const closes = [];
  const provider = new WebsocketProvider(ws, room, doc, { WebSocketPolyfill: WS, params: { token }, disableBc: true, maxBackoffTime: 100 });
  provider.on("connection-close", (event) => closes.push(event?.code));
  cleanups.push(() => { provider.destroy(); provider.awareness.destroy(); doc.destroy(); });
  assert.notEqual(await until(() => provider.synced), null, "joins the room");
  return { doc, provider, closes, words: doc.getMap("m") };
};
const post = async (message, room = "") => {
  const answer = await fetch(`${http}/${room}`, { method: "POST", body: message });
  return { status: answer.status, body: await answer.json() };
};
const say = (entries = {}, options = {}) => post(signControlMessage({ publicKey: PUBLIC_KEY, secretKey: SECRET_KEY, ...options, ...entries }));
const outcome = (room, token) => new Promise((resolve) => {
  const socket = new WS(`${ws}/${room}?token=${token}`);
  cleanups.push(() => socket.terminate());
  socket.on("message", () => resolve("open"));
  socket.on("close", (code) => resolve(code));
});

test("a pass that ends: its connection closes at once, gets nothing more, and the pass opens no other", async () => {
  const room = newRoom();
  const owner = await join(room, pass(room).token);
  const theirs = pass(room);
  const person = await join(room, theirs.token);
  person.words.set("before", 1);
  assert.notEqual(await until(() => owner.words.has("before")), null);
  person.provider.maxBackoffTime = 100000;
  const { status, body } = await say({ ends: [{ n: theirs.n, room, role: "none", until: seconds() + 600 }] });
  assert.deepEqual([status, body.control, body.ended], [200, 1, 1]);
  assert.notEqual(await until(() => person.closes.includes(4403), 1000), null, "closed with 4403");
  person.words.set("after", 1);
  owner.words.set("news", 1);
  await sleep(400);
  assert.equal(owner.words.has("after"), false);
  assert.equal(docs.get(room).getMap("m").has("after"), false);
  assert.equal(person.words.has("news"), false);
  assert.equal(owner.words.has("before"), true, "what was made before stays");
  assert.equal(await outcome(room, theirs.token), 4403);
});

test("a connection that never answers the close is out of the room all the same", async () => {
  const room = newRoom();
  const owner = await join(room, pass(room).token);
  const theirs = pass(room);
  const socket = new WS(`${ws}/${room}?token=${theirs.token}`);
  cleanups.push(() => socket.terminate());
  let heard = 0;
  await new Promise((resolve) => socket.once("message", resolve));
  socket.on("message", () => { heard += 1; });
  socket._receiver.removeAllListeners("conclude"); // the close is never answered
  await say({ ends: [{ n: theirs.n, room, role: "none", until: seconds() + 600 }] });
  await sleep(50);
  heard = 0;
  const doc = new Y.Doc();
  doc.getMap("m").set("after", 1);
  const update = Y.encodeStateAsUpdate(doc);
  socket._socket.write(WS.Sender.frame(Buffer.concat([Buffer.from([0, 2, update.length]), Buffer.from(update)]), { fin: true, rsv1: false, opcode: 2, mask: true, readOnly: false })[0]);
  owner.words.set("news", 1);
  await sleep(300);
  assert.equal(owner.words.has("after"), false);
  assert.equal(heard, 0, "it gets nothing more");
});

test("a pass that turns read-only: the connection stays open, follows along and writes nothing", async () => {
  const room = newRoom();
  const owner = await join(room, pass(room).token);
  const theirs = pass(room);
  const person = await join(room, theirs.token);
  assert.equal((await say({ ends: [{ n: theirs.n, room, role: "read", until: seconds() + 600 }] })).body.ended, 1);
  person.words.set("after", 1);
  owner.words.set("news", 1);
  assert.notEqual(await until(() => person.words.has("news")), null, "still follows");
  await sleep(200);
  assert.equal(owner.words.has("after"), false);
  assert.deepEqual(person.closes, []);
  // opened again with the same pass: still read-only
  const again = await join(room, theirs.token);
  again.words.set("again", 1);
  await sleep(200);
  assert.equal(owner.words.has("again"), false);
  // a later pass, given with the right to edit back, writes
  const back = await join(room, pass(room).token);
  back.words.set("back", 1);
  assert.notEqual(await until(() => owner.words.has("back")), null);
});

test("nobody else in the room notices: no close, no lost cursor", async () => {
  const room = newRoom();
  const owner = await join(room, pass(room).token);
  const friend = await join(room, pass(room).token);
  const theirs = pass(room);
  const person = await join(room, theirs.token);
  person.provider.maxBackoffTime = 100000;
  friend.provider.awareness.setLocalStateField("cursor", { x: 1 });
  person.provider.awareness.setLocalStateField("cursor", { x: 2 });
  const states = () => owner.provider.awareness.getStates();
  assert.notEqual(await until(() => states().has(friend.doc.clientID) && states().has(person.doc.clientID)), null);
  const changes = [];
  owner.provider.awareness.on("change", (change) => changes.push(change));
  await say({ ends: [{ n: theirs.n, room, role: "none", until: seconds() + 600 }] });
  assert.notEqual(await until(() => !states().has(person.doc.clientID), 1000), null, "their pointer goes");
  assert.deepEqual(changes.flatMap((change) => change.removed), [person.doc.clientID]);
  assert.deepEqual([owner.closes, friend.closes], [[], []]);
  assert.deepEqual(states().get(friend.doc.clientID).cursor, { x: 1 });
});

test("a renewed pass carries the same connection on; an ended one is never renewed", async () => {
  const room = newRoom();
  const first = pass(room, "write", { soft: seconds() - 8, exp: seconds() + 60 });
  const next = pass(room, "write", { soft: seconds() + 60, exp: seconds() + 120 });
  await say();
  const person = await join(room, first.token);
  const { body } = await say({ renews: [{ n: first.n, room, to: next.n, role: "write", s: seconds() + 60, exp: seconds() + 120 }] });
  assert.equal(body.renewed, 1);
  for (let i = 0; i < 9; i += 1) { await sleep(400); await say(); }
  assert.deepEqual(person.closes, [], "past the first pass's limit, the same connection");
  await say({ ends: [{ n: next.n, room, role: "none", until: seconds() + 600 }] });
  assert.notEqual(await until(() => person.closes.includes(4403), 1000), null, "ended by the newer pass");
  const late = pass(room);
  assert.equal((await say({ renews: [{ n: next.n, room, to: late.n, role: "write", s: seconds() + 60, exp: seconds() + 120 }] })).body.renewed, 0);
});

test("the app carries a connection on under its own pass, to that pass's end and no further", async () => {
  const room = newRoom();
  const own = pass(room, "write", { soft: seconds() - 8, exp: seconds() + 60 });
  await say();
  const person = await join(room, own.token);
  const keep = { n: own.n, room, to: own.n, role: "write", s: seconds() + 60, exp: seconds() + 60 };
  assert.equal((await say({ renews: [keep] })).body.renewed, 1);
  for (let i = 0; i < 9; i += 1) { await sleep(400); await say(); }
  assert.deepEqual(person.closes, []);
  await say({ ends: [{ n: own.n, room, role: "none", until: seconds() + 600 }] });
  assert.notEqual(await until(() => person.closes.includes(4403), 1000), null);
  assert.equal((await say({ renews: [keep] })).body.renewed, 0, "never after it ended");
});

test("a renewal never raises a role", async () => {
  const room = newRoom();
  const reader = pass(room, "read");
  await join(room, reader.token);
  assert.equal((await say({ renews: [{ n: reader.n, room, to: "x", role: "write", s: seconds() + 60, exp: seconds() + 120 }] })).body.renewed, 0);
});

test("a pass past its short limit: closed while the app is there, kept while it is away, never opened anew", async () => {
  const room = newRoom();
  await sleep(AWAY_MS + 50); // the app has gone quiet
  const short = pass(room, "write", { soft: seconds() - 8, exp: seconds() + 60 });
  const person = await join(room, short.token);
  person.provider.maxBackoffTime = 100000;
  await sleep(3500);
  assert.deepEqual(person.closes, [], "no app to renew it: it stays");
  assert.equal(await outcome(room, short.token), 4401, "no new connection with it");
  await say();
  assert.deepEqual(person.closes, [], "the app is back: time to renew first");
  const from = Date.now();
  while (Date.now() - from < 3000 && !person.closes.length) { await say(); await sleep(100); }
  assert.deepEqual(person.closes, [4401]);
  assert.ok(Date.now() - from >= GRACE_MS - 50);
});

test("a pass with no short limit, from an app that sends no messages, lives as it did", async () => {
  const room = newRoom();
  const person = await join(room, pass(room).token);
  await sleep(AWAY_MS + 200);
  person.words.set("a", 1);
  assert.notEqual(await until(() => docs.get(room).getMap("m").has("a")), null);
  assert.deepEqual(person.closes, []);
});

test("only a signed, current message of this purpose is taken", async () => {
  const room = newRoom();
  const theirs = pass(room);
  const person = await join(room, theirs.token);
  const ends = [{ n: theirs.n, room, role: "none", until: seconds() + 600 }];
  const good = signControlMessage({ publicKey: PUBLIC_KEY, secretKey: SECRET_KEY, ends });
  const refused = async (message, reason) => {
    const { status, body } = await post(message);
    assert.deepEqual([status, body.reason], [401, reason]);
  };
  await refused(theirs.token, "control_signature");
  await refused("", "control_issuer");
  await refused(good.split(".")[0], "control_malformed");
  await refused(good.split(".")[0] + "." + "A".repeat(43), "control_signature");
  await refused(signControlMessage({ publicKey: PUBLIC_KEY, secretKey: "sk_wrong", ends }), "control_signature");
  await refused(signControlMessage({ publicKey: "pk_other", secretKey: "sk_other", ends }), "control_issuer");
  await refused(signControlMessage({ publicKey: PUBLIC_KEY, secretKey: SECRET_KEY, ends, now: Date.now() - 120000 }), "control_expired");
  await refused(signControlMessage({ publicKey: PUBLIC_KEY, secretKey: SECRET_KEY, ends, ttlSeconds: 3600 }), "control_time");
  await refused(signControlMessage({ publicKey: PUBLIC_KEY, secretKey: SECRET_KEY, ends, now: Date.now() + 120000 }), "control_time");
  assert.equal((await post("x".repeat(MAX_MESSAGE_BYTES + 1))).status, 413);
  assert.deepEqual(person.closes, []);
  // and a message is no room token
  assert.equal(await outcome(room, good), 4401);
  assert.throws(() => verifyControlMessage(theirs.token, { secretKey: SECRET_KEY }), /control_signature/);
});

test("a message received again changes nothing", async () => {
  const room = newRoom();
  const theirs = pass(room);
  await join(room, theirs.token);
  const message = signControlMessage({ publicKey: PUBLIC_KEY, secretKey: SECRET_KEY, ends: [{ n: theirs.n, room, role: "read", until: seconds() + 600 }] });
  await post(message);
  const back = await join(room, pass(room).token);
  await post(message);
  back.words.set("a", 1);
  assert.notEqual(await until(() => docs.get(room).getMap("m").has("a")), null, "the later pass still writes");
  assert.deepEqual(back.closes, []);
});

test("after a restart, the message sent again ends the pass", async () => {
  const room = newRoom();
  const theirs = pass(room);
  const ends = [{ n: theirs.n, room, role: "none", until: seconds() + 600 }];
  await say({ ends });
  assert.equal(await outcome(room, theirs.token), 4403);
  const port = Number(new URL(http).port);
  await relay.close();
  forgetDocs();
  await start(port);
  const person = await join(room, theirs.token);
  person.provider.maxBackoffTime = 100000;
  await say({ ends });
  assert.notEqual(await until(() => person.closes.includes(4403), 1000), null);
});

test("any other request is answered as before", async () => {
  const answer = await fetch(http);
  assert.deepEqual([answer.status, await answer.text()], [200, "SB Websocket Server Is Rocking"]);
});


test("each environment has rooms of its own: the same name, another room", async () => {
  const room = newRoom();
  const [main, prod, other] = [undefined, "prod", "test"].map((env) => pass(room, "write", { env }));
  const [a, b, c] = [await join(room, main.token), await join(room, prod.token), await join(room, other.token)];
  a.words.set("a", 1);
  b.words.set("b", 1);
  c.words.set("c", 1);
  for (const { provider } of [a, b, c]) provider.awareness.setLocalStateField("cursor", { x: 1 });
  assert.notEqual(await until(() => a.words.has("b") && b.words.has("a")), null, "no environment named is the main one");
  await sleep(300);
  assert.deepEqual([a.words.has("c"), b.words.has("c"), c.words.has("a"), c.words.has("b")], [false, false, false, false]);
  assert.deepEqual([...a.provider.awareness.getStates().keys()].sort(), [a.doc.clientID, b.doc.clientID].sort());
  assert.equal(c.provider.awareness.getStates().size, 1);
});

test("a name that would reach into another environment's rooms is refused", async () => {
  const room = newRoom();
  for (const [name, env] of [["test\0" + room, undefined], [room, "te\0st"], [room, "a b"], [room, 5]]) {
    assert.equal(await outcome(encodeURIComponent(name), pass(name, "write", { env }).token), 4401);
  }
});

test("a message is about its own environment's tokens only", async () => {
  const room = newRoom();
  const main = pass(room, "write", { soft: seconds() - 8, exp: seconds() + 60 });
  const other = pass(room, "write", { env: "test", exp: seconds() + 60 });
  const person = await join(room, main.token);
  const tester = await join(room, other.token);
  const ends = (n) => [{ n, room, role: "none", until: seconds() + 600 }];
  assert.equal((await say({ e: "test", ends: ends(main.n) })).body.ended, 0);
  assert.equal((await say({ ends: ends(other.n) })).body.ended, 0);
  assert.equal((await say({ e: "test", renews: [{ n: main.n, room, to: main.n, role: "write", s: seconds() + 60, exp: seconds() + 60 }] })).body.renewed, 0);
  await sleep(300);
  assert.deepEqual([person.closes, tester.closes], [[], []]);
  assert.equal(await outcome(room, pass(room).token), "open");
  assert.equal((await say({ e: "te st" })).status, 401);
  assert.equal((await say({ e: "test", ends: ends(other.n) })).body.ended, 1);
  assert.notEqual(await until(() => tester.closes.includes(4403), 1000), null);
  assert.deepEqual(person.closes, []);
});

const alone = async (access = {}) => {
  const other = createRelay({ access: createAccessControl({ awayMs: 300, graceMs: 200, passMs: 1500, ...access }) });
  const { port } = await other.listen(0, "127.0.0.1");
  cleanups.push(() => other.close());
  const at = `ws://127.0.0.1:${port}`;
  const connect = (room, query) => {
    const socket = new WS(`${at}/${room}?${query}`);
    const seen = { socket, messages: 0, code: null, reason: null };
    socket.on("message", () => { seen.messages += 1; });
    socket.on("close", (code, reason) => { seen.code = code; seen.reason = String(reason); });
    cleanups.push(() => socket.terminate());
    return seen;
  };
  return { at, connect };
};

test("an app this relay has never heard from: the short limit counts", async () => {
  const { connect } = await alone();
  const room = newRoom();
  const person = connect(room, `token=${pass(room, "write", { soft: seconds() - 8, exp: seconds() + 600 }).token}`);
  assert.notEqual(await until(() => person.messages > 0), null);
  assert.notEqual(await until(() => person.code === 4401, 4000), null);
});

test("a page carries its own connection on, and no one else's", async () => {
  const { connect } = await alone({ passMs: 60000 });
  const room = newRoom();
  const first = () => pass(room, "write", { soft: seconds() - 8, exp: seconds() + 600 });
  const next = (role = "write", extra = {}) => pass(room, role, { soft: seconds() + 60, exp: seconds() + 600, issued: seconds(), ...extra });
  const [mine, theirs, viewer] = [first(), first(), first()];
  const [me, them, third] = [mine, theirs, viewer].map(({ token }) => connect(room, `token=${token}`));
  assert.notEqual(await until(() => me.messages && them.messages && third.messages), null);
  const carried = connect(room, `token=${next().token}&carry=${mine.token}`);
  assert.notEqual(await until(() => carried.code !== null), null);
  assert.deepEqual([carried.code, carried.reason, carried.messages], [1000, "carried", 0]);
  const other = connect(room, `token=${next("read").token}&carry=${viewer.token}`);
  assert.notEqual(await until(() => other.code !== null), null);
  assert.deepEqual([other.code, other.reason, other.messages], [1000, "not_carried", 0], "another role is another connection");
  for (const query of [`token=${next().token}&carry=nonsense`, `token=${next("write", { env: "test" }).token}&carry=${mine.token}`]) {
    const refused = connect(room, query);
    assert.notEqual(await until(() => refused.code !== null), null);
    assert.equal(refused.code, 4401);
  }
  assert.notEqual(await until(() => them.code === 4401 && third.code === 4401, 4000), null);
  assert.equal(me.code, null, "still there");
});

test("an app that was heard and fell silent: a pass it issued a moment ago says it is there", async () => {
  const { at, connect } = await alone();
  const room = newRoom();
  const held = pass(room, "write", { soft: seconds() - 7, exp: seconds() + 600 });
  const person = connect(room, `token=${held.token}`);
  assert.notEqual(await until(() => person.messages > 0), null);
  await fetch(at.replace("ws:", "http:"), { method: "POST", body: signControlMessage({ publicKey: PUBLIC_KEY, secretKey: SECRET_KEY }) });
  await sleep(4000);
  assert.equal(person.code, null, "silent: kept");
  connect(room, `token=${pass(room, "write", { soft: seconds() + 60, exp: seconds() + 600, issued: seconds() - 400 }).token}`);
  await sleep(800);
  assert.equal(person.code, null, "an old pass says nothing");
  connect(room, `token=${pass(room, "write", { soft: seconds() + 60, exp: seconds() + 600, issued: seconds() }).token}`);
  assert.notEqual(await until(() => person.code === 4401, 3000), null);
});
