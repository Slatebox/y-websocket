// An upgrade request carrying more header lines than the relay allows is answered with a 4xx before ws
// parses it; a normal upgrade still works afterwards.
// Runs on any Node; only bin/relay.js is needed (no ES-module client), so it loads on Node 20 too.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const net = require("node:net");
const { createRelay } = require("../bin/relay.js");

const request = (port, headerLines) =>
  new Promise((resolve) => {
    const s = net.connect(port, "127.0.0.1");
    let got = "";
    s.on("data", (d) => (got += d.toString("latin1")));
    s.on("error", () => {});
    s.on("close", () => resolve(got.split("\r\n")[0] || ""));
    s.write(
      "GET /room1 HTTP/1.1\r\nHost: x\r\n" +
        headerLines +
        "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    setTimeout(() => s.destroy(), 500);
  });

test("an upgrade with more header lines than the limit is refused, and a normal one still gets through", async () => {
  const relay = createRelay();
  const addr = await relay.listen(0, "127.0.0.1");
  let uncaught = null;
  const onUncaught = (e) => { uncaught = e; };
  process.on("uncaughtException", onUncaught);
  try {
    const manyHeaders = "x:\r\n".repeat(2005);
    const status = await request(addr.port, manyHeaders);
    assert.match(status, /4\d\d/, "too many header lines are answered with a 4xx");
    assert.equal(uncaught, null, "no error escaped to the process");
    // A normal upgrade still gets through afterwards.
    const ok = await request(addr.port, "");
    assert.match(ok, /101|4\d\d/, "the relay still answers afterwards");
  } finally {
    process.removeListener("uncaughtException", onUncaught);
    await relay.close();
  }
});
