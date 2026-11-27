const WebSocket = require("ws");
const http = require("http");
const { setupWSConnection } = require("./utils.js");
const isAuthenticated = require("../src/auth/isAuthenticated.js");
const { CLOCK_SKEW_SECONDS } = require("../src/auth/roomToken.js");
const { createRefusalLog } = require("./refusalLog.js");

/** Messages (and bytes) held per socket while its auth runs; more closes it (1008). */
const PENDING_MAX_MESSAGES = parseInt(process.env.RELAY_PENDING_MAX_MESSAGES) || 64;
const PENDING_MAX_BYTES = parseInt(process.env.RELAY_PENDING_MAX_BYTES) || 1024 * 1024;

/**
 * Build the relay (HTTP + websocket upgrade). Does not listen.
 *
 * Every connection is authenticated at upgrade time (see
 * src/auth/isAuthenticated.js). Messages that arrive while auth is still
 * running are buffered and replayed so the client's sync step 1 is not lost.
 * Refused sockets are closed with 4401 (bad/expired/missing credentials),
 * 4403 (token for another room) or 1011 (auth backend unavailable). A socket
 * that sends more than RELAY_PENDING_MAX_MESSAGES / RELAY_PENDING_MAX_BYTES
 * before its auth finishes is closed with 1008.
 *
 * A v2 socket lives only as long as its token: at exp + the clock skew the relay
 * closes it with 4401 (token_expired). The engine renews ahead of time and
 * reconnects with the new token, which runs the access check again, so a person
 * whose access ended loses the room within one token lifetime (15 minutes).
 *
 * Refusals are logged once per connection, as a reason code only, and repeats
 * are rate limited (see ./refusalLog.js).
 *
 * @param {{
 *   lookup?: (publicKey: string) => Promise<{secretKey: string, rotate: null|(() => Promise<void>)}>,
 *   refusalLog?: ReturnType<typeof createRefusalLog>,
 * }} [opts]
 */
const createRelay = (opts = {}) => {
  const refusalLog = opts.refusalLog || createRefusalLog();
  const wss = new WebSocket.Server({ noServer: true });
  const server = http.createServer((request, response) => {
    response.writeHead(200, { "Content-Type": "text/plain" });
    response.end("SB Websocket Server Is Rocking");
  });

  const sockets = new Set();
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });

  wss.on("connection", (ws, request, ctx) => setupWSConnection(ws, request, ctx));

  server.on("upgrade", (request, socket, head) => {
    wss.handleUpgrade(request, socket, head, async (ws) => {
      const pending = [];
      let pendingBytes = 0;
      let overflowed = false;
      const buffer = (m) => {
        if (overflowed) return;
        pendingBytes += m && m.length ? m.length : m && m.byteLength ? m.byteLength : 0;
        if (pending.length >= PENDING_MAX_MESSAGES || pendingBytes > PENDING_MAX_BYTES) {
          overflowed = true;
          pending.length = 0;
          refusalLog.refused({ reason: "auth_pending_overflow", code: 1008, mode: "none" });
          try {
            ws.close(1008, "auth_pending_overflow");
          } catch (e) {
            ws.terminate();
          }
          return;
        }
        pending.push(m);
      };
      ws.on("message", buffer);
      try {
        const auth = await isAuthenticated(request, { lookup: opts.lookup });
        ws.removeListener("message", buffer);
        if (overflowed || ws.readyState !== WebSocket.OPEN) return;
        if (Number.isFinite(auth.exp)) {
          const endsIn = (auth.exp + CLOCK_SKEW_SECONDS) * 1000 - Date.now();
          const timer = setTimeout(() => {
            try {
              ws.close(4401, "token_expired");
            } catch (e) {
              ws.terminate();
            }
          }, Math.max(0, Math.min(endsIn, 2 ** 31 - 1)));
          ws.on("close", () => clearTimeout(timer));
        }
        wss.emit("connection", ws, request, { docName: auth.room, role: auth.role });
        for (const m of pending) ws.emit("message", m);
      } catch (err) {
        ws.removeListener("message", buffer);
        if (overflowed) return;
        const code = (err && err.closeCode) || 4401;
        const reason = (err && err.reason) || "unauthorized";
        refusalLog.refused({ reason, code, mode: err && err.mode });
        try {
          ws.close(code, reason);
        } catch (e) {
          ws.terminate();
        }
      }
    });
  });

  return {
    server,
    wss,
    refusalLog,
    /** @param {number} port @param {string} host */
    listen: (port, host) =>
      new Promise((resolve) => server.listen(port, host, () => resolve(server.address()))),
    close: () =>
      new Promise((resolve) => {
        wss.close();
        refusalLog.close();
        server.close(() => resolve());
        sockets.forEach((s) => s.destroy());
      }),
  };
};

module.exports = { createRelay };
