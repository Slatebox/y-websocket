const WebSocket = require("ws");
const http = require("http");
const { setupWSConnection, setConnRole, leaveRoom } = require("./utils.js");
const isAuthenticated = require("../src/auth/isAuthenticated.js");
const { RoomTokenError, roomKey } = require("../src/auth/roomToken.js");
const { MAX_MESSAGE_BYTES, createAccessControl, controlIssuer, verifyControlMessage } = require("../src/auth/accessControl.js");
const { createRefusalLog } = require("./refusalLog.js");

/** Messages (and bytes) held per socket while its auth runs; more closes it (1008). */
const PENDING_MAX_MESSAGES = parseInt(process.env.RELAY_PENDING_MAX_MESSAGES) || 64;
const PENDING_MAX_BYTES = parseInt(process.env.RELAY_PENDING_MAX_BYTES) || 1024 * 1024;

/** How long a closed connection has to answer before it is cut. */
const CLOSE_WAIT_MS = 2000;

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
 * reconnects with the new token, which runs the access check again.
 *
 * The app also tells the relay about the tokens it issued: a POST with a signed access control
 * message (src/auth/accessControl.js) ends a token, makes its connection read-only, or carries
 * the connection on with a newer token. It is answered { ok, control: 1, ended, renewed }.
 *
 * A page can carry its own connection on, for when the app cannot reach the relay: it opens
 * /<room>?token=<new>&carry=<the token its connection holds>. That socket joins no room; it is
 * closed with 1000, "carried" or "not_carried".
 *
 * Refusals are logged once per connection, as a reason code only, and repeats
 * are rate limited (see ./refusalLog.js).
 *
 * @param {{
 *   lookup?: (publicKey: string) => Promise<{secretKey: string, rotate: null|(() => Promise<void>)}>,
 *   refusalLog?: ReturnType<typeof createRefusalLog>,
 *   access?: ReturnType<typeof createAccessControl>,
 * }} [opts]
 */
const createRelay = (opts = {}) => {
  const refusalLog = opts.refusalLog || createRefusalLog();
  const wss = new WebSocket.Server({ noServer: true });
  const access = opts.access || createAccessControl();
  const lookup = opts.lookup || isAuthenticated.lookupOrg;

  /** @param {any} request @param {any} response */
  const control = (request, response) => {
    const chunks = [];
    let size = 0;
    const answer = (status, body) => {
      if (response.writableEnded) return;
      response.writeHead(status, { "Content-Type": "application/json" });
      response.end(JSON.stringify(body));
    };
    request.on("error", () => {});
    request.on("data", (chunk) => {
      size += chunk.length;
      if (size <= MAX_MESSAGE_BYTES) chunks.push(chunk);
      else {
        chunks.length = 0;
        answer(413, { ok: false, reason: "control_too_large" });
      }
    });
    request.on("end", async () => {
      if (size > MAX_MESSAGE_BYTES) return;
      const message = Buffer.concat(chunks).toString("utf8");
      try {
        const issuer = controlIssuer(message);
        if (!issuer || !isAuthenticated.isTokenIssuer(issuer)) {
          answer(401, { ok: false, reason: "control_issuer" });
          return;
        }
        const { secretKey } = await lookup(issuer);
        answer(200, { ok: true, control: 1, ...access.take(verifyControlMessage(message, { secretKey })) });
      } catch (err) {
        if (err && err.reason) answer(401, { ok: false, reason: err.reason });
        else answer(503, { ok: false, reason: "control_unavailable" });
      }
    });
  };

  const server = http.createServer((request, response) => {
    if (request.method === "POST") {
      control(request, response);
      return;
    }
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
        let role = auth.role;
        if (auth.claims) {
          role = access.roleOf(auth.claims.nonce, auth.role, auth.claims.env);
          if (role === "none") throw new RoomTokenError("access_ended", 4403);
          if (access.tooOldToOpen(auth.claims)) throw new RoomTokenError("token_expired");
          access.shown(auth.claims);
          if (auth.from) {
            const { nonce, exp, soft } = auth.claims;
            const count = access.renew({ n: auth.from.nonce, room: auth.room, to: nonce, role: auth.claims.role, s: soft, exp }, auth.claims.env);
            ws.close(1000, count ? "carried" : "not_carried");
            return;
          }
          const seat = access.hold({
            claims: { ...auth.claims, role },
            close: (code, reason) => {
              // nothing it sends counts from here, whether or not it answers the close
              setConnRole(ws, "read");
              leaveRoom(ws);
              try {
                ws.close(code, reason);
              } catch (e) {
                ws.terminate();
              }
              setTimeout(() => ws.terminate(), CLOSE_WAIT_MS).unref();
            },
            setRole: (to) => setConnRole(ws, to),
          });
          ws.on("close", () => access.release(seat));
        }
        wss.emit("connection", ws, request, { docName: auth.claims ? roomKey(auth.claims.env, auth.room) : auth.room, role });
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
    access,
    refusalLog,
    /** @param {number} port @param {string} host */
    listen: (port, host) =>
      new Promise((resolve) => server.listen(port, host, () => resolve(server.address()))),
    close: () =>
      new Promise((resolve) => {
        wss.close();
        refusalLog.close();
        access.close();
        server.close(() => resolve());
        sockets.forEach((s) => s.destroy());
      }),
  };
};

module.exports = { createRelay };
