const WebSocket = require("ws");
const http = require("http");
const { setupWSConnection } = require("./utils.js");
const isAuthenticated = require("../src/auth/isAuthenticated.js");

/**
 * Build the relay (HTTP + websocket upgrade). Does not listen.
 *
 * Every connection is authenticated at upgrade time (see
 * src/auth/isAuthenticated.js). Messages that arrive while auth is still
 * running are buffered and replayed so the client's sync step 1 is not lost.
 * Refused sockets are closed with 4401 (bad/expired/missing credentials),
 * 4403 (token for another room) or 1011 (auth backend unavailable).
 *
 * @param {{ lookup?: (publicKey: string) => Promise<{secretKey: string, rotate: null|(() => Promise<void>)}> }} [opts]
 */
const createRelay = (opts = {}) => {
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
      const buffer = (m) => pending.push(m);
      ws.on("message", buffer);
      try {
        const auth = await isAuthenticated(request, { lookup: opts.lookup });
        ws.removeListener("message", buffer);
        if (ws.readyState !== WebSocket.OPEN) return;
        wss.emit("connection", ws, request, { docName: auth.room, role: auth.role });
        for (const m of pending) ws.emit("message", m);
      } catch (err) {
        ws.removeListener("message", buffer);
        const code = (err && err.closeCode) || 4401;
        const reason = (err && err.reason) || "unauthorized";
        console.warn(`relay auth: refused (${reason}) close=${code}`);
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
    /** @param {number} port @param {string} host */
    listen: (port, host) =>
      new Promise((resolve) => server.listen(port, host, () => resolve(server.address()))),
    close: () =>
      new Promise((resolve) => {
        wss.close();
        server.close(() => resolve());
        sockets.forEach((s) => s.destroy());
      }),
  };
};

module.exports = { createRelay };
