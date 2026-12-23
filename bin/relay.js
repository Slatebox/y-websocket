const WebSocket = require("ws");
const http = require("http");
const { setupWSConnection, setConnRole, leaveRoom, docs } = require("./utils.js");
const v8 = require("v8");
const Y = require("yjs");
const isAuthenticated = require("../src/auth/isAuthenticated.js");
const { RoomTokenError, roomKey } = require("../src/auth/roomToken.js");
const { MAX_MESSAGE_BYTES, createAccessControl, controlIssuer, verifyControlMessage } = require("../src/auth/accessControl.js");
const { createRefusalLog } = require("./refusalLog.js");

/**
 * Messages (and bytes) a socket may hold while its sign-in runs; past either it is closed (1008). BYTES
 * is the real bound on memory (256 KB) -- every held message, and the kept presence frame, counts its
 * payload PLUS a fixed per-message cost (PENDING_MSG_OVERHEAD) toward it, so the limit holds whatever each
 * message's size. The message count is a looser ceiling, set well above what a page sends before its
 * sign-in is answered within the longest the relay waits (AUTH_TIMEOUT_MS): its first sync, plus one
 * message per document change while someone keeps working. Pointer awareness does NOT count toward it
 * (kept-newest, below). The 256 KB still caps the memory whatever the count.
 */
const PENDING_MAX_MESSAGES = parseInt(process.env.RELAY_PENDING_MAX_MESSAGES) || 600;
const PENDING_MAX_BYTES = parseInt(process.env.RELAY_PENDING_MAX_BYTES) || 256 * 1024;
// Fixed bytes charged per held message on top of its payload (array slot + ws frame bookkeeping, measured
// ~200 B). Makes PENDING_MAX_BYTES the true bound, so the byte limit binds even for many small messages.
const PENDING_MSG_OVERHEAD = parseInt(process.env.RELAY_PENDING_MSG_OVERHEAD) || 200;

// ws hands a received binary message as a Buffer that is a view onto the socket chunk it was parsed from,
// so a held message keeps that whole chunk resident. Keep an exact-size copy of anything we hold past the
// handler instead. allocUnsafeSlow (not Buffer.from/allocUnsafe) so the copy is its own allocation, not a
// slice of Node's shared 8 KB pool. Text frames arrive as strings (no backing chunk); pass them through --
// Buffer.copy would throw on a string.
const own = (m) => {
  if (typeof m === "string") return m;
  const c = Buffer.allocUnsafeSlow(m.length);
  m.copy(c);
  return c;
};

/**
 * Largest single websocket message the relay accepts, in bytes: low until a connection has signed in,
 * higher once it has, so a big slate's first sync fits. A message over the limit closes its own socket.
 */
const UNAUTH_MAX_BYTES = parseInt(process.env.RELAY_UNAUTH_MAX_BYTES) || 256 * 1024;
const AUTHED_MAX_BYTES = parseInt(process.env.RELAY_AUTHED_MAX_BYTES) || 48 * 1024 * 1024;

/** y-websocket message type for awareness/presence (its sync counterpart is 0); see bin/utils.js. */
const MESSAGE_AWARENESS = 1;

/**
 * Largest number of frames (parts) one message may be split into. A browser may split a large message
 * (a 48 MB first sync in 64 KB parts is under 800), so many are allowed once signed in and few before.
 */
const PARTS_UNAUTH = parseInt(process.env.RELAY_PARTS_UNAUTH) || 64;
const PARTS_AUTHED = parseInt(process.env.RELAY_PARTS_AUTHED) || 1000;

/** Most header lines the upgrade request may carry; more than this is refused (431) at once. */
const MAX_HEADERS = parseInt(process.env.RELAY_MAX_HEADERS) || 100;

/**
 * A socket that never finishes signing in is cut after this long, and only so many may wait at once
 * (older waiters are not evicted; new ones past the ceiling are refused), so sockets that open and
 * go quiet cannot pile up. Set well above the slowest honest key check: when the app restarts for a
 * release and everyone reconnects at once, the key lookup can be slow for a few seconds, and an honest
 * client must not be cut mid-sign-in. A dead socket is still cut, just a little later; the cost of the
 * wait is bounded by MAX_PENDING (each waiter holds at most the small pending cap).
 */
const AUTH_TIMEOUT_MS = parseInt(process.env.RELAY_AUTH_TIMEOUT_MS) || 20000;
const MAX_PENDING = parseInt(process.env.RELAY_MAX_PENDING) || 512;

/**
 * A ceiling on the bytes of unfinished (part-received) messages across ALL sockets at once. Each
 * message is already capped above, but many large first syncs arriving together -- e.g. every open
 * page reconnecting the moment the relay restarts -- could still add up past the container's memory.
 * When the total would be exceeded, the big sender making the LEAST PROGRESS (fewest bytes per second
 * over the last few seconds, a stalled one counting as zero) is dropped; it reconnects and retries.
 * A sender still moving -- even slowly, even nearly done -- is kept over a stalled one, so it is not
 * dropped again each time; the stalled ones, making no progress, go first. Only once the ceiling is
 * reached does eviction touch anything, and then every half-sent message at or above EVICT_FLOOR is a
 * candidate, the larger ones first when progress is equal. Messages below EVICT_FLOOR (an ordinary edit
 * mid-flight) are never dropped. What is counted is what ws really holds, per-part overhead included.
 * The ceiling is one total for the whole relay.
 */
const INFLIGHT_MAX_BYTES = parseInt(process.env.RELAY_INFLIGHT_MAX_BYTES) || 450 * 1024 * 1024;
/** At or past this, a half-sent message may be evicted once the ceiling is reached; below it, never. */
const EVICT_FLOOR_BYTES = parseInt(process.env.RELAY_EVICT_FLOOR_BYTES) || 64 * 1024;
/** A big sender idle this long counts as making no progress, so it is dropped before a moving one. */
const PROGRESS_WINDOW_MS = parseInt(process.env.RELAY_PROGRESS_WINDOW_MS) || 3000;
/** Rough bytes ws spends per held part (buffer object + bookkeeping), added to the counted total. */
const PART_OVERHEAD = 200;

/** How long a closed connection has to answer before it is cut. */
const CLOSE_WAIT_MS = 2000;

/**
 * A last-resort reclaim of idle rooms, only under real memory pressure. A room (a slate's in-memory
 * doc) is kept resident after its last person leaves, because a returning page re-syncs against it and
 * emptying a room they return to is exactly what has caused trouble after a restart. So this never
 * fires in ordinary life: only when the heap is genuinely short (above MEM_HIGH_FRAC of its limit)
 * does it drop rooms that have been empty at least ROOM_EMPTY_GRACE_MS, longest-empty first, until the
 * heap is back under MEM_LOW_FRAC. It never touches a room with a connection or one just being joined.
 * Where it does fire, the alternative is running out of memory, which empties every room at once, so it is only gentler.
 *
 * One tighter tier for a fast burst: above MEM_VERY_HIGH_FRAC the grace shrinks to ROOM_HIGH_GRACE_MS
 * (not zero, so a reload or a short network gap keeps its room) and it frees down to MEM_VERY_HIGH_LOW_FRAC.
 * Still longest-empty first, still never a connected or joining room. An empty room holds nothing the
 * stored slate or a returning page does not, so a short grace here is far better than running out.
 */
const ROOM_EMPTY_GRACE_MS = parseInt(process.env.RELAY_ROOM_EMPTY_GRACE_MS) || 10 * 60 * 1000;
const ROOM_HIGH_GRACE_MS = parseInt(process.env.RELAY_ROOM_HIGH_GRACE_MS) || 10 * 1000;
const ROOM_SWEEP_MS = parseInt(process.env.RELAY_ROOM_SWEEP_MS) || 3 * 1000;
const MEM_HIGH_FRAC = parseFloat(process.env.RELAY_MEM_HIGH_FRAC) || 0.65;
const MEM_LOW_FRAC = parseFloat(process.env.RELAY_MEM_LOW_FRAC) || 0.5;
const MEM_VERY_HIGH_FRAC = parseFloat(process.env.RELAY_MEM_VERY_HIGH_FRAC) || 0.85;
const MEM_VERY_HIGH_LOW_FRAC = parseFloat(process.env.RELAY_MEM_VERY_HIGH_LOW_FRAC) || 0.6;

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
/** Whether a ws error is a frame larger than the cap (RangeError 1009), not a protocol fault. */
const oversized = (err) => Boolean(err) && /max payload/i.test(String(err && err.message));

const createRelay = (opts = {}) => {
  const refusalLog = opts.refusalLog || createRefusalLog();
  const wss = new WebSocket.Server({ noServer: true, maxPayload: UNAUTH_MAX_BYTES });
  const access = opts.access || createAccessControl();
  const lookup = opts.lookup || isAuthenticated.lookupOrg;

  // What every socket is holding of an unfinished message, so the relay-wide total stays under the
  // ceiling. We read ws's own receiver each time rather than keep a running tally, so it cannot
  // drift back to anything but zero. A socket with nothing in flight is not in the map.
  const inflightMax = opts.inflightMaxBytes || INFLIGHT_MAX_BYTES;
  const partsUnauth = opts.partsUnauth || PARTS_UNAUTH;
  const partsAuthed = opts.partsAuthed || PARTS_AUTHED;
  const authTimeoutMs = opts.authTimeoutMs || AUTH_TIMEOUT_MS;
  const maxPending = opts.maxPending || MAX_PENDING;
  const maxMessages = opts.maxMessages || PENDING_MAX_MESSAGES;
  const closeWaitMs = opts.closeWaitMs || CLOSE_WAIT_MS;
  const evictFloor = opts.evictFloorBytes || EVICT_FLOOR_BYTES;
  const progressWindowMs = opts.progressWindowMs || PROGRESS_WINDOW_MS;
  let inflightTotal = 0;
  const inflight = new Map(); // ws -> { held, big, since, rate, lastHeld, lastAt }

  // What ws really holds for this socket: the part now arriving (_bufferedBytes), the finished parts
  // of a split message (_messageLength), and a flat cost per held part for the buffer objects
  // themselves -- the overhead a many-part message runs up that the byte counters miss.
  const heldBytes = (ws) => {
    const r = ws._receiver;
    if (!r) return 0;
    const parts = (r._fragments ? r._fragments.length : 0) + (r._buffers ? r._buffers.length : 0);
    return (r._bufferedBytes || 0) + (r._messageLength || 0) + parts * PART_OVERHEAD;
  };
  const cut = (ws, reason) => {
    refusalLog.refused({ reason, code: 1009, mode: "none" });
    try { ws.terminate(); } catch (e) {}
  };
  const sampleInflight = (ws) => {
    const held = heldBytes(ws);
    let rec = inflight.get(ws);
    const prev = rec ? rec.held : 0;
    if (held === prev) return;
    inflightTotal += held - prev;
    const now = Date.now();
    if (!rec) {
      rec = { held, big: false, since: 0, rate: null, lastHeld: held, lastAt: now };
      inflight.set(ws, rec);
    } else {
      // Smooth the recent throughput (bytes/sec) so the slowest big sender can be found at the ceiling.
      const dt = now - rec.lastAt;
      if (dt > 0) {
        const inst = ((held - rec.lastHeld) * 1000) / dt;
        rec.rate = rec.rate == null ? inst : rec.rate * 0.6 + inst * 0.4;
      }
      rec.lastHeld = held;
      rec.lastAt = now;
    }
    rec.held = held;
    if (held <= 0) { inflight.delete(ws); return; }
    // A message at or past EVICT_FLOOR is one the ceiling may drop; a smaller one never is.
    if (held >= evictFloor && !rec.big) rec.since = now;
    rec.big = held >= evictFloor;
    // Over the ceiling: drop the candidate making the least progress (lowest recent bytes/sec; a sender
    // idle beyond the window counts as zero), the larger one first when progress is equal, until under
    // it. Never a message below EVICT_FLOOR. forgetInflight runs synchronously so the loop makes
    // progress (cut only terminates; its "close" would forget the socket later, by which point the loop
    // is stuck re-picking it).
    while (inflightTotal > inflightMax) {
      const at = Date.now();
      let victim = null;
      let worst = Infinity;
      let worstHeld = -1;
      let worstSince = Infinity;
      for (const [sock, r] of inflight) {
        if (!r.big) continue;
        const stalled = at - (r.lastAt || r.since) > progressWindowMs;
        const score = stalled ? 0 : (r.rate == null ? Infinity : r.rate);
        if (score < worst
          || (score === worst && r.held > worstHeld)
          || (score === worst && r.held === worstHeld && r.since < worstSince)) {
          worst = score; worstHeld = r.held; worstSince = r.since; victim = sock;
        }
      }
      if (!victim) break;
      forgetInflight(victim);
      cut(victim, "inflight_ceiling");
    }
  };
  const forgetInflight = (ws) => {
    const rec = inflight.get(ws);
    if (!rec) return;
    if (rec.held) inflightTotal -= rec.held;
    inflight.delete(ws);
  };

  /** How many sockets are open but have not yet finished signing in. */
  let pendingCount = 0;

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

  /** room name -> the time it last became empty (absent while it has a connection). */
  const emptySince = new Map();

  // A joining connection clears its room's empty mark at once, not only at the next sweep: a room that
  // someone joins and leaves between two sweeps would otherwise keep an older empty time and could be
  // reclaimed before its grace is really up (the short visit is treated as empty-from-leave instead).
  wss.on("connection", (ws, request, ctx) => {
    if (ctx && ctx.docName) emptySince.delete(ctx.docName);
    setupWSConnection(ws, request, ctx);
  });

  server.on("upgrade", (request, socket, head) => {
    // An upgrade with more header lines than the limit, or without its Upgrade line, is refused here.
    if ((request.rawHeaders ? request.rawHeaders.length / 2 : 0) > MAX_HEADERS || !request.headers.upgrade) {
      refusalLog.refused({ reason: "too_many_headers", code: 431, mode: "none" });
      try { socket.write("HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n"); } catch (e) {}
      try { socket.destroy(); } catch (e) {}
      return;
    }
    // Only so many sockets may be waiting to sign in at once; past that, refuse the newcomer.
    if (pendingCount >= maxPending) {
      refusalLog.refused({ reason: "too_many_pending", code: 503, mode: "none" });
      try { socket.write("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n"); } catch (e) {}
      try { socket.destroy(); } catch (e) {}
      return;
    }
    pendingCount++;
    let settled = false;
    let authTimer = null;
    const settle = () => {
      if (settled) return;
      settled = true;
      pendingCount--;
      if (authTimer) clearTimeout(authTimer);
    };
    // The one place every way out passes: the raw socket closing. The waiting place is given back here as
    // well (once, via `settled`): when the socket is gone it is not waiting to sign in.
    socket.once("close", settle);
    socket.once("error", settle);
    if (socket.destroyed) { settle(); return; }
    wss.handleUpgrade(request, socket, head, async (ws) => {
      // A socket that opens and never finishes signing in is cut, so quiet sockets cannot pile up.
      authTimer = setTimeout(() => { if (!settled) { settle(); cut(ws, "auth_timeout"); } }, authTimeoutMs);
      if (authTimer.unref) authTimer.unref();
      // A message ws cannot accept (over the cap, or malformed) closes the socket it came on.
      let failed = false;
      ws.on("error", (err) => {
        if (failed) return;
        failed = true;
        settle();
        refusalLog.refused({ reason: oversized(err) ? "frame_too_large" : "ws_error", code: 1009, mode: "none" });
        try { ws.terminate(); } catch (e) {}
      });
      ws.on("close", () => { settle(); forgetInflight(ws); pendingAwareness = null; });
      // On every chunk: cut a socket splitting one message into too many parts, then update how much
      // of an unfinished message it holds so the relay-wide total stays bounded.
      let partsMax = partsUnauth;
      const onData = () => {
        const frags = ws._receiver && ws._receiver._fragments ? ws._receiver._fragments.length : 0;
        if (frags > partsMax) { cut(ws, "too_many_parts"); return; }
        sampleInflight(ws);
      };
      if (ws._socket) ws._socket.on("data", onData);
      ws.on("message", () => sampleInflight(ws));
      const pending = [];
      let pendingBytes = 0; // accounted bytes held: sum of (payload + overhead) over `pending` AND the kept frame
      let pendingKeptBytes = 0; // the kept presence frame's share of pendingBytes, so replacing it swaps cleanly
      let overflowed = false;
      // The newest awareness (presence) frame this socket has sent while its sign-in runs, kept apart
      // from `pending`. Awareness is last-writer-wins -- only the latest cursor/selection matters -- and
      // a moving pointer sends ~25 of these a second (the engine throttles to one per 40 ms). Counting
      // them toward the MESSAGE limit would refuse an honest person who just moves the mouse during a
      // slow key check -- exactly a release restart, when everyone reconnects at once. So keep only the
      // newest and don't count it toward the 600; its BYTES still count (so the 256 KB stays the real
      // bound and an oversized presence frame still refuses). Replay that one once auth lands.
      let pendingAwareness = null;
      const overflow = () => {
        overflowed = true;
        pending.length = 0;
        pendingAwareness = null;
        pendingBytes = 0;
        pendingKeptBytes = 0;
        settle();
        refusalLog.refused({ reason: "auth_pending_overflow", code: 1008, mode: "none" });
        try {
          ws.close(1008, "auth_pending_overflow");
        } catch (e) {
          ws.terminate();
        }
        // Don't wait ws's 30 s for the peer's close: a refused socket keeps buffering what it is sent.
        setTimeout(() => { try { ws.terminate(); } catch (e) {} }, closeWaitMs).unref();
      };
      const buffer = (m) => {
        if (overflowed) return;
        const len = m && m.length ? m.length : m && m.byteLength ? m.byteLength : 0;
        // First byte is the y-websocket message type (0 = sync, 1 = awareness); for those it is a single
        // varint byte. An awareness frame replaces the kept one (its bytes swap in) and is not counted
        // toward the message limit; oversizing it past the byte cap still refuses the socket.
        if (len > 0 && m[0] === MESSAGE_AWARENESS) {
          const kept = len + PENDING_MSG_OVERHEAD;
          if (pendingBytes - pendingKeptBytes + kept > PENDING_MAX_BYTES) { overflow(); return; }
          pendingBytes = pendingBytes - pendingKeptBytes + kept;
          pendingKeptBytes = kept;
          pendingAwareness = own(m); // exact-size copy of the held frame, not a view onto the socket chunk
          return;
        }
        pendingBytes += len + PENDING_MSG_OVERHEAD;
        if (pending.length >= maxMessages || pendingBytes > PENDING_MAX_BYTES) { overflow(); return; }
        pending.push(own(m)); // exact-size copy of the held frame, not a view onto the socket chunk
      };
      ws.on("message", buffer);
      try {
        const auth = await isAuthenticated(request, { lookup: opts.lookup });
        settle();
        ws.removeListener("message", buffer);
        if (overflowed || failed || ws.readyState !== WebSocket.OPEN) return;
        // The connection has proven who it is, so its messages may now be as large as a big slate's
        // first sync, and split into the many parts a browser may use. Before this, both were low.
        if (ws._receiver && ws._receiver._maxPayload < AUTHED_MAX_BYTES) ws._receiver._maxPayload = AUTHED_MAX_BYTES;
        partsMax = partsAuthed;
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
              setTimeout(() => { try { ws.terminate(); } catch (e) {} }, closeWaitMs).unref();
            },
            setRole: (to) => setConnRole(ws, to),
          });
          ws.on("close", () => access.release(seat));
        }
        wss.emit("connection", ws, request, { docName: auth.claims ? roomKey(auth.claims.env, auth.room) : auth.room, role });
        for (const m of pending) ws.emit("message", m);
        // Deliver the one kept awareness frame (newest cursor/selection) so presence is not lost.
        if (pendingAwareness) ws.emit("message", pendingAwareness);
      } catch (err) {
        settle();
        ws.removeListener("message", buffer);
        pendingAwareness = null; // sign-in failed: drop the kept presence frame, never replay it
        if (overflowed || failed) return;
        const code = (err && err.closeCode) || 4401;
        const reason = (err && err.reason) || "unauthorized";
        refusalLog.refused({ reason, code, mode: err && err.mode });
        try {
          ws.close(code, reason);
        } catch (e) {
          ws.terminate();
        }
        // Don't wait ws's 30 s for the peer's close: a refused socket keeps buffering what it is sent.
        setTimeout(() => { try { ws.terminate(); } catch (e) {} }, closeWaitMs).unref();
      }
    });
  });

  // --- Idle-room reclaim under memory pressure (see ROOM_EMPTY_GRACE_MS above). ---
  const roomEmptyGraceMs = opts.roomEmptyGraceMs || ROOM_EMPTY_GRACE_MS;
  const roomHighGraceMs = opts.roomHighGraceMs || ROOM_HIGH_GRACE_MS;
  const memHighFrac = opts.memHighFrac || MEM_HIGH_FRAC;
  const memLowFrac = opts.memLowFrac || MEM_LOW_FRAC;
  const memVeryHighFrac = opts.memVeryHighFrac || MEM_VERY_HIGH_FRAC;
  const memVeryHighLowFrac = opts.memVeryHighLowFrac || MEM_VERY_HIGH_LOW_FRAC;
  // Injectable for tests, so pressure can be simulated without allocating hundreds of MB.
  const heapUsed = opts.heapUsed || (() => v8.getHeapStatistics().used_heap_size);
  const heapLimit = opts.heapLimitBytes || v8.getHeapStatistics().heap_size_limit;
  /** A doc's rough resident size, for deciding how many rooms to free; encoded state is a fair proxy. */
  const roomSize = (doc) => {
    try { return Y.encodeStateAsUpdate(doc).byteLength; } catch (e) { return 0; }
  };
  /**
   * One pressure check. Marks when rooms went empty; if the heap is above the high mark, drops rooms
   * empty at least the grace, longest-empty first, until the estimate is back under the low mark. A
   * synchronous pass, so a join (which runs on its own tick and re-creates the room through getYDoc)
   * can never interleave with a drop. Returns how many it dropped.
   */
  const sweepIdleRooms = () => {
    const nowT = Date.now();
    for (const [name, doc] of docs) {
      if (doc.conns && doc.conns.size > 0) emptySince.delete(name);
      else if (!emptySince.has(name)) emptySince.set(name, nowT);
    }
    for (const name of emptySince.keys()) if (!docs.has(name)) emptySince.delete(name);
    const used = heapUsed();
    if (used <= memHighFrac * heapLimit) return 0;
    // Very high: a shorter grace and a lower target, so a fast burst is caught before the heap runs out.
    const veryHigh = used >= memVeryHighFrac * heapLimit;
    const graceMs = veryHigh ? roomHighGraceMs : roomEmptyGraceMs;
    let need = used - (veryHigh ? memVeryHighLowFrac : memLowFrac) * heapLimit;
    const eligible = [];
    for (const [name, since] of emptySince) {
      if (nowT - since < graceMs) continue;
      const doc = docs.get(name);
      if (!doc || (doc.conns && doc.conns.size > 0)) continue;
      eligible.push({ name, since });
    }
    eligible.sort((a, b) => a.since - b.since); // longest-empty (smallest since) first
    let dropped = 0;
    for (const { name } of eligible) {
      if (need <= 0) break;
      const doc = docs.get(name);
      if (!doc || (doc.conns && doc.conns.size > 0)) continue; // never one that just got a connection
      need -= roomSize(doc);
      docs.delete(name);
      emptySince.delete(name);
      try { doc.destroy(); } catch (e) {}
      dropped++;
    }
    if (dropped > 0) console.info("relay rooms: dropped " + dropped + " idle room(s) under memory pressure");
    return dropped;
  };
  const roomTimer = setInterval(sweepIdleRooms, opts.roomSweepMs || ROOM_SWEEP_MS);
  if (roomTimer.unref) roomTimer.unref();

  return {
    server,
    wss,
    access,
    refusalLog,
    /** Bytes of unfinished messages held across all sockets right now (0 when the relay is idle). */
    inflightBytes: () => inflightTotal,
    /** Sockets open but not yet signed in right now. */
    pendingCount: () => pendingCount,
    /** Raw TCP sockets the server holds right now (a refused one is terminated, not left to linger). */
    socketCount: () => sockets.size,
    /** Run one idle-room pressure check now (the interval runs it on its own); returns how many dropped. */
    sweepIdleRooms,
    /** How many rooms are resident right now. */
    roomCount: () => docs.size,
    /** @param {number} port @param {string} host */
    listen: (port, host) =>
      new Promise((resolve) => server.listen(port, host, () => resolve(server.address()))),
    close: () =>
      new Promise((resolve) => {
        clearInterval(roomTimer);
        wss.close();
        refusalLog.close();
        access.close();
        server.close(() => resolve());
        sockets.forEach((s) => s.destroy());
      }),
  };
};

module.exports = { createRelay, own };
