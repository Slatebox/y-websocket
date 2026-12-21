const { createHmac, hkdfSync, randomBytes, timingSafeEqual } = require("crypto");
const { CLOCK_SKEW_SECONDS, environmentOf } = require("./roomToken");

/**
 * Access control messages: how the app tells the relay about the passes (room tokens) it issued.
 *
 *   controlKey = HKDF-SHA256(ikm = utf8(org secretKey), salt = "slatebox-relay",
 *                            info = "access-control-v1", length = 32)
 *   payload    = base64url(JSON {v:1, p:"access", pk, iat, exp, n, e?, ends?, renews?})
 *   message    = payload + "." + base64url(HMAC-SHA256(controlKey, payload))
 *
 * The key comes from the same secret as the room token's, under its own purpose: a room token is
 * never a control message, nor the other way round. `iat` and `exp` are unix seconds; a message
 * lives at most MAX_MESSAGE_SECONDS.
 *
 *   ends:   [{ n, room, role: "none"|"read", until }]
 *           the pass with nonce n gives this role from now on ("none": its connection closes).
 *           Kept until `until`, for connections that open with it later.
 *   renews: [{ n, room, to, role, s, exp }]
 *           the connection that opened with pass n carries on with pass `to`, up to its times.
 *
 * Every entry states an end result for one pass, so a message received twice changes nothing. A
 * renewal never raises a role and never brings back a pass that has ended.
 *
 * Any valid message also says the app is there (heard()), and so does a pass it issued a moment ago.
 * A pass's short limit `s` counts while the app is there, and from this relay's start until it has
 * been heard at all; once it falls silent, with no app to renew them, open connections stay up to
 * `exp`. A new connection always needs a pass within its short limit.
 */

const CONTROL_VERSION = 1;
const CONTROL_PURPOSE = "access";
const CONTROL_INFO = "access-control-v1";
const MAX_MESSAGE_SECONDS = 60;
const MESSAGE_SKEW_SECONDS = 30;
const MAX_MESSAGE_BYTES = 256 * 1024;
/** A pass ends this long after its short limit (clocks differ a little). */
const SOFT_SKEW_SECONDS = 10;
/** No message for this long: the app is taken to be away. */
const APP_AWAY_MS = parseInt(process.env.RELAY_APP_AWAY_MS) || 30 * 1000;
/** Once it is back, connections have this long to renew. */
const APP_BACK_GRACE_MS = parseInt(process.env.RELAY_APP_BACK_GRACE_MS) || 90 * 1000;
/** A pass this new says its app is there, for this long (a page renews every minute). */
const FRESH_PASS_SECONDS = 60;
const FRESH_PASS_MS = 75 * 1000;
const MAX_ENDED = 200000;

const deriveControlKey = (secretKey) =>
  Buffer.from(hkdfSync("sha256", Buffer.from(String(secretKey), "utf8"), "slatebox-relay", CONTROL_INFO, 32));

const sign = (key, payload) => createHmac("sha256", key).update(payload, "ascii").digest("base64url");

/** The reference signer (the app signs in production; the tests sign with this). */
const signControlMessage = ({ publicKey, secretKey, now = Date.now(), ttlSeconds = 30, ...entries }) => {
  const iat = Math.floor(now / 1000);
  const payload = Buffer.from(
    JSON.stringify({ v: CONTROL_VERSION, p: CONTROL_PURPOSE, pk: publicKey, iat, exp: iat + ttlSeconds, n: randomBytes(12).toString("base64url"), ...entries })
  ).toString("base64url");
  return `${payload}.${sign(deriveControlKey(secretKey), payload)}`;
};

class ControlError extends Error {
  constructor(reason) {
    super(reason);
    this.reason = reason;
  }
}

/** The public key a message names, unverified, or null. */
const controlIssuer = (message) => {
  try {
    const { pk } = JSON.parse(Buffer.from(String(message).split(".")[0], "base64url").toString("utf8"));
    return typeof pk === "string" && pk ? pk : null;
  } catch (e) {
    return null;
  }
};

const verifyControlMessage = (message, { secretKey, now = Date.now() }) => {
  const parts = typeof message === "string" ? message.split(".") : [];
  if (parts.length !== 2 || !parts[0] || !parts[1]) throw new ControlError("control_malformed");
  const expected = Buffer.from(sign(deriveControlKey(secretKey), parts[0]), "ascii");
  const given = Buffer.from(parts[1], "ascii");
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) throw new ControlError("control_signature");
  let payload;
  try {
    payload = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
  } catch (e) {
    throw new ControlError("control_malformed");
  }
  if (!payload || payload.v !== CONTROL_VERSION || payload.p !== CONTROL_PURPOSE) throw new ControlError("control_purpose");
  const at = now / 1000;
  if (!Number.isFinite(payload.iat) || !Number.isFinite(payload.exp)) throw new ControlError("control_malformed");
  if (payload.exp - payload.iat > MAX_MESSAGE_SECONDS || payload.iat > at + MESSAGE_SKEW_SECONDS) throw new ControlError("control_time");
  if (payload.exp + MESSAGE_SKEW_SECONDS < at) throw new ControlError("control_expired");
  const env = environmentOf(payload.e);
  if (env === null) throw new ControlError("control_malformed");
  return { ...payload, env };
};

const isId = (value) => typeof value === "string" && value.length > 0 && value.length <= 256;
const list = (value) => (Array.isArray(value) ? value : []);

/**
 * The connections the relay holds, by the passes they carry.
 * @param {{ now?: () => number, awayMs?: number, graceMs?: number, passMs?: number }} [opts]
 */
const createAccessControl = ({ now = Date.now, awayMs = APP_AWAY_MS, graceMs = APP_BACK_GRACE_MS, passMs = FRESH_PASS_MS } = {}) => {
  const startedAt = now();
  /** pass nonce -> the connections that carry it @type {Map<string, Set<any>>} */
  const byPass = new Map();
  /** pass nonce -> { env, room, role, until (ms) } @type {Map<string, {env: string, room: string, role: string, until: number}>} */
  const ended = new Map();
  /** public key and environment -> { until, back } (ms): taken to be there until, and since when */
  const apps = new Map();

  const sweep = () => {
    const at = now();
    for (const [n, entry] of ended) if (entry.until <= at) ended.delete(n);
  };
  const sweeper = setInterval(sweep, 60 * 1000);
  if (sweeper.unref) sweeper.unref();

  const appOf = (publicKey, env) => JSON.stringify([publicKey, env]);
  const heard = (publicKey, env = "", forMs = awayMs) => {
    const at = now();
    const key = appOf(publicKey, env);
    const app = apps.get(key);
    if (!app) apps.set(key, { until: at + forMs, back: at });
    else {
      if (at > app.until) app.back = at;
      app.until = Math.max(app.until, at + forMs);
    }
  };

  /** A pass was shown: one its app issued a moment ago says the app is there. */
  const shown = ({ publicKey, env, issued }) => {
    if (Number.isFinite(issued) && Math.abs(now() / 1000 - issued) <= FRESH_PASS_SECONDS) heard(publicKey, env, passMs);
  };

  /** From when a pass's short limit counts again (ms), or null while the app is away. */
  const countsFrom = ({ publicKey, env }) => {
    const app = apps.get(appOf(publicKey, env));
    if (!app) return startedAt + graceMs;
    return now() <= app.until ? app.back + graceMs : null;
  };

  /** Whether a pass is past its short limit, with an app there to have renewed it. */
  const lapsed = ({ publicKey, env, soft }) => {
    if (!Number.isFinite(soft)) return false;
    const from = countsFrom({ publicKey, env });
    return from !== null && now() >= from && now() >= (soft + SOFT_SKEW_SECONDS) * 1000;
  };

  /** Whether a pass is past its short limit, for a connection that opens now. */
  const tooOldToOpen = ({ soft }) => Number.isFinite(soft) && now() >= (soft + SOFT_SKEW_SECONDS) * 1000;

  const arm = (seat) => {
    clearTimeout(seat.timer);
    if (seat.closed) return;
    const at = now();
    const hard = Number.isFinite(seat.exp) ? (seat.exp + CLOCK_SKEW_SECONDS) * 1000 : Infinity;
    if (at >= hard || lapsed(seat)) {
      seat.close(4401, "token_expired");
      return;
    }
    let next = hard;
    if (Number.isFinite(seat.soft)) {
      const from = countsFrom(seat);
      const soft = from === null ? at + awayMs : Math.max((seat.soft + SOFT_SKEW_SECONDS) * 1000, from);
      next = Math.min(next, soft);
    }
    if (next === Infinity) return;
    // (never a tight loop when clocks and timers disagree by a millisecond)
    seat.timer = setTimeout(() => arm(seat), Math.max(5, Math.min(next - at, 2 ** 31 - 1)));
  };

  /** The role a pass still gives: "write", "read" or "none". */
  const keyOf = (n, env) => (env ? JSON.stringify([env, n]) : n);
  const roleOf = (n, role, env = "") => {
    const entry = ended.get(keyOf(n, env));
    if (!entry || entry.until <= now()) return role;
    return entry.role === "read" ? "read" : "none";
  };

  /**
   * Holds one connection. claims: verifyRoomToken's answer. Returns the seat; release() it on close.
   * @param {{ claims: any, close: (code: number, reason: string) => void, setRole: (role: "read"|"write") => void }} args
   */
  const hold = ({ claims, close, setRole }) => {
    const seat = {
      env: claims.env || "", room: claims.room, role: claims.role, publicKey: claims.publicKey, soft: claims.soft, exp: claims.exp,
      passes: new Set(), timer: null, closed: false, close, setRole,
    };
    if (claims.nonce) {
      seat.passes.add(claims.nonce);
      if (!byPass.has(claims.nonce)) byPass.set(claims.nonce, new Set());
      byPass.get(claims.nonce).add(seat);
    }
    arm(seat);
    return seat;
  };

  const release = (seat) => {
    seat.closed = true;
    clearTimeout(seat.timer);
    for (const n of seat.passes) {
      const seats = byPass.get(n);
      if (!seats) continue;
      seats.delete(seat);
      if (!seats.size) byPass.delete(n);
    }
  };

  // An environment's messages are about its own tokens and connections only.
  const end = ({ n, room, role, until }, env) => {
    if (!isId(n) || !isId(room) || (role !== "none" && role !== "read") || !Number.isFinite(until)) return 0;
    const had = ended.get(keyOf(n, env));
    // "none" is never softened to "read" by a message that arrives late
    const to = had && had.role === "none" ? "none" : role;
    if (until * 1000 > now() && (had || ended.size < MAX_ENDED)) {
      ended.set(keyOf(n, env), { env, room, role: to, until: Math.max(until * 1000, had ? had.until : 0) });
    }
    let count = 0;
    for (const seat of [...(byPass.get(n) || [])]) {
      if (seat.room !== room || seat.env !== env) continue;
      count += 1;
      if (to === "none") seat.close(4403, "access_ended");
      else if (seat.role !== "read") {
        seat.role = "read";
        seat.setRole("read");
      }
    }
    return count;
  };

  const renew = ({ n, room, to, role, s, exp }, env) => {
    if (!isId(n) || !isId(to) || !isId(room) || !Number.isFinite(exp)) return 0;
    if (roleOf(n, "write", env) !== "write" || roleOf(to, "write", env) !== "write") return 0;
    let count = 0;
    for (const seat of byPass.get(n) || []) {
      // another role needs a new connection, which the page opens itself
      if (seat.room !== room || seat.env !== env || seat.role !== role || seat.closed) continue;
      count += 1;
      // only the newest passes matter: older ones have lapsed
      seat.passes.add(to);
      if (!byPass.has(to)) byPass.set(to, new Set());
      byPass.get(to).add(seat);
      seat.exp = Math.max(Number.isFinite(seat.exp) ? seat.exp : 0, exp);
      if (Number.isFinite(s)) seat.soft = Math.max(Number.isFinite(seat.soft) ? seat.soft : 0, s);
      while (seat.passes.size > 8) {
        const oldest = seat.passes.values().next().value;
        seat.passes.delete(oldest);
        const seats = byPass.get(oldest);
        if (seats) {
          seats.delete(seat);
          if (!seats.size) byPass.delete(oldest);
        }
      }
      arm(seat);
    }
    return count;
  };

  /** Takes a verified message. Ends first, so a renewal beside them never outruns one. */
  const take = (payload) => {
    const { env = "" } = payload;
    heard(payload.pk, env);
    const endedNow = list(payload.ends).reduce((sum, entry) => sum + (entry ? end(entry, env) : 0), 0);
    const renewed = list(payload.renews).reduce((sum, entry) => sum + (entry ? renew(entry, env) : 0), 0);
    return { ended: endedNow, renewed };
  };

  return {
    hold, release, take, roleOf, shown, renew, tooOldToOpen, heard, sweep, ended,
    close: () => clearInterval(sweeper),
  };
};

module.exports = {
  CONTROL_INFO, MAX_MESSAGE_BYTES, SOFT_SKEW_SECONDS, ControlError,
  createAccessControl, controlIssuer, deriveControlKey, signControlMessage, verifyControlMessage,
};
