const { createHmac, hkdfSync, randomBytes, timingSafeEqual } = require("crypto");

/**
 * Room token v2.
 *
 *   relayKey = HKDF-SHA256(ikm = utf8(org secretKey), salt = "slatebox-relay",
 *                          info = "room-token-v1", length = 32)
 *   payload  = base64url(JSON {v:2, pk, room, role: "read"|"write", exp, n, s?, e?, i?})
 *   token    = payload + "." + base64url(HMAC-SHA256(relayKey, payload))
 *
 * `exp` is unix seconds. The HMAC covers the exact base64url payload string
 * (ASCII bytes), so verifiers never re-serialise JSON. `s` (unix seconds, optional) is the
 * token's short limit, which counts while the app is there to renew it (./accessControl.js);
 * `n` names the token in the app's access control messages. `e` (optional) is the environment the app runs in:
 * each has rooms of its own (roomKey), so one relay can serve several. `i` (optional) is
 * when it was issued.
 */

const TOKEN_VERSION = 2;
const HKDF_SALT = "slatebox-relay";
const HKDF_INFO = "room-token-v1";
const CLOCK_SKEW_SECONDS = 60;
const DEFAULT_TTL_SECONDS = 15 * 60;
const ROLES = new Set(["read", "write"]);

const ENV_MARK = "\0";
/** The main environments: their rooms go by the slate's id alone, as rooms with no environment named do. */
const MAIN_ENVIRONMENTS = new Set(["", "prod", "selfhost"]);

/** The environment a token or message names: "" for the main one, null when it is not a name. */
const environmentOf = (e) => {
  if (e === undefined || e === null) return "";
  if (typeof e !== "string" || !/^[a-z0-9-]{1,32}$/i.test(e)) return null;
  return MAIN_ENVIRONMENTS.has(e) ? "" : e;
};

/** The name the relay keeps a room under. @param {string} env environmentOf's answer @param {string} room */
const roomKey = (env, room) => (env ? env + ENV_MARK + room : room);

class RoomTokenError extends Error {
  /**
   * @param {string} reason short machine-readable reason (never contains secrets)
   * @param {number} closeCode websocket close code to send the client
   */
  constructor(reason, closeCode = 4401) {
    super(reason);
    this.reason = reason;
    this.closeCode = closeCode;
  }
}

/** @param {string} secretKey */
const deriveRelayKey = (secretKey) =>
  Buffer.from(
    hkdfSync("sha256", Buffer.from(String(secretKey), "utf8"), HKDF_SALT, HKDF_INFO, 32)
  );

/** @param {Buffer|string} buf */
const b64url = (buf) => Buffer.from(buf).toString("base64url");

/**
 * @param {Buffer} relayKey
 * @param {string} payloadB64
 */
const sign = (relayKey, payloadB64) =>
  createHmac("sha256", relayKey).update(payloadB64, "ascii").digest();

/**
 * Mint a token. The relay never mints in production (the app does); this is
 * the reference implementation used by the tests.
 * @param {{publicKey: string, secretKey: string, room: string, role: "read"|"write", ttlSeconds?: number, exp?: number, soft?: number, nonce?: string, env?: string, issued?: number}} args
 */
const signRoomToken = ({ publicKey, secretKey, room, role, ttlSeconds = DEFAULT_TTL_SECONDS, exp, soft, nonce, env, issued }) => {
  const payload = {
    v: TOKEN_VERSION,
    pk: publicKey,
    room,
    role,
    exp: exp ?? Math.floor(Date.now() / 1000) + ttlSeconds,
    n: nonce ?? randomBytes(12).toString("base64url"),
    ...(Number.isFinite(soft) && { s: soft }),
    ...(env && { e: env }),
    ...(Number.isFinite(issued) && { i: issued }),
  };
  const payloadB64 = b64url(JSON.stringify(payload));
  return `${payloadB64}.${b64url(sign(deriveRelayKey(secretKey), payloadB64))}`;
};

/**
 * Parse the unverified payload so the caller can look up the org secret by pk.
 * @param {string} token
 * @return {{payloadB64: string, sigB64: string, payload: any}}
 */
const parseRoomToken = (token) => {
  if (typeof token !== "string" || token.length > 4096) {
    throw new RoomTokenError("token_malformed");
  }
  const parts = token.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new RoomTokenError("token_malformed");
  }
  let payload;
  try {
    payload = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
  } catch (e) {
    throw new RoomTokenError("token_malformed");
  }
  if (!payload || typeof payload !== "object" || payload.v !== TOKEN_VERSION) {
    throw new RoomTokenError("token_version");
  }
  if (typeof payload.pk !== "string" || !payload.pk) {
    throw new RoomTokenError("token_malformed");
  }
  return { payloadB64: parts[0], sigB64: parts[1], payload };
};

/**
 * Verify a token against the org secret and the room in the request URL.
 * @param {string} token
 * @param {{secretKey: string, room: string, now?: number}} opts now = unix ms
 * @return {{publicKey: string, room: string, role: "read"|"write", exp: number, nonce: string|null, soft: number|null, env: string, issued: number|null}}
 */
const verifyRoomToken = (token, { secretKey, room, now = Date.now() }) => {
  const { payloadB64, sigB64, payload } = parseRoomToken(token);
  // Compare the canonical base64url strings so a non-canonical encoding of
  // the same bytes is refused too.
  const expected = Buffer.from(b64url(sign(deriveRelayKey(secretKey), payloadB64)), "ascii");
  const given = Buffer.from(sigB64, "ascii");
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) {
    throw new RoomTokenError("token_signature");
  }
  if (!ROLES.has(payload.role)) throw new RoomTokenError("token_role");
  if (typeof payload.room !== "string" || !payload.room) {
    throw new RoomTokenError("token_malformed");
  }
  if (!Number.isFinite(payload.exp)) throw new RoomTokenError("token_malformed");
  if (payload.exp + CLOCK_SKEW_SECONDS < Math.floor(now / 1000)) {
    throw new RoomTokenError("token_expired");
  }
  if (payload.room !== room) throw new RoomTokenError("token_room", 4403);
  const env = environmentOf(payload.e);
  if (env === null || payload.room.includes(ENV_MARK)) throw new RoomTokenError("token_malformed");
  return { publicKey: payload.pk, room: payload.room, role: payload.role, exp: payload.exp,
    nonce: typeof payload.n === "string" ? payload.n : null,
    soft: Number.isFinite(payload.s) ? payload.s : null,
    env,
    issued: Number.isFinite(payload.i) ? payload.i : null };
};

module.exports = {
  TOKEN_VERSION,
  HKDF_SALT,
  HKDF_INFO,
  CLOCK_SKEW_SECONDS,
  DEFAULT_TTL_SECONDS,
  RoomTokenError,
  environmentOf,
  roomKey,
  deriveRelayKey,
  signRoomToken,
  parseRoomToken,
  verifyRoomToken,
};
