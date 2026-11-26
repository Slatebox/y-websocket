const { createHmac, hkdfSync, randomBytes, timingSafeEqual } = require("crypto");

/**
 * Room token v2.
 *
 *   relayKey = HKDF-SHA256(ikm = utf8(org secretKey), salt = "slatebox-relay",
 *                          info = "room-token-v1", length = 32)
 *   payload  = base64url(JSON {v:2, pk, room, role: "read"|"write", exp, n})
 *   token    = payload + "." + base64url(HMAC-SHA256(relayKey, payload))
 *
 * `exp` is unix seconds. The HMAC covers the exact base64url payload string
 * (ASCII bytes), so verifiers never re-serialise JSON.
 */

const TOKEN_VERSION = 2;
const HKDF_SALT = "slatebox-relay";
const HKDF_INFO = "room-token-v1";
const CLOCK_SKEW_SECONDS = 60;
const DEFAULT_TTL_SECONDS = 15 * 60;
const ROLES = new Set(["read", "write"]);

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
 * @param {{publicKey: string, secretKey: string, room: string, role: "read"|"write", ttlSeconds?: number, exp?: number, nonce?: string}} args
 */
const signRoomToken = ({ publicKey, secretKey, room, role, ttlSeconds = DEFAULT_TTL_SECONDS, exp, nonce }) => {
  const payload = {
    v: TOKEN_VERSION,
    pk: publicKey,
    room,
    role,
    exp: exp ?? Math.floor(Date.now() / 1000) + ttlSeconds,
    n: nonce ?? randomBytes(12).toString("base64url"),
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
 * @return {{publicKey: string, room: string, role: "read"|"write", exp: number}}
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
  return { publicKey: payload.pk, room: payload.room, role: payload.role, exp: payload.exp };
};

module.exports = {
  TOKEN_VERSION,
  HKDF_SALT,
  HKDF_INFO,
  CLOCK_SKEW_SECONDS,
  DEFAULT_TTL_SECONDS,
  RoomTokenError,
  deriveRelayKey,
  signRoomToken,
  parseRoomToken,
  verifyRoomToken,
};
