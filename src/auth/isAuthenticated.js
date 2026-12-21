const { timingSafeEqual } = require("crypto");
const createHmacAuthToken = require("./createHmacAuthToken");
const { getMongoClient } = require("./getMongoClient");
const decrypt = require("./decrypt");
const encrypt = require("./encrypt");
const { RoomTokenError, parseRoomToken, verifyRoomToken } = require("./roomToken");

/**
 * Connection auth for the relay.
 *
 * v2 (room token, `?token=`): bound to one room, a role (read|write) and an
 *   expiry. See ./roomToken.js for the format.
 *   Accepted only from an allowed issuer: the API_KEYS entries named "slatebox", plus
 *   any public key listed in RELAY_TOKEN_ISSUERS (comma-separated). A token signed by
 *   any other organization's key is refused (token_issuer) before any lookup: nothing
 *   ties an organization to a room, so only Slatebox itself may issue room tokens.
 * legacy (`?bearer=&timestamp=`): org-wide HMAC with no room, role or expiry.
 *   Off unless RELAY_ALLOW_LEGACY === "true" (an explicit rollout override); always
 *   role "write".
 *
 * Resolves to { mode, role, room, exp, claims?, from? } (exp: unix seconds, null for legacy; claims: the
 * room token's, from: those of the token it carries on, verifyRoomToken) or throws a RoomTokenError whose
 * closeCode (4401 unauthenticated / 4403 forbidden) the server closes with.
 */

const counts = { v2: 0, legacy: 0, legacyRefused: 0, refused: 0 };

const legacyAllowed = () => process.env.RELAY_ALLOW_LEGACY === "true";

const apiKeys = () => {
  let keys = [];
  try {
    keys = JSON.parse(process.env.API_KEYS || "[]");
  } catch (e) {
    keys = [];
  }
  return Array.isArray(keys) ? keys.filter((i) => i && typeof i.publicKey === "string") : [];
};

/** @param {string} publicKey */
const internalOrg = (publicKey) =>
  apiKeys().find((i) => i.publicKey === publicKey && i.name === "slatebox");

/** Public keys listed in RELAY_TOKEN_ISSUERS (comma-separated). */
const listedIssuers = () =>
  String(process.env.RELAY_TOKEN_ISSUERS || "")
    .split(",")
    .map((k) => k.trim())
    .filter(Boolean);

/**
 * May this public key issue v2 room tokens? The slatebox entries in API_KEYS (more than
 * one while a key pair is being rotated) and RELAY_TOKEN_ISSUERS.
 * @param {string} publicKey
 */
const isTokenIssuer = (publicKey) => {
  if (typeof publicKey !== "string" || !publicKey) return false;
  return Boolean(internalOrg(publicKey)) || listedIssuers().includes(publicKey);
};

/**
 * Find the org secret for a public key: the API_KEYS env (slatebox org, or an
 * issuer listed in RELAY_TOKEN_ISSUERS) first, else the Mongo organizations collection (secret stored encrypted).
 * @param {string} publicKey
 */
const lookupOrg = async (publicKey) => {
  // An issuer listed in RELAY_TOKEN_ISSUERS may carry its secret in API_KEYS too.
  const internal =
    internalOrg(publicKey) ||
    (listedIssuers().includes(publicKey)
      ? apiKeys().find((i) => i.publicKey === publicKey)
      : undefined);
  if (internal) {
    return { secretKey: internal.secretKey, rotate: null };
  }
  if (!process.env.MONGO_URL) {
    throw new RoomTokenError("unknown_key");
  }
  const client = await getMongoClient();
  if (!client) throw new Error("Unable to connect to mongo");
  const orgs = client.db("slatebox").collection("organizations");
  const org = await orgs.findOne({ publicKey });
  if (!org) throw new RoomTokenError("unknown_key");
  const secretKey = await decrypt(
    org.secretKey.cipherText,
    org.secretKey.iv,
    process.env.API_GEN_KEY
  );
  // Existing behaviour: after a successful auth, re-encrypt the stored secret
  // under a fresh IV.
  const rotate = async () => {
    const enc = await encrypt(secretKey, process.env.API_GEN_KEY);
    await orgs.updateOne({ _id: org._id }, { $set: { secretKey: enc } });
  };
  return { secretKey, rotate };
};

/**
 * The room a connection targets: the URL path (y-websocket clients connect to
 * `${serverUrl}/${room}?params`), URL-decoded.
 * @param {string} reqUrl
 */
const roomFromUrl = (reqUrl) => {
  const path = String(reqUrl || "").slice(1).split("?")[0];
  try {
    return decodeURIComponent(path);
  } catch (e) {
    return path;
  }
};

/**
 * The query parameters of an upgrade request (WHATWG URL; the first value of a
 * repeated key).
 * @param {string} reqUrl
 * @return {URLSearchParams}
 */
const queryFromUrl = (reqUrl) => {
  try {
    return new URL(String(reqUrl || "/"), "http://relay.invalid").searchParams;
  } catch (e) {
    return new URLSearchParams();
  }
};

/**
 * @param {string} a
 * @param {string} b
 */
const safeEqual = (a, b) => {
  const ab = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return ab.length === bb.length && timingSafeEqual(ab, bb);
};

/**
 * @param {any} request http upgrade request
 * @param {{ lookup?: (publicKey: string) => Promise<{secretKey: string, rotate: null|(() => Promise<void>)}> }} [opts]
 * @return {Promise<{mode: "v2"|"legacy", role: "read"|"write", room: string, exp: number|null}>}
 */
const isAuthenticated = async (request, { lookup = lookupOrg } = {}) => {
  const params = queryFromUrl(request.url);
  const room = roomFromUrl(request.url);
  let token = params.get("token");
  const mode =
    typeof token === "string" && token.length > 0
      ? "v2"
      : params.get("bearer")
        ? "legacy"
        : "none";

  try {
    if (typeof token === "string" && token.length > 0) {
      // Old clients appended "/room" after the query; base64url has no "/".
      token = token.split("/")[0];
      const { payload } = parseRoomToken(token);
      // Only Slatebox issues room tokens: another organization's key is refused before
      // any lookup (and never reaches the Mongo organizations fallback).
      if (!isTokenIssuer(payload.pk)) throw new RoomTokenError("token_issuer");
      const { secretKey, rotate } = await lookup(payload.pk);
      const claims = verifyRoomToken(token, { secretKey, room });
      // `carry`: the pass whose connection goes on with this one (bin/relay.js), checked the same way
      const carry = params.get("carry");
      const from = carry ? verifyRoomToken(carry.split("/")[0], { secretKey, room }) : null;
      if (from && (from.publicKey !== claims.publicKey || from.env !== claims.env)) throw new RoomTokenError("token_issuer");
      if (rotate) await rotate();
      counts.v2 += 1;
      return { mode: "v2", role: claims.role, room, exp: claims.exp, claims, ...(from && { from }) };
    }

    const bearer = params.get("bearer");
    const rawTimestamp = params.get("timestamp");
    if (typeof bearer !== "string" || !bearer) {
      throw new RoomTokenError("missing_credentials");
    }
    if (!legacyAllowed()) {
      counts.legacyRefused += 1;
      throw new RoomTokenError("legacy_disabled");
    }
    const decoded = Buffer.from(bearer, "base64").toString().split(":");
    if (decoded.length !== 2) throw new RoomTokenError("bearer_malformed");
    const [publicKey, sentHash] = decoded;
    // Old clients appended "/room" after the query string.
    const timestamp = typeof rawTimestamp === "string" ? rawTimestamp.split("/")[0] : "";
    if (!timestamp) throw new RoomTokenError("timestamp_missing");

    const { secretKey, rotate } = await lookup(publicKey);
    const expected = createHmacAuthToken(publicKey, secretKey, timestamp).authToken;
    if (!safeEqual(sentHash, expected)) throw new RoomTokenError("bearer_signature");
    if (rotate) await rotate();
    counts.legacy += 1;
    console.log(
      `relay auth: legacy bearer accepted legacy=${counts.legacy} v2=${counts.v2} legacyRefused=${counts.legacyRefused}`
    );
    return { mode: "legacy", role: "write", room, exp: null };
  } catch (err) {
    counts.refused += 1;
    if (err instanceof RoomTokenError) {
      // The auth mode the client tried, for the refusal log (no credential material).
      err.mode = mode;
      throw err;
    }
    // Infrastructure failure (Mongo etc.): do not leak details to the client.
    console.error("relay auth: lookup failed", err && err.message);
    const unavailable = new RoomTokenError("auth_unavailable", 1011);
    unavailable.mode = mode;
    throw unavailable;
  }
};

module.exports = isAuthenticated;
module.exports.isAuthenticated = isAuthenticated;
module.exports.lookupOrg = lookupOrg;
module.exports.roomFromUrl = roomFromUrl;
module.exports.isTokenIssuer = isTokenIssuer;
module.exports.legacyAllowed = legacyAllowed;
module.exports.counts = counts;
