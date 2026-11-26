const url = require("url");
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
 * legacy (`?bearer=&timestamp=`): org-wide HMAC with no room, role or expiry.
 *   Accepted only while RELAY_ALLOW_LEGACY !== "false"; always role "write".
 *
 * Resolves to { mode, role, room } or throws a RoomTokenError whose
 * closeCode (4401 unauthenticated / 4403 forbidden) the server closes with.
 */

const counts = { v2: 0, legacy: 0, legacyRefused: 0, refused: 0 };

const legacyAllowed = () => process.env.RELAY_ALLOW_LEGACY !== "false";

/** @param {string} publicKey */
const internalOrg = (publicKey) => {
  let keys = [];
  try {
    keys = JSON.parse(process.env.API_KEYS || "[]");
  } catch (e) {
    keys = [];
  }
  return Array.isArray(keys)
    ? keys.find((i) => i && i.publicKey === publicKey && i.name === "slatebox")
    : undefined;
};

/**
 * Find the org secret for a public key: the API_KEYS env (slatebox org)
 * first, else the Mongo organizations collection (secret stored encrypted).
 * @param {string} publicKey
 */
const lookupOrg = async (publicKey) => {
  const internal = internalOrg(publicKey);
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

/** @param {any} v */
const firstString = (v) => (Array.isArray(v) ? v[0] : v);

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
 * @return {Promise<{mode: "v2"|"legacy", role: "read"|"write", room: string}>}
 */
const isAuthenticated = async (request, { lookup = lookupOrg } = {}) => {
  const params = url.parse(request.url, true).query;
  const room = roomFromUrl(request.url);
  let token = firstString(params.token);

  try {
    if (typeof token === "string" && token.length > 0) {
      // Old clients appended "/room" after the query; base64url has no "/".
      token = token.split("/")[0];
      const { payload } = parseRoomToken(token);
      const { secretKey, rotate } = await lookup(payload.pk);
      const claims = verifyRoomToken(token, { secretKey, room });
      if (rotate) await rotate();
      counts.v2 += 1;
      return { mode: "v2", role: claims.role, room };
    }

    const bearer = firstString(params.bearer);
    const rawTimestamp = firstString(params.timestamp);
    if (typeof bearer !== "string" || !bearer) {
      throw new RoomTokenError("missing_credentials");
    }
    if (!legacyAllowed()) {
      counts.legacyRefused += 1;
      console.warn(
        `relay auth: legacy bearer refused (RELAY_ALLOW_LEGACY=false) legacyRefused=${counts.legacyRefused}`
      );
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
    return { mode: "legacy", role: "write", room };
  } catch (err) {
    counts.refused += 1;
    if (err instanceof RoomTokenError) throw err;
    // Infrastructure failure (Mongo etc.): do not leak details to the client.
    console.error("relay auth: lookup failed", err && err.message);
    throw new RoomTokenError("auth_unavailable", 1011);
  }
};

module.exports = isAuthenticated;
module.exports.isAuthenticated = isAuthenticated;
module.exports.lookupOrg = lookupOrg;
module.exports.roomFromUrl = roomFromUrl;
module.exports.counts = counts;
