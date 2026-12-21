const Y = require("yjs");
const syncProtocol = require("y-protocols/dist/sync.cjs");
const awarenessProtocol = require("y-protocols/dist/awareness.cjs");
const authProtocol = require("y-protocols/dist/auth.cjs");

const encoding = require("lib0/dist/encoding.cjs");
const decoding = require("lib0/dist/decoding.cjs");
const map = require("lib0/dist/map.cjs");

const debounce = require("lodash.debounce");

const callbackHandler = require("./callback.js").callbackHandler;
const isCallbackSet = require("./callback.js").isCallbackSet;

const CALLBACK_DEBOUNCE_WAIT =
  parseInt(process.env.CALLBACK_DEBOUNCE_WAIT) || 2000;
const CALLBACK_DEBOUNCE_MAXWAIT =
  parseInt(process.env.CALLBACK_DEBOUNCE_MAXWAIT) || 10000;

const wsReadyStateConnecting = 0;
const wsReadyStateOpen = 1;
const wsReadyStateClosing = 2; // eslint-disable-line
const wsReadyStateClosed = 3; // eslint-disable-line

// disable gc when using snapshots!
const gcEnabled = process.env.GC !== "false" && process.env.GC !== "0";
const persistenceDir = process.env.YPERSISTENCE;
/**
 * @type {{bindState: function(string,WSSharedDoc):void, writeState:function(string,WSSharedDoc):Promise<any>, provider: any}|null}
 */
let persistence = null;
if (typeof persistenceDir === "string") {
  console.info('Persisting documents to "' + persistenceDir + '"');
  // @ts-ignore
  const LeveldbPersistence = require("y-leveldb").LeveldbPersistence;
  const ldb = new LeveldbPersistence(persistenceDir);
  persistence = {
    provider: ldb,
    bindState: async (docName, ydoc) => {
      const persistedYdoc = await ldb.getYDoc(docName);
      const newUpdates = Y.encodeStateAsUpdate(ydoc);
      ldb.storeUpdate(docName, newUpdates);
      Y.applyUpdate(ydoc, Y.encodeStateAsUpdate(persistedYdoc));
      ydoc.on("update", (update) => {
        ldb.storeUpdate(docName, update);
      });
    },
    writeState: async (docName, ydoc) => {},
  };
}

/**
 * @param {{bindState: function(string,WSSharedDoc):void,
 * writeState:function(string,WSSharedDoc):Promise<any>,provider:any}|null} persistence_
 */
exports.setPersistence = (persistence_) => {
  persistence = persistence_;
};

/**
 * @return {null|{bindState: function(string,WSSharedDoc):void,
 * writeState:function(string,WSSharedDoc):Promise<any>}|null} used persistence layer
 */
exports.getPersistence = () => persistence;

/**
 * @type {Map<string,WSSharedDoc>}
 */
const docs = new Map();
// exporting docs so that others can use it
exports.docs = docs;

const messageSync = 0;
const messageAwareness = 1;
const messageAuth = 2;

/**
 * Largest awareness message (bytes) accepted from a read-only socket.
 * Presence (name, colour, cursor) fits easily; anything larger is dropped.
 */
const READER_AWARENESS_MAX_BYTES =
  parseInt(process.env.RELAY_READER_AWARENESS_MAX_BYTES) || 4096;
exports.READER_AWARENESS_MAX_BYTES = READER_AWARENESS_MAX_BYTES;

/** Awareness messages per second accepted from one read-only socket (the engine sends
 * cursors at about 25 a second); more are dropped. */
const READER_AWARENESS_PER_SECOND =
  parseInt(process.env.RELAY_READER_AWARENESS_PER_SECOND) || 40;
exports.READER_AWARENESS_PER_SECOND = READER_AWARENESS_PER_SECOND;

/**
 * The client IDs an awareness update speaks for, or null when it cannot be read.
 * Format (y-protocols): varUint count, then per entry varUint clientID, varUint
 * clock, varString state.
 * @param {Uint8Array} update
 * @return {number[]|null}
 */
const awarenessClientIds = (update) => {
  try {
    const decoder = decoding.createDecoder(update);
    const count = decoding.readVarUint(decoder);
    const ids = [];
    for (let i = 0; i < count; i++) {
      ids.push(decoding.readVarUint(decoder));
      decoding.readVarUint(decoder);
      decoding.readVarString(decoder);
    }
    return ids;
  } catch (e) {
    return null;
  }
};

/**
 * May this read-only socket send this awareness update? Only for its own client ID
 * (the first one it speaks for), and at most READER_AWARENESS_PER_SECOND a second.
 * @param {any} ctx connContext entry
 * @param {Uint8Array} update
 */
const readerAwarenessAllowed = (ctx, update) => {
  if (update.length > READER_AWARENESS_MAX_BYTES) return false;
  const now = Date.now();
  if (now - ctx.awarenessWindowStart >= 1000) {
    ctx.awarenessWindowStart = now;
    ctx.awarenessInWindow = 0;
  }
  if (ctx.awarenessInWindow >= READER_AWARENESS_PER_SECOND) return false;
  const ids = awarenessClientIds(update);
  if (!ids || ids.length !== 1) return false;
  if (ctx.awarenessClientId === null) ctx.awarenessClientId = ids[0];
  if (ids[0] !== ctx.awarenessClientId) return false;
  ctx.awarenessInWindow += 1;
  return true;
};

/**
 * Per-connection auth context set by setupWSConnection.
 * @type {WeakMap<any, {role: "read"|"write", denied: boolean, droppedUpdates: number, droppedAwareness: number, awarenessClientId: number|null, awarenessWindowStart: number, awarenessInWindow: number}>}
 */
const connContext = new WeakMap();
exports.connContext = connContext;

/**
 * A connection's role from now on (./relay.js, access control messages). Its presence stays; its
 * next change is answered as any reader's is.
 * @param {any} conn
 * @param {"read"|"write"} role
 */
exports.setConnRole = (conn, role) => {
  const ctx = connContext.get(conn);
  if (!ctx) return;
  ctx.role = role === "write" ? "write" : "read";
  ctx.denied = false;
};

/**
 * True when a Yjs update (v1 encoding) carries structs or deletions.
 * @param {Uint8Array} update
 */
const updateHasChanges = (update) => {
  try {
    const { structs, ds } = Y.decodeUpdate(update);
    return structs.length > 0 || ds.clients.size > 0;
  } catch (e) {
    return true;
  }
};

/**
 * Tell a read-only socket, once, that its write was refused (y-protocols
 * auth messagePermissionDenied). The socket stays open: closing would make
 * a viewer that reconnects with local state loop.
 * @param {WSSharedDoc} doc
 * @param {any} conn
 * @param {{denied: boolean}} ctx
 */
const denyWriteOnce = (doc, conn, ctx) => {
  if (ctx.denied) return;
  ctx.denied = true;
  const encoder = encoding.createEncoder();
  encoding.writeVarUint(encoder, messageAuth);
  authProtocol.writePermissionDenied(encoder, "read-only");
  send(doc, conn, encoding.toUint8Array(encoder));
};

/**
 * @param {Uint8Array} update
 * @param {any} origin
 * @param {WSSharedDoc} doc
 */
const updateHandler = (update, origin, doc) => {
  const encoder = encoding.createEncoder();
  encoding.writeVarUint(encoder, messageSync);
  syncProtocol.writeUpdate(encoder, update);
  const message = encoding.toUint8Array(encoder);
  doc.conns.forEach((_, conn) => send(doc, conn, message));
};

class WSSharedDoc extends Y.Doc {
  /**
   * @param {string} name
   */
  constructor(name) {
    super({ gc: gcEnabled });
    this.name = name;
    /**
     * Maps from conn to set of controlled user ids. Delete all user ids from awareness when this conn is closed
     * @type {Map<Object, Set<number>>}
     */
    this.conns = new Map();
    /**
     * @type {awarenessProtocol.Awareness}
     */
    this.awareness = new awarenessProtocol.Awareness(this);
    this.awareness.setLocalState(null);
    /**
     * @param {{ added: Array<number>, updated: Array<number>, removed: Array<number> }} changes
     * @param {Object | null} conn Origin is the connection that made the change
     */
    const awarenessChangeHandler = ({ added, updated, removed }, conn) => {
      const changedClients = added.concat(updated, removed);
      if (conn !== null) {
        const connControlledIDs = /** @type {Set<number>} */ (
          this.conns.get(conn)
        );
        if (connControlledIDs !== undefined) {
          added.forEach((clientID) => {
            connControlledIDs.add(clientID);
          });
          removed.forEach((clientID) => {
            connControlledIDs.delete(clientID);
          });
        }
      }
      // broadcast awareness update
      const encoder = encoding.createEncoder();
      encoding.writeVarUint(encoder, messageAwareness);
      encoding.writeVarUint8Array(
        encoder,
        awarenessProtocol.encodeAwarenessUpdate(this.awareness, changedClients)
      );
      const buff = encoding.toUint8Array(encoder);
      this.conns.forEach((_, c) => {
        send(this, c, buff);
      });
    };
    this.awareness.on("update", awarenessChangeHandler);
    this.on("update", updateHandler);
    if (isCallbackSet) {
      this.on(
        "update",
        debounce(callbackHandler, CALLBACK_DEBOUNCE_WAIT, {
          maxWait: CALLBACK_DEBOUNCE_MAXWAIT,
        })
      );
    }
  }
}

/**
 * Gets a Y.Doc by name, whether in memory or on disk
 *
 * @param {string} docname - the name of the Y.Doc to find or create
 * @param {boolean} gc - whether to allow gc on the doc (applies only when created)
 * @return {WSSharedDoc}
 */
const getYDoc = (docname, gc = true) =>
  map.setIfUndefined(docs, docname, () => {
    const doc = new WSSharedDoc(docname);
    doc.gc = gc;
    if (persistence !== null) {
      persistence.bindState(docname, doc);
    }
    docs.set(docname, doc);
    return doc;
  });

exports.getYDoc = getYDoc;

/**
 * @param {any} conn
 * @param {WSSharedDoc} doc
 * @param {Uint8Array} message
 */
const messageListener = (conn, doc, message) => {
  if (connContext.get(conn)?.gone) return;
  try {
    const encoder = encoding.createEncoder();
    const decoder = decoding.createDecoder(message);
    const messageType = decoding.readVarUint(decoder);
    const ctx = connContext.get(conn);
    const readOnly = !ctx || ctx.role !== "write";
    switch (messageType) {
      case messageSync:
        encoding.writeVarUint(encoder, messageSync);
        if (readOnly) {
          // Readers may ask for state (sync step 1) but nothing they send is
          // ever applied to the document or broadcast.
          const syncType = decoding.readVarUint(decoder);
          if (syncType === syncProtocol.messageYjsSyncStep1) {
            syncProtocol.readSyncStep1(decoder, encoder, doc);
          } else if (
            syncType === syncProtocol.messageYjsSyncStep2 ||
            syncType === syncProtocol.messageYjsUpdate
          ) {
            const update = decoding.readVarUint8Array(decoder);
            if (updateHasChanges(update)) {
              if (ctx) ctx.droppedUpdates += 1;
              denyWriteOnce(doc, conn, ctx || { denied: false });
            }
          }
        } else {
          syncProtocol.readSyncMessage(decoder, encoder, doc, conn);
        }

        // If the `encoder` only contains the type of reply message and no
        // message, there is no need to send the message. When `encoder` only
        // contains the type of reply, its length is 1.
        if (encoding.length(encoder) > 1) {
          send(doc, conn, encoding.toUint8Array(encoder));
        }
        break;
      case messageAwareness: {
        const update = decoding.readVarUint8Array(decoder);
        if (readOnly && (!ctx || !readerAwarenessAllowed(ctx, update))) {
          // Readers send presence only for themselves (one client ID, the first they
          // used), small and not too often; anything else is dropped, so a reader can
          // never rename, move or remove another person's cursor.
          if (ctx) ctx.droppedAwareness += 1;
          break;
        }
        awarenessProtocol.applyAwarenessUpdate(doc.awareness, update, conn);
        break;
      }
    }
  } catch (err) {
    console.error(err);
    doc.emit("error", [err]);
  }
};

/**
 * @param {WSSharedDoc} doc
 * @param {any} conn
 */
const closeConn = (doc, conn) => {
  // console.log(
  //   "doc conn close",
  //   doc?.clientID,
  //   doc.conns.size,
  //   doc.conns.has(conn),
  //   doc.conns.get(conn)
  // );
  if (doc.conns.has(conn)) {
    /**
     * @type {Set<number>}
     */
    // @ts-ignore
    const controlledIds = doc.conns.get(conn);
    // console.log("deleting conn", controlledIds);
    // const otherControlledIds = Array.from(doc.conns).map((conn, ix) => {
    //   // console.log("checking other conn", ix, doc.conns.get(conn));
    //   return doc.conns.get(conn);
    // });
    // console.log("otherControlledIds", otherControlledIds);
    doc.conns.delete(conn);
    awarenessProtocol.removeAwarenessStates(
      doc.awareness,
      Array.from(controlledIds),
      null
    );
    if (doc.conns.size === 0 && persistence !== null) {
      // if persisted, we store state and destroy ydocument
      persistence.writeState(doc.name, doc).then(() => {
        doc.destroy();
      });
      docs.delete(doc.name);
    }
  }
  conn.close();
};

/**
 * Takes a connection out of its room now: it gets nothing more, and nothing it sends is read.
 * The caller closes the socket.
 * @param {any} conn
 */
exports.leaveRoom = (conn) => {
  const ctx = connContext.get(conn);
  if (!ctx) return;
  ctx.gone = true;
  const doc = ctx.doc;
  if (!doc || !doc.conns.has(conn)) return;
  const controlledIds = doc.conns.get(conn);
  doc.conns.delete(conn);
  awarenessProtocol.removeAwarenessStates(doc.awareness, Array.from(controlledIds), null);
  if (doc.conns.size === 0 && persistence !== null) {
    persistence.writeState(doc.name, doc).then(() => doc.destroy());
    docs.delete(doc.name);
  }
};

/**
 * @param {WSSharedDoc} doc
 * @param {any} conn
 * @param {Uint8Array} m
 */
const send = (doc, conn, m) => {
  if (
    conn.readyState !== wsReadyStateConnecting &&
    conn.readyState !== wsReadyStateOpen
  ) {
    closeConn(doc, conn);
  }
  try {
    conn.send(
      m,
      /** @param {any} err */ (err) => {
        err != null && closeConn(doc, conn);
      }
    );
  } catch (e) {
    closeConn(doc, conn);
  }
};

const pingTimeout = 30000;

/**
 * @param {any} conn
 * @param {any} req
 * @param {{docName?: string, gc?: boolean, role?: "read"|"write"}} opts
 *   role defaults to "read": a connection must be explicitly granted write.
 */
exports.setupWSConnection = (
  conn,
  req,
  { docName = req.url.slice(1).split("?")[0], gc = true, role = "read" } = {}
) => {
  conn.binaryType = "arraybuffer";
  connContext.set(conn, {
    role: role === "write" ? "write" : "read",
    denied: false,
    droppedUpdates: 0,
    droppedAwareness: 0,
    gone: false,
    awarenessClientId: null,
    awarenessWindowStart: 0,
    awarenessInWindow: 0,
  });
  // get doc, initialize if it does not exist yet
  const doc = getYDoc(docName, gc);
  doc.conns.set(conn, new Set());
  connContext.get(conn).doc = doc;
  console.log("doc conns are ", docName, doc.conns.size, role);
  // listen and reply to events
  conn.on(
    "message",
    /** @param {ArrayBuffer} message */ (message) =>
      messageListener(conn, doc, new Uint8Array(message))
  );

  // Check if connection is still alive
  let pongReceived = true;
  const pingInterval = setInterval(() => {
    if (!pongReceived) {
      if (doc.conns.has(conn)) {
        closeConn(doc, conn);
      }
      clearInterval(pingInterval);
    } else if (doc.conns.has(conn)) {
      pongReceived = false;
      try {
        conn.ping();
      } catch (e) {
        closeConn(doc, conn);
        clearInterval(pingInterval);
      }
    }
  }, pingTimeout);
  conn.on("close", () => {
    closeConn(doc, conn);
    clearInterval(pingInterval);
  });
  conn.on("pong", () => {
    pongReceived = true;
  });
  // put the following in a variables in a block so the interval handlers don't keep in in
  // scope
  {
    // send sync step 1
    const encoder = encoding.createEncoder();
    encoding.writeVarUint(encoder, messageSync);
    syncProtocol.writeSyncStep1(encoder, doc);
    send(doc, conn, encoding.toUint8Array(encoder));
    const awarenessStates = doc.awareness.getStates();
    if (awarenessStates.size > 0) {
      const encoder = encoding.createEncoder();
      encoding.writeVarUint(encoder, messageAwareness);
      encoding.writeVarUint8Array(
        encoder,
        awarenessProtocol.encodeAwarenessUpdate(
          doc.awareness,
          Array.from(awarenessStates.keys())
        )
      );
      send(doc, conn, encoding.toUint8Array(encoder));
    }
  }
};
