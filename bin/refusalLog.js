/**
 * Rate-limited log of refused relay connections.
 *
 * One call per refused connection (never per message). A line carries only a
 * reason code, the close code and the auth mode the client tried
 * (v2 | legacy | none): never the room, a token, a bearer, a public key or any
 * other key material.
 *
 * The first refusal for a (reason, close, mode) key in a window is logged at
 * once. Repeats inside the window are counted, not logged; when the window ends
 * one summary line reports how many were held back:
 *
 *   relay auth: refused reason=token_room close=4403 mode=v2
 *   relay auth: refused reason=token_room close=4403 mode=v2 repeats=57 window=60s
 *
 * RELAY_REFUSAL_LOG_WINDOW_MS sets the window (default 60000).
 */

const DEFAULT_WINDOW_MS = parseInt(process.env.RELAY_REFUSAL_LOG_WINDOW_MS) || 60000;
/** Distinct keys tracked per window; reasons come from code, so this is a safety cap. */
const MAX_KEYS = 64;
/** Most lines the log may print per window; the per-key dedup keeps us well under, this is a ceiling. */
const MAX_LINES = parseInt(process.env.RELAY_REFUSAL_LOG_MAX_LINES) || 120;

/** Keep only a short machine-readable code: anything else becomes "other". */
const cleanCode = (value) => {
  const s = String(value == null ? "" : value);
  return /^[a-z][a-z0-9_]{0,39}$/.test(s) ? s : "other";
};

const MODES = new Set(["v2", "legacy", "none"]);

/**
 * @param {{ windowMs?: number, log?: (line: string) => void, now?: () => number, timers?: boolean }} [opts]
 *   timers: false disables the background flush (tests call flush() themselves).
 */
const createRefusalLog = (opts = {}) => {
  const windowMs = opts.windowMs > 0 ? opts.windowMs : DEFAULT_WINDOW_MS;
  const rawLog = opts.log || ((line) => console.warn(line));
  const now = opts.now || Date.now;
  const maxLines = opts.maxLines > 0 ? opts.maxLines : MAX_LINES;

  // A hard per-window ceiling on lines printed, so the log stays bounded however varied the reasons.
  // Past the ceiling, lines are held back and one summary reports how many when the window rolls.
  let lineWindowStart = now();
  let linesThisWindow = 0;
  let suppressed = 0;
  const log = (line) => {
    const t = now();
    if (t - lineWindowStart >= windowMs) {
      if (suppressed > 0) rawLog(`relay auth: log capped, held back=${suppressed} window=${Math.round(windowMs / 1000)}s`);
      lineWindowStart = t;
      linesThisWindow = 0;
      suppressed = 0;
    }
    if (linesThisWindow >= maxLines) { suppressed += 1; return; }
    linesThisWindow += 1;
    rawLog(line);
  };
  /** @type {Map<string, {start: number, repeats: number}>} */
  const keys = new Map();
  let timer = null;

  const summary = (key, entry) =>
    `relay auth: refused ${key} repeats=${entry.repeats} window=${Math.round(windowMs / 1000)}s`;

  /** Emit summaries for windows that have ended and forget them. */
  const flush = (force = false) => {
    const t = now();
    for (const [key, entry] of keys) {
      if (force || t - entry.start >= windowMs) {
        if (entry.repeats > 0) log(summary(key, entry));
        keys.delete(key);
      }
    }
    if (keys.size === 0 && timer) {
      clearInterval(timer);
      timer = null;
    }
  };

  const ensureTimer = () => {
    if (timer || opts.timers === false) return;
    timer = setInterval(() => flush(), windowMs);
    if (timer.unref) timer.unref();
  };

  /**
   * Record one refused connection.
   * @param {{ reason?: string, code?: number, mode?: string }} refusal
   */
  const refused = ({ reason, code, mode } = {}) => {
    const closeCode = Number.isInteger(code) ? code : 0;
    const key = `reason=${cleanCode(reason)} close=${closeCode} mode=${MODES.has(mode) ? mode : "none"}`;
    const t = now();
    const entry = keys.get(key);
    if (entry && t - entry.start < windowMs) {
      entry.repeats += 1;
      return false;
    }
    if (entry) {
      if (entry.repeats > 0) log(summary(key, entry));
      keys.delete(key);
    }
    if (keys.size >= MAX_KEYS) flush(true);
    keys.set(key, { start: t, repeats: 0 });
    log(`relay auth: refused ${key}`);
    ensureTimer();
    return true;
  };

  return {
    refused,
    flush,
    /** Flush every pending summary and stop the timer. */
    close: () => flush(true),
  };
};

module.exports = { createRefusalLog, cleanCode };
