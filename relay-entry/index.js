// VLESS over WebSocket relay entry (TCP only), pure Node + ws.
// Fetches line config (uuid/path/upstream https proxy) from CONFIG_URL
// (a JSON document) at boot and every 5 minutes, so upstream rotation
// needs no redeploy. Dial: TLS to upstream proxy + HTTP CONNECT.
//
// 2026-12-11 self-heal revision. Twice today the Render instance wedged
// (root page 200, every WS dial timing out) and only a redeploy
// recovered it. Fixes, mechanism first:
//  - dial socket now handles 'close' before the CONNECT response
//    completes; previously the callback was dropped and the client
//    connection hung forever.
//  - config fetch has a request timeout and a body cap; previously one
//    hung fetch stopped all future refreshes (the retry timer is only
//    re-armed inside callbacks), pinning stale lines forever.
//  - backpressure both directions; previously a slow consumer buffered
//    unboundedly in memory.
//  - VLESS header buffer is capped.
// Self-heal backstop: consecutive dial failures (timeout / network
// error / premature close) with no success between them exit the
// process so the platform restarts it. A proxy refusal proves the
// upstream edge is reachable (exit-side problem), so it resets the
// counter instead of counting toward a restart. A minimum-uptime gate
// prevents restart storms; a fresh process re-arms the gate, so the
// worst case is one self-heal restart per gate window. Idle time
// never counts: only dial outcomes move the counter.
//
// 2026-12-11 race revision. The UR edge CONNECT latency tail
// (5.0-5.6s episodes, four waves today) exceeds the phone client's
// ~5s dial tolerance while the exit itself stays healthy, so a
// single-shot dial loses on tail draws. Two hedges, both env-gated:
//  - hedged dialing: parallel dial attempts staggered by
//    DIAL_HEDGE_MS (Happy-Eyeballs / hedged-requests pattern); the
//    first CONNECT success wins and the losers are cancelled. The
//    logical dial fails only when every attempt fails, and the
//    self-heal counter moves once per logical dial, so watchdog
//    semantics are unchanged.
//  - warm pool: a small pool of pre-established TLS connections to
//    each line's UR edge, so a dial starts at CONNECT instead of
//    paying TCP+TLS handshake RTT first. Warm sockets are age-capped
//    and evicted on close/error; a dead warm socket just fails its
//    attempt and the race falls back to fresh dials.
//
// 2026-12-12 degrade revision. Twice tonight the Hostly instance
// degraded without wedging outright: dials took 5-6s and succeeded
// ~1 in 3, so every success reset the consecutive-failure counter
// and the process sat degraded for ~50 minutes until a manual
// restart. The consecutive counter cannot see "slow but sometimes
// works". Added a sliding-window degrade trigger beside it:
//  - severe: 8-min window, >=10 dials, success rate <=10%.
//  - degraded: 20-min window, >=15 dials spanning >=15 min,
//    success rate <=30%, and >=75% of dials slow (>=3s) or failed.
// Refusals never enter the window (edge reachable = relay healthy,
// exit-side problem; restarting cannot help). Thresholds are
// deliberately conservative: an exit-side latency wave (40-50%
// success at 4-6s) stays above the rate gate, so a wave does not
// restart the fleet; only a sustained near-dead dial path does.
// SELFHEAL_DEGRADE=0 restores the pre-revision watchdog exactly.
const http = require('http');
const https = require('https');
const tls = require('tls');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 3000;
const CONFIG_URL = process.env.CONFIG_URL || '';
// Mirror token gate (2026-12-12): sent as x-config-token when fetching
// the line config. Unset = no header (transition-compatible with the
// mirror's tolerant mode). The header is only sent to the CONFIG_URL
// host, never across a redirect to a different host.
const CONFIG_TOKEN = process.env.CONFIG_TOKEN || '';
let CONFIG_HOST = '';
try { CONFIG_HOST = new URL(CONFIG_URL).host; } catch {}
const envNum = (v, d) => { const n = Number(v); return v !== undefined && Number.isFinite(n) && n >= 0 ? n : d; };
// Idle self-probe (2026-12-12): synthetic dials keep the self-heal
// watchdog fed when subscription routing starves this relay of real
// traffic (Hostly sat at 0/3 for rounds with too few dials to reach
// the window thresholds). SELFPROBE_MS=0 disables.
const SELFPROBE_MS = envNum(process.env.SELFPROBE_MS, 60 * 1000);
const SELFPROBE_TARGET = process.env.SELFPROBE_TARGET || 'www.gstatic.com:443';
const DIAL_TIMEOUT_MS = envNum(process.env.DIAL_TIMEOUT_MS, 45000);
const SELFHEAL_FAIL_THRESHOLD = envNum(process.env.SELFHEAL_FAIL_THRESHOLD, 5);
const SELFHEAL_MIN_UPTIME_MS = envNum(process.env.SELFHEAL_MIN_UPTIME_MS, 5 * 60 * 1000);
const SELFHEAL_DEGRADE = envNum(process.env.SELFHEAL_DEGRADE, 1) !== 0;
const DEGRADE_W1_MS = envNum(process.env.DEGRADE_W1_MS, 8 * 60 * 1000);
const DEGRADE_W1_MIN = envNum(process.env.DEGRADE_W1_MIN, 10);
const DEGRADE_W1_RATE = envNum(process.env.DEGRADE_W1_RATE, 0.10);
const DEGRADE_W2_MS = envNum(process.env.DEGRADE_W2_MS, 20 * 60 * 1000);
const DEGRADE_W2_MIN = envNum(process.env.DEGRADE_W2_MIN, 15);
const DEGRADE_W2_RATE = envNum(process.env.DEGRADE_W2_RATE, 0.30);
const DEGRADE_W2_SPAN_MS = envNum(process.env.DEGRADE_W2_SPAN_MS, 15 * 60 * 1000);
const DEGRADE_SLOW_MS = envNum(process.env.DEGRADE_SLOW_MS, 3000);
const DEGRADE_SLOW_SHARE = envNum(process.env.DEGRADE_SLOW_SHARE, 0.75);
const DIAL_RACE = envNum(process.env.DIAL_RACE, 1) !== 0;
const DIAL_RACE_MAX = Math.max(1, envNum(process.env.DIAL_RACE_MAX, 3));
const DIAL_HEDGE_MS = envNum(process.env.DIAL_HEDGE_MS, 500);
const DIAL_BUDGET_MS = envNum(process.env.DIAL_BUDGET_MS, 20000);
const DIAL_MAX_ATTEMPTS = Math.max(1, envNum(process.env.DIAL_MAX_ATTEMPTS, 6));
const WARM_POOL = envNum(process.env.WARM_POOL, 1) !== 0;
const WARM_POOL_SIZE = Math.max(0, envNum(process.env.WARM_POOL_SIZE, 4));
const WARM_MAX_AGE_MS = envNum(process.env.WARM_MAX_AGE_MS, 60 * 1000);
const STARTED_AT = Date.now();

let LINES = {}; // path -> [{uuidBuf, ur_host, ur_port, id, provider?, auto?}]
const AUTO_PROBE_MS = envNum(process.env.AUTO_PROBE_MS, 60 * 1000);
const AUTO_PROBE_TIMEOUT_MS = envNum(process.env.AUTO_PROBE_TIMEOUT_MS, 12000);
const AUTO_SLOW_MS = envNum(process.env.AUTO_SLOW_MS, 2500);
const AUTO_SCREEN_INTERVAL_MS = envNum(process.env.AUTO_SCREEN_INTERVAL_MS, 0);
const AUTO_SCREEN_MAX_CANDIDATES = Math.max(1, envNum(process.env.AUTO_SCREEN_MAX_CANDIDATES, 3));
const UR_KEY = process.env.UR_KEY || '';
const AUTO_SCREEN = UR_KEY ? (envNum(process.env.AUTO_SCREEN, 1) !== 0) : false;
const US_CITIES = (process.env.US_CITIES || 'Atlanta,Dallas,Houston,Seattle,Chicago,Phoenix,Miami,Denver,Charlotte,Nashville,Columbus,Portland,Las Vegas,Austin,San Antonio,Jacksonville,Indianapolis,Kansas City,Tampa,Orlando,Minneapolis,Cleveland,Pittsburgh,Sacramento').split(',').map((s) => s.trim()).filter(Boolean);

function uuidBytes(u) {
  const hex = String(u).replace(/-/g, '');
  if (!/^[0-9a-f]{32}$/i.test(hex)) return null;
  return Buffer.from(hex, 'hex');
}

// Build the path -> line map from a parsed config document.
function linesFromConfig(cfg) {
  const next = {};
  for (const [id, l] of Object.entries(cfg.lines || {})) {
    const ub = uuidBytes(l.uuid);
    if (ub && l.path && l.ur_host && l.ur_port) {
      if (!next[l.path]) next[l.path] = [];
      next[l.path].push({ uuidBuf: ub, ur_host: l.ur_host, ur_port: l.ur_port, id, path: l.path, provider: l.provider || null, auto: false });
    }
  }
  return next;
}
function allLines() { return Object.values(LINES).flat(); }
// Swap in a freshly parsed config without losing lines that were added at
// runtime (UR active-proxy sync / auto-screen results). A plain replace
// would silently fall back to the stale config entry, which may already
// have been removed upstream.
function applyConfig(next) {
  const merged = {};
  for (const [p, pool] of Object.entries(next)) merged[p] = pool.slice();
  for (const [p, pool] of Object.entries(LINES)) {
    const keep = (pool || []).filter((l) => l.auto);
    if (!keep.length) continue;
    if (!merged[p]) merged[p] = keep;
    else for (const l of keep) if (!merged[p].some((x) => x.ur_host === l.ur_host && x.ur_port === l.ur_port)) merged[p].push(l);
  }
  LINES = merged;
}
function anchorOf(pool) { return pool && pool.length ? pool[0] : null; }

// Optional inline config via CONFIG_JSON (keeps credentials in the PaaS env
// instead of a public URL). Applied like a fetched config and refreshed from
// the same variable every 5 minutes.
function loadInlineConfig() {
  const raw = process.env.CONFIG_JSON || '';
  if (!raw) return;
  try {
    const next = linesFromConfig(JSON.parse(raw));
    if (Object.keys(next).length) {
      applyConfig(next);
      fetchFailures = 0;
      console.log('inline config loaded:', Object.keys(next).join(','));
      // Defer: warm pools depend on helpers declared later in this module.
      setTimeout(() => { try { warmSyncPools(); } catch (e) { console.error('warm sync skipped:', e.message); } }, 0);
    } else {
      console.error('inline config has no usable lines');
    }
  } catch (e) {
    console.error('inline config parse error:', e.message);
  }
}

// --- self-heal watchdog -------------------------------------------------
// === DEGRADE-WATCHDOG-BEGIN ===
// Pure sliding-window degrade detector, clock injected via record(t,...)
// so staging tests can replay synthetic dial sequences deterministically.
// record returns 'severe' | 'degraded' | null. Refusals are never
// recorded by the caller (edge reachable = relay healthy).
function createDegradeWatchdog(o) {
  const events = []; // {t, ok, ms}, pruned to the longest window + margin
  const keepMs = Math.max(o.w1Ms, o.w2Ms) + 5 * 60 * 1000;
  function stats(t, winMs) {
    const from = t - winMs;
    let n = 0, ok = 0, slowOrFail = 0, oldest = Infinity;
    for (const e of events) {
      if (e.t < from) continue;
      n += 1;
      if (e.ok) ok += 1;
      if (!e.ok || e.ms >= o.slowMs) slowOrFail += 1;
      if (e.t < oldest) oldest = e.t;
    }
    return {
      n, ok,
      rate: n ? ok / n : 1,
      slowShare: n ? slowOrFail / n : 0,
      span: n ? t - oldest : 0,
    };
  }
  function evaluate(t) {
    const s1 = stats(t, o.w1Ms);
    if (s1.n >= o.w1Min && s1.rate <= o.w1Rate) return 'severe';
    const s2 = stats(t, o.w2Ms);
    if (s2.n >= o.w2Min && s2.span >= o.w2SpanMs &&
        s2.rate <= o.w2Rate && s2.slowShare >= o.slowShare) return 'degraded';
    return null;
  }
  function record(t, ok, ms) {
    events.push({ t, ok: !!ok, ms: Number.isFinite(ms) ? ms : 0 });
    const cutoff = t - keepMs;
    let drop = 0;
    while (drop < events.length && events[drop].t < cutoff) drop += 1;
    if (drop) events.splice(0, drop);
    if (events.length > 2000) events.splice(0, events.length - 2000);
    return evaluate(t);
  }
  return { record, evaluate, stats, _events: events };
}
// === DEGRADE-WATCHDOG-END ===

let consecutiveDialFailures = 0;
let selfHealExiting = false;
const degradeWd = SELFHEAL_DEGRADE ? createDegradeWatchdog({
  w1Ms: DEGRADE_W1_MS, w1Min: DEGRADE_W1_MIN, w1Rate: DEGRADE_W1_RATE,
  w2Ms: DEGRADE_W2_MS, w2Min: DEGRADE_W2_MIN, w2Rate: DEGRADE_W2_RATE,
  w2SpanMs: DEGRADE_W2_SPAN_MS, slowMs: DEGRADE_SLOW_MS, slowShare: DEGRADE_SLOW_SHARE,
}) : null;

function trySelfHeal(reason) {
  if (selfHealExiting) return;
  const uptimeMs = Date.now() - STARTED_AT;
  if (uptimeMs < SELFHEAL_MIN_UPTIME_MS) {
    console.error(`self-heal: ${reason} but uptime ${Math.round(uptimeMs / 1000)}s < gate ${Math.round(SELFHEAL_MIN_UPTIME_MS / 1000)}s, holding`);
    return;
  }
  selfHealExiting = true;
  console.error(`self-heal: ${reason}, exiting for platform restart`);
  // Give the log line a moment to flush, then exit nonzero so the
  // platform (Render/Hostly/supervisord) restarts the process.
  setTimeout(() => process.exit(1), 250);
}

function recordDialOutcome(ok, ms) {
  if (!degradeWd || selfHealExiting) return;
  const verdict = degradeWd.record(Date.now(), ok, ms);
  if (verdict) trySelfHeal(`dial path ${verdict} (sliding-window trigger)`);
}

function noteDialSuccess(ms) {
  consecutiveDialFailures = 0;
  recordDialOutcome(true, ms);
}

function noteDialReachable() {
  // Upstream edge answered (even with a refusal): the relay itself is
  // healthy, the problem is exit-side. Restarting would not help.
  consecutiveDialFailures = 0;
}

function noteDialFailure(kind, ms) {
  consecutiveDialFailures += 1;
  console.error(`dial failure (${kind}), consecutive: ${consecutiveDialFailures}/${SELFHEAL_FAIL_THRESHOLD}`);
  recordDialOutcome(false, ms);
  if (consecutiveDialFailures >= SELFHEAL_FAIL_THRESHOLD) {
    trySelfHeal(`${consecutiveDialFailures} consecutive dial failures`);
  }
}

// --- config fetch -------------------------------------------------------
let fetchFailures = 0;
let fetchTimer = null;

function scheduleFetch(delayMs) {
  if (fetchTimer) clearTimeout(fetchTimer);
  fetchTimer = setTimeout(fetchConfig, delayMs);
}

function fetchFailed(reason) {
  // Keep serving the last good LINES; retry soon, then back off to
  // the regular 5-minute cycle (2026-12-11: a bare JSON.parse on a
  // non-200/redirect body left a fresh instance with zero lines).
  fetchFailures += 1;
  console.error('config fetch failed:', reason,
    `(consecutive failures: ${fetchFailures})`);
  scheduleFetch(fetchFailures < 3 ? 30 * 1000 : 5 * 60 * 1000);
}

function fetchConfig(url, redirectsLeft) {
  if (!CONFIG_URL) return;
  const target = url || CONFIG_URL;
  const hops = redirectsLeft === undefined ? 3 : redirectsLeft;
  const mod = target.startsWith('http://') ? http : https;
  let settled = false;
  const fail = (reason) => { if (!settled) { settled = true; fetchFailed(reason); } };
  const headers = { 'User-Agent': 'relay-entry' };
  if (CONFIG_TOKEN) {
    let targetHost = '';
    try { targetHost = new URL(target).host; } catch {}
    if (targetHost && targetHost === CONFIG_HOST) {
      headers['x-config-token'] = CONFIG_TOKEN;
    }
  }
  const req = mod.get(target, { headers }, (res) => {
    const status = res.statusCode || 0;
    if (status >= 300 && status < 400 && res.headers.location) {
      res.resume();
      if (hops <= 0) return fail(`too many redirects (last status ${status})`);
      let nextUrl;
      try { nextUrl = new URL(res.headers.location, target).href; }
      catch { return fail(`bad redirect location (status ${status})`); }
      settled = true;
      return fetchConfig(nextUrl, hops - 1);
    }
    let body = '';
    res.on('data', (d) => {
      body += d;
      if (body.length > 1024 * 1024) { req.destroy(); fail('config body too large'); }
    });
    res.on('end', () => {
      if (settled) return;
      if (status !== 200) {
        return fail(`status ${status} body: ${body.slice(0, 80)}`);
      }
      try {
        const cfg = JSON.parse(body);
        const next = linesFromConfig(cfg);
        if (Object.keys(next).length) {
          settled = true;
          applyConfig(next);
          fetchFailures = 0;
          console.log('config loaded:', Object.keys(next).join(','));
          warmSyncPools();
          scheduleFetch(5 * 60 * 1000);
        } else {
          fail(`status ${status} but no usable lines, body: ${body.slice(0, 80)}`);
        }
      } catch (e) {
        fail(`parse error (status ${status}) body: ${body.slice(0, 80)}`);
      }
    });
  });
  req.setTimeout(15000, () => { req.destroy(); fail('request timeout'); });
  req.on('error', (e) => fail(`network error: ${e.message}`));
}
loadInlineConfig();
fetchConfig();
if (process.env.CONFIG_JSON) setInterval(loadInlineConfig, 5 * 60 * 1000);

const server = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end('<!doctype html><title>Notes</title><h1>Notes</h1><p>Personal notes service. Nothing to see here.</p><!-- relay-entry 2026-12-12 degrade+token+probe -->');
});

const wss = new WebSocketServer({ noServer: true });

// WS heartbeat: some hosts (Eurobase) kill connections idle >60s.
// Ping every 25s; terminate peers that miss a pong.
const heartbeat = setInterval(() => {
  wss.clients.forEach((ws) => {
    if (ws.isAlive === false) { ws.terminate(); return; }
    ws.isAlive = false;
    try { ws.ping(); } catch {}
  });
}, 25000);
wss.on('close', () => clearInterval(heartbeat));

server.on('upgrade', (req, socket, head) => {
  let pathname;
  try { pathname = new URL(req.url, 'http://x').pathname; } catch { socket.destroy(); return; }
  const pool = pathname === '/ws-auto' ? allLines() : LINES[pathname];
  if (!pool || !pool.length) { socket.destroy(); return; }
  req._pool = pool;
  wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req));
});

// --- warm pool ----------------------------------------------------------
// Pre-established TLS sockets to each line's UR edge, keyed by
// line id + host:port so a config rotation drops stale pools.
const warmPools = new Map(); // key -> [{sock, bornAt}]
const warmKey = (line) => `${line.id}|${line.ur_host}:${line.ur_port}`;

function warmEvict(key, entry) {
  const pool = warmPools.get(key);
  if (!pool) return;
  const i = pool.indexOf(entry);
  if (i !== -1) pool.splice(i, 1);
}

function warmRefill(line) {
  if (!WARM_POOL || WARM_POOL_SIZE === 0) return;
  const key = warmKey(line);
  let pool = warmPools.get(key);
  if (!pool) { pool = []; warmPools.set(key, pool); }
  while (pool.length < WARM_POOL_SIZE) {
    const entry = { sock: null, bornAt: Date.now() };
    pool.push(entry); // reserve the slot before connecting
    const sock = tls.connect({ host: line.ur_host, port: line.ur_port, servername: require("net").isIP(line.ur_host) ? undefined : line.ur_host, autoSelectFamily: true }, () => {
      entry.sock = sock;
      entry.bornAt = Date.now();
    });
    entry.sock = sock;
    sock.on('error', () => { warmEvict(key, entry); sock.destroy(); });
    sock.on('close', () => warmEvict(key, entry));
    // A warm socket that never finishes its handshake must not pin a slot.
    sock.setTimeout(15000, () => { warmEvict(key, entry); sock.destroy(); });
  }
}

function warmAcquire(line) {
  if (!WARM_POOL || WARM_POOL_SIZE === 0) return null;
  const key = warmKey(line);
  const pool = warmPools.get(key);
  if (!pool) { warmRefill(line); return null; }
  const now = Date.now();
  for (let i = pool.length - 1; i >= 0; i--) {
    const e = pool[i];
    const s = e.sock;
    if (!s || s.destroyed || s.readableEnded || now - e.bornAt > WARM_MAX_AGE_MS) {
      pool.splice(i, 1);
      if (s) s.destroy();
      continue;
    }
    if (s.connecting) continue; // handshake still in flight
    pool.splice(i, 1);
    s.removeAllListeners('error');
    s.removeAllListeners('close');
    s.setTimeout(0);
    warmRefill(line);
    return s;
  }
  warmRefill(line);
  return null;
}

// Drop pools whose line vanished or rotated, refill the rest.
function warmSyncPools() {
  if (!WARM_POOL) return;
  const lines = allLines();
  const live = new Set(lines.map(warmKey));
  for (const [key, pool] of warmPools) {
    if (!live.has(key)) {
      for (const e of pool) if (e.sock) e.sock.destroy();
      warmPools.delete(key);
    }
  }
  for (const line of lines) warmRefill(line);
}
const warmSweeper = setInterval(warmSyncPools, 20000);
if (warmSweeper.unref) warmSweeper.unref();

// --- dialing ------------------------------------------------------------
// One dial attempt: TLS (warm socket if offered) + CONNECT. cb fires
// exactly once with (null, sock, rest) on success or (err) where
// err.kind is 'refused' | 'error' | 'close' | 'timeout'. cancel()
// destroys the attempt socket; a cancelled attempt never calls back.
function dialAttempt(line, host, port, cb) {
  let sock = warmAcquire(line);
  let done = false;
  let cancelled = false;
  const finish = (err, rest) => {
    if (done) return;
    done = true;
    if (err) { sock.destroy(); cb(err); return; }
    sock.removeAllListeners('data');
    cb(null, sock, rest);
  };
  const fail = (kind, msg) => { const e = new Error(msg); e.kind = kind; finish(e); };
  // The UR edge speaks IPv4 only: an IPv6 CONNECT target gets HTTP 400 and
  // stalls the client's happy-eyeballs attempt. Refuse it locally and fast so
  // the client falls back to the IPv4 address immediately.
  if (host.includes(':')) {
    const e = new Error('IPv6 target not supported');
    e.kind = 'refused';
    cb(e);
    return;
  }
  const sendConnect = () => {
    if (!cancelled && !done) {
      sock.write(`CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\nProxy-Connection: keep-alive\r\n\r\n`);
    }
  };
  if (sock) {
    sendConnect();
  } else {
    sock = tls.connect({ host: line.ur_host, port: line.ur_port, servername: require("net").isIP(line.ur_host) ? undefined : line.ur_host, autoSelectFamily: true }, sendConnect);
  }
  let resp = Buffer.alloc(0);
  sock.on('data', (d) => {
    if (done || cancelled) return;
    resp = Buffer.concat([resp, d]);
    const idx = resp.indexOf('\r\n\r\n');
    if (idx === -1) { if (resp.length > 8192) fail('error', 'bad proxy resp'); return; }
    const head = resp.subarray(0, idx).toString('latin1');
    if (!/^HTTP\/1\.[01] 200/.test(head)) {
      console.log('proxy refused:', head.split('\r\n')[0]);
      fail('refused', 'proxy refused');
      return;
    }
    finish(null, resp.subarray(idx + 4));
  });
  sock.on('error', (e) => { if (!done && !cancelled) { console.log('dial error:', e.message); fail('error', e.message); } });
  sock.on('close', () => { if (!done && !cancelled) { console.log('dial closed before CONNECT response from', line.ur_host); fail('close', 'proxy closed'); } });
  sock.setTimeout(DIAL_TIMEOUT_MS, () => { if (!done && !cancelled) { console.log('dial timeout to', line.ur_host); fail('timeout', 'proxy timeout'); } });
  return {
    cancel() {
      if (done) return;
      cancelled = true;
      done = true;
      sock.destroy();
    },
  };
}

// Logical dial: hedged attempts staggered by DIAL_HEDGE_MS, first
// success wins. Self-heal accounting is per logical dial: success
// resets, any refusal (edge reachable) resets without counting, and
// only an all-attempts failure counts once toward the threshold.
const lastRealDialAt = new Map(); // line.id -> ms, real (non-probe) dials only

function dialViaProxy(line, host, port, cb, isProbe) {
  const dialT0 = Date.now();
  const maxAttempts = DIAL_RACE ? DIAL_MAX_ATTEMPTS : 1;
  const attempts = [];
  let launched = 0;
  let settled = 0;
  let reachable = false;
  let lastKind = 'error';
  let finished = false;
  let hedgeTimer = null;

  const finishAll = (err, sock, rest) => {
    if (finished) return;
    finished = true;
    if (hedgeTimer) clearTimeout(hedgeTimer);
    for (const a of attempts) a.cancel();
    if (!isProbe) lastRealDialAt.set(line.id, Date.now());
    if (!err) {
      noteDialSuccess(Date.now() - dialT0);
      cb(null, sock, rest);
      return;
    }
    if (reachable) noteDialReachable();
    else noteDialFailure(lastKind, Date.now() - dialT0);
    cb(err);
  };

  const failNow = () => {
    const e = new Error(reachable ? 'proxy refused' : 'proxy dial failed');
    e.kind = reachable ? 'refused' : lastKind;
    finishAll(e);
  };

  const launch = () => {
    if (finished || launched >= maxAttempts) return;
    launched += 1;
    const attempt = dialAttempt(line, host, port, (err, sock, rest) => {
      settled += 1;
      if (finished) { if (sock) sock.destroy(); return; }
      if (!err) { finishAll(null, sock, rest); return; }
      if (err.kind === 'refused') reachable = true;
      else lastKind = err.kind || 'error';
      // The UR edge answers 504 when the residential exit cannot open the
      // tunnel right now. That is transient, so keep retrying with fresh
      // attempts until the dial budget runs out instead of giving up after
      // three slow rounds.
      const withinBudget = Date.now() - dialT0 < DIAL_BUDGET_MS;
      if (launched < maxAttempts && withinBudget) {
        if (hedgeTimer) clearTimeout(hedgeTimer);
        hedgeTimer = setTimeout(() => { hedgeTimer = null; launch(); }, DIAL_HEDGE_MS);
      } else if (settled >= launched) {
        failNow();
      }
    });
    attempts.push(attempt);
  };
  launch();
}

// --- line health, fastest-line selection & in-connection failover --------
const lineHealth = new Map(); // line.id -> {ok, ms, samples, fails, lastOkAt, lastProbeAt}
function healthOf(line) {
  let h = lineHealth.get(line.id);
  if (!h) { h = { ok: true, ms: 0, samples: 0, fails: 0, lastOkAt: 0, lastProbeAt: 0 }; lineHealth.set(line.id, h); }
  return h;
}
function recordProbe(line, ok, ms) {
  const h = healthOf(line);
  h.lastProbeAt = Date.now();
  if (ok) {
    h.ok = true; h.samples += 1;
    h.ms = h.samples === 1 ? ms : Math.round(h.ms * 0.6 + ms * 0.4);
    h.lastOkAt = h.lastProbeAt; h.fails = 0;
  } else {
    h.fails = Math.min(99, h.fails + 1);
    if (h.samples === 0 || h.fails >= 2) h.ok = false;
  }
}
function markDialResult(line, ok, kind) {
  const h = healthOf(line);
  if (ok) { h.fails = 0; h.ok = true; return; }
  if (kind === 'refused') return; // edge reachable, target-side refusal
  h.fails = Math.min(99, h.fails + 1);
  if (h.fails >= 2) h.ok = false;
}
function orderLines(pool) {
  return [...pool].sort((a, b) => {
    const ha = healthOf(a), hb = healthOf(b);
    if (ha.ok !== hb.ok) return ha.ok ? -1 : 1;
    const ma = ha.samples ? ha.ms : 1e9;
    const mb = hb.samples ? hb.ms : 1e9;
    if (ma !== mb) return ma - mb;
    return String(a.id || '').localeCompare(String(b.id || ''));
  });
}
// Try the best line first; on a hard failure fall through to the next
// healthy line within the same client connection.
function dialWithFallback(cands, host, port, cb) {
  if (!cands.length) { cb(Object.assign(new Error('no line'), { kind: 'error' })); return; }
  let i = 0, lastErr = null;
  const next = () => {
    if (i >= cands.length) { cb(lastErr); return; }
    const line = cands[i++];
    dialViaProxy(line, host, port, (err, sock, rest) => {
      if (!err) { markDialResult(line, true); cb(null, sock, rest, line); return; }
      lastErr = err;
      markDialResult(line, false, err && err.kind);
      next();
    });
  };
  next();
}
// Lightweight latency probe: TLS to the UR edge -> CONNECT gstatic:80 ->
// GET /generate_204. Measures the real dial path without touching the
// self-heal watchdog. Resolves (ok, elapsedMs).
function probeLine(line, cb) {
  const t0 = Date.now();
  let done = false, state = 0, buf = Buffer.alloc(0);
  const sock = tls.connect({ host: line.ur_host, port: line.ur_port, servername: require("net").isIP(line.ur_host) ? undefined : line.ur_host, autoSelectFamily: true }, () => {
    sock.write('CONNECT www.gstatic.com:80 HTTP/1.1\r\nHost: www.gstatic.com:80\r\nProxy-Connection: keep-alive\r\n\r\n');
  });
  const finish = (ok) => {
    if (done) return; done = true; clearTimeout(timer);
    try { sock.destroy(); } catch {}
    cb(ok, Date.now() - t0);
  };
  const timer = setTimeout(() => finish(false), AUTO_PROBE_TIMEOUT_MS);
  sock.on('data', (d) => {
    if (done) return;
    buf = Buffer.concat([buf, d]);
    if (state === 0) {
      const idx = buf.indexOf('\r\n\r\n');
      if (idx < 0) return;
      const head = buf.subarray(0, idx).toString('latin1');
      if (!/^HTTP\/1\.[01] 200/.test(head)) return finish(false);
      state = 1; buf = buf.subarray(idx + 4);
      sock.write('GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n');
    }
    if (state === 1 && /HTTP\/1\.[01] 204/.test(buf.toString('latin1'))) finish(true);
  });
  sock.on('error', () => finish(false));
  sock.on('close', () => finish(false));
}
const lastBestByPath = new Map();
function reportBest() {
  for (const [p, pool] of Object.entries(LINES)) {
    if (!pool || !pool.length) continue;
    const best = orderLines(pool)[0];
    const h = healthOf(best);
    const label = best.id + (h.samples ? ` ${h.ms}ms` : '') + (h.ok ? '' : ' (unhealthy)');
    const prev = lastBestByPath.get(p);
    if (prev !== label) {
      lastBestByPath.set(p, label);
      if (prev) console.log(`auto: best ${p} -> ${label}`);
    }
  }
}
const healthProbeInFlight = new Set();
function healthProbeOnce() {
  for (const line of allLines()) {
    const key = warmKey(line);
    if (healthProbeInFlight.has(key)) continue;
    healthProbeInFlight.add(key);
    probeLine(line, (ok, ms) => {
      healthProbeInFlight.delete(key);
      recordProbe(line, ok, ms);
      if (!ok) console.log(`auto probe fail ${line.id} ${ms}ms`);
      reportBest();
    });
  }
}

wss.on('connection', (ws, req) => {
  ws.isAlive = true;
  ws.on('pong', () => { ws.isAlive = true; });
  const pool = req._pool || [];
  let buf = Buffer.alloc(0);
  let remote = null;
  let headerDone = false;
  let resumeTimer = null;
  let bytesUp = 0, bytesDown = 0, tOpen = 0, loggedHost = '';

  function logClose() {
    if (!tOpen || !loggedHost) return;
    const ms = Date.now() - tOpen;
    if (bytesDown === 0 || ms > 3000) {
      console.log('conn done', loggedHost, 'up=' + bytesUp, 'down=' + bytesDown, ms + 'ms');
    }
    tOpen = 0;
  }

  function fail() { logClose(); try { ws.close(); } catch {} if (remote) remote.destroy(); }

  ws.on('message', (data) => {
    const chunk = Buffer.isBuffer(data) ? data : Buffer.from(data);
    if (headerDone) {
      bytesUp += chunk.length;
      if (remote && remote.writable) {
        if (!remote.write(chunk) && ws._socket) {
          // Upstream is slower than the client: pause reads until drain.
          try { ws._socket.pause(); } catch {}
          remote.once('drain', () => { try { ws._socket.resume(); } catch {} });
        }
      }
      return;
    }
    buf = Buffer.concat([buf, chunk]);
    if (buf.length > 65536) return fail(); // header never completes: drop
    if (buf.length < 18) return;
    if (buf[0] !== 0) return fail();
    const matched = pool.filter((l) => buf.subarray(1, 17).equals(l.uuidBuf));
    if (!matched.length) return fail();
    req._matched = matched;
    const addonLen = buf[17];
    const base = 18 + addonLen;
    if (buf.length < base + 4) return;
    const cmd = buf[base];
    if (cmd !== 1) return fail(); // TCP only
    const port = buf.readUInt16BE(base + 1);
    const addrType = buf[base + 3];
    let host, headerEnd;
    if (addrType === 1) {
      if (buf.length < base + 8) return;
      host = [...buf.subarray(base + 4, base + 8)].join('.');
      headerEnd = base + 8;
    } else if (addrType === 2) {
      if (buf.length < base + 5) return;
      const len = buf[base + 4];
      if (buf.length < base + 5 + len) return;
      host = buf.subarray(base + 5, base + 5 + len).toString('utf8');
      headerEnd = base + 5 + len;
    } else if (addrType === 3) {
      if (buf.length < base + 20) return;
      const parts = [];
      for (let i = 0; i < 8; i++) parts.push(buf.readUInt16BE(base + 4 + i * 2).toString(16));
      host = parts.join(':');
      headerEnd = base + 20;
    } else return fail();

    headerDone = true;
    const rest = buf.subarray(headerEnd);
    const candidates = orderLines(req._matched || matched);
    console.log('vless conn', candidates.map((l) => l.id).join(','), '->', host + ':' + port, 'best=' + candidates[0].id);
    dialWithFallback(candidates, host, port, (err, sock, proxyRest, usedLine) => {
      if (err) {
        console.log('dial fail', candidates[0].id, host + ':' + port, err && err.kind, err && err.message);
        return fail();
      }
      console.log('dial ok', usedLine.id);
      bytesUp = 0; bytesDown = 0; tOpen = Date.now(); loggedHost = host + ':' + port;
      remote = sock;
      remote.setTimeout(0);
      try { remote.setNoDelay(true); } catch {}
      ws.send(Buffer.from([0, 0]));
      if (proxyRest && proxyRest.length && ws.readyState === ws.OPEN) ws.send(proxyRest);
      if (rest.length) remote.write(rest);
      remote.on('data', (d) => {
        if (ws.readyState !== ws.OPEN) return;
        bytesDown += d.length;
        ws.send(d);
        if (ws.bufferedAmount > 1024 * 1024) {
          // Client is slower than upstream: pause until it catches up.
          remote.pause();
          if (!resumeTimer) {
            resumeTimer = setInterval(() => {
              if (ws.readyState !== ws.OPEN || ws.bufferedAmount < 256 * 1024) {
                clearInterval(resumeTimer);
                resumeTimer = null;
                if (remote && !remote.destroyed) remote.resume();
              }
            }, 200);
          }
        }
      });
      remote.on('error', fail);
      remote.on('close', () => { try { ws.close(); } catch {} });
    });
  });

  ws.on('close', () => { logClose(); if (resumeTimer) clearInterval(resumeTimer); if (remote) remote.destroy(); });
  ws.on('error', fail);
});

// --- idle self-probe ----------------------------------------------------
// Synthetic dials through the exact production path (dialViaProxy:
// same hedged attempts, same timing, same watchdog accounting via
// noteDial*). A probe success destroys its socket immediately; no
// user-visible traffic is produced and the VLESS path is untouched.
// Purpose: when subscription routing bypasses this relay, real dials
// dry up and the degrade watchdog starves below its sample thresholds
// (Hostly 2026-12-12: chain 0/3 for rounds, window never reached
// >=15 dials). Probes guarantee the window always has samples.
const probeInFlight = new Set();
function selfProbeOnce() {
  if (selfHealExiting || SELFPROBE_MS === 0) return;
  const lines = allLines();
  if (!lines.length) return;
  const sep = SELFPROBE_TARGET.lastIndexOf(':');
  const host = SELFPROBE_TARGET.slice(0, sep);
  const port = Number(SELFPROBE_TARGET.slice(sep + 1)) || 443;
  for (const line of lines) {
    if (probeInFlight.has(line.id)) continue;
    // Idle gate: real traffic already feeds the watchdog; probes only
    // fill sample gaps on lines with no recent real dial.
    const lastReal = lastRealDialAt.get(line.id) || 0;
    if (Date.now() - lastReal < SELFPROBE_MS) continue;
    probeInFlight.add(line.id);
    const t0 = Date.now();
    dialViaProxy(line, host, port, (err, sock) => {
      probeInFlight.delete(line.id);
      if (!err && sock) {
        console.log(`selfprobe ok ${line.id} ${Date.now() - t0}ms`);
        sock.destroy();
      } else {
        console.log(`selfprobe fail ${line.id} kind=${err && err.kind} ${Date.now() - t0}ms`);
      }
    }, true);
  }
}
if (SELFPROBE_MS > 0) {
  const probeTimer = setInterval(selfProbeOnce, SELFPROBE_MS);
  if (probeTimer.unref) probeTimer.unref();
  // First probe shortly after boot so the window starts filling
  // before the uptime gate opens.
  setTimeout(selfProbeOnce, Math.min(SELFPROBE_MS, 5000));
}

// --- UR network auto-sync / auto-screen --------------------------------
// Free UR accounts allow only ONE active proxy at a time. With UR_KEY set,
// this relay (a) discovers the account's currently active proxy at boot and
// maps it into the line pool, and (b) re-screens fresh US providers when the
// pool is dead/slow (or on a long interval), switching to the fastest clean
// residential exit and keeping the client's existing VLESS link working.
const urState = { running: false, lastCreateAt: 0, lastScreenAt: Date.now(), usedProviders: new Set() };

async function urApi(path, body, method) {
  const res = await fetch('https://api.bringyour.com' + path, {
    method: method || (body ? 'POST' : 'GET'),
    headers: { 'Authorization': 'Bearer ' + UR_KEY, 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(30000),
  });
  const text = await res.text();
  try { return JSON.parse(text); } catch { return { error: { message: 'non-json ' + res.status } }; }
}
function hostPortFromPcr(pcr) {
  if (pcr && pcr.https_proxy_url) {
    try {
      const u = new URL(pcr.https_proxy_url);
      if (u.hostname) return { host: u.hostname, port: Number(u.port) || pcr.https_proxy_port || 7149 };
    } catch {}
  }
  return null;
}
function activeAnchor() {
  return anchorOf(LINES['/ws-us']) || allLines()[0] || null;
}
async function syncActiveProxies() {
  if (!UR_KEY) return;
  try {
    const r = await urApi('/network/proxies', null, 'GET');
    const clients = r.clients || r.proxies || [];
    const anchor = activeAnchor();
    if (!anchor) return;
    for (const c of clients) {
      const pc = c.proxy_client || {};
      const hp = hostPortFromPcr(pc);
      if (!hp) continue;
      const id = 'ur-' + String(c.client_id || pc.proxy_id || '').slice(0, 8);
      const pool = LINES[anchor.path] || [];
      if (pool.some((l) => l.ur_host === hp.host && l.ur_port === hp.port)) continue;
      const line = { uuidBuf: anchor.uuidBuf, ur_host: hp.host, ur_port: hp.port, id, path: anchor.path, provider: null, auto: true };
      // A free account has exactly one active exit: drop config lines that
      // point at other (already removed) edges so we never waste dials or
      // health probes on them.
      const kept = pool.filter((l) => l.auto || l.ur_host === hp.host);
      LINES[anchor.path] = kept.concat([line]);
      console.log('auto: synced active proxy', id, hp.host + ':' + hp.port);
      try { warmSyncPools(); } catch {}
    }
  } catch (e) {
    console.log('auto: sync fail', e.message);
  }
}
function proxyHttpGet(proxyHost, proxyPort, targetHost, targetPort, reqPath, timeoutMs) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    let done = false, state = 0, buf = Buffer.alloc(0);
    const sock = tls.connect({ host: proxyHost, port: proxyPort, servername: require('net').isIP(proxyHost) ? undefined : proxyHost, autoSelectFamily: true }, () => {
      sock.write(`CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\nHost: ${targetHost}:${targetPort}\r\nProxy-Connection: keep-alive\r\n\r\n`);
    });
    const finish = (status, body) => {
      if (done) return; done = true; clearTimeout(timer);
      try { sock.destroy(); } catch {}
      resolve({ ok: status >= 200 && status < 400, status, body: body || '', ms: Date.now() - t0 });
    };
    const timer = setTimeout(() => finish(0, ''), timeoutMs || 12000);
    sock.on('data', (d) => {
      if (done) return;
      buf = Buffer.concat([buf, d]);
      if (state === 0) {
        const idx = buf.indexOf('\r\n\r\n');
        if (idx < 0) return;
        const head = buf.subarray(0, idx).toString('latin1');
        if (!/^HTTP\/1\.[01] 200/.test(head)) return finish(0, '');
        state = 1; buf = buf.subarray(idx + 4);
        sock.write(`GET ${reqPath} HTTP/1.1\r\nHost: ${targetHost}\r\nConnection: close\r\nUser-Agent: curl/8\r\n\r\n`);
      }
      if (state === 1) {
        const idx = buf.indexOf('\r\n\r\n');
        if (idx < 0) return;
        const head = buf.subarray(0, idx).toString('latin1');
        const m = /^HTTP\/1\.[01] (\d{3})/.exec(head);
        if (!m) return;
        const code = Number(m[1]);
        const body = buf.subarray(idx + 4).toString('utf8');
        if (code === 204) return finish(code, '');
        if (reqPath.startsWith('/json')) { if (body.includes('}')) return finish(code, body); }
        else if (body.length > 0) return finish(code, body);
      }
    });
    sock.on('error', () => finish(0, ''));
    sock.on('close', () => { if (!done) finish(state === 1 ? 200 : 0, buf.toString('utf8')); });
  });
}
async function testCandidatePcr(pcr) {
  const hp = hostPortFromPcr(pcr);
  if (!hp) return null;
  const ipRes = await proxyHttpGet(hp.host, hp.port, 'ip-api.com', 80, '/json/?fields=status,countryCode,city,isp,query,proxy,hosting,mobile', 15000);
  if (!ipRes.ok) return null;
  let info = null;
  try { info = JSON.parse(ipRes.body); } catch {}
  if (!info || info.status !== 'success' || info.countryCode !== 'US') return null;
  if (info.hosting === true) return null; // ip-api's 'proxy' flag is noisy; hosting/geo is the gate
  // Three probes, keep the successes: a single hiccup should not reject a
  // good exit, but a jittery one (2 of 3 far slower than the best) should.
  const times = [];
  for (let i = 0; i < 3; i++) {
    const pr = await proxyHttpGet(hp.host, hp.port, 'www.gstatic.com', 80, '/generate_204', 10000);
    if (pr.ok && pr.status === 204) times.push(pr.ms);
  }
  if (times.length < 2) return null;
  const sorted = [...times].sort((a, b) => a - b);
  const median = sorted[Math.floor(sorted.length / 2)];
  if (sorted[sorted.length - 1] > Math.max(median * 3, median + 4000)) return null;
  return { ip: info.query, city: info.city || '', isp: info.isp || '', ms: median, host: hp.host, port: hp.port };
}
async function enumerateProviders(limit) {
  const out = [], seen = new Set();
  for (const city of US_CITIES) {
    let r;
    try { r = await urApi('/network/find-provider-locations', { query: city }); } catch { continue; }
    const locs = (r.locations || [])
      .filter((l) => l.location_type === 'city' && l.name === city && (l.provider_count || 0) > 0)
      .sort((a, b) => (b.provider_count || 0) - (a.provider_count || 0));
    if (!locs.length) continue;
    const r2 = await urApi('/network/find-providers2', { specs: [{ location_id: locs[0].location_id }], count: 10, rank_mode: 'quality' });
    for (const p of (r2.providers || [])) {
      if (!p.client_id || seen.has(p.client_id)) continue;
      seen.add(p.client_id);
      out.push({ client_id: p.client_id, city, tier: p.tier || 99, est_bps: p.estimated_bytes_per_second || 0 });
    }
    if (out.length >= limit * 3) break;
  }
  out.sort((a, b) => a.tier - b.tier || b.est_bps - a.est_bps);
  return out;
}
async function urCreateProxy(providerId) {
  const wait = 13500 - (Date.now() - urState.lastCreateAt);
  if (wait > 0) await new Promise((r) => setTimeout(r, wait));
  urState.lastCreateAt = Date.now();
  const r = await urApi('/network/auth-client', { proxy_config: { initial_device_state: { location: { connect_location_id: { client_id: providerId } } } } });
  if (r.error || !r.client_id) return { error: r.error || 'no client' };
  return { clientId: r.client_id, pcr: r.proxy_config_result || {} };
}
async function urRemoveAll() {
  const r = await urApi('/network/proxies', null, 'GET');
  let removed = 0;
  for (const p of (r.clients || r.proxies || [])) {
    if (p.client_id) { await urApi('/network/remove-client', { client_id: p.client_id }); removed += 1; }
  }
  if (removed) await new Promise((res) => setTimeout(res, 1200));
}
async function autoScreen(reason) {
  if (urState.running || !UR_KEY || !AUTO_SCREEN) return;
  const anchor = activeAnchor();
  if (!anchor) return;
  urState.running = true;
  console.log('auto screen: start reason=' + reason);
  try {
    const pool = LINES[anchor.path] || [];
    const incumbent = orderLines(pool)[0];
    const incHealth = incumbent ? healthOf(incumbent) : null;
    const incOk = !!(incHealth && incHealth.ok && incHealth.samples && Date.now() - incHealth.lastProbeAt < AUTO_PROBE_MS * 3);
    const incMs = incOk ? incHealth.ms : Infinity;
    const incProvider = incumbent && incumbent.provider;
    const skip = new Set(pool.map((l) => l.provider).filter(Boolean));
    const cands = (await enumerateProviders(AUTO_SCREEN_MAX_CANDIDATES * 2))
      .filter((c) => !skip.has(c.client_id))
      .slice(0, AUTO_SCREEN_MAX_CANDIDATES);
    console.log(`auto screen: incumbent=${incumbent ? incumbent.id : 'none'} ok=${incOk} ms=${incOk ? incMs : '-'} candidates=${cands.length}`);
    let chosen = null;
    let fallback = null; // best tested candidate that lost to the incumbent
    for (const cand of cands) {
      await urRemoveAll();
      let cr = await urCreateProxy(cand.client_id);
      if (cr.error && cr.error.client_limit_exceeded) {
        await urRemoveAll();
        cr = await urCreateProxy(cand.client_id);
      }
      urState.usedProviders.add(cand.client_id);
      if (cr.error) {
        console.log('auto screen: create fail', cand.client_id.slice(0, 8), cand.city, JSON.stringify(cr.error).slice(0, 120));
        continue;
      }
      const tested = await testCandidatePcr(cr.pcr);
      if (!tested) {
        console.log('auto screen: reject', cand.client_id.slice(0, 8), cand.city, 'quality/latency');
        await urApi('/network/remove-client', { client_id: cr.clientId });
        continue;
      }
      console.log(`auto screen: candidate ${cand.city} exit=${tested.ip} ${tested.ms}ms ${tested.isp}`);
      // switch if incumbent is dead/slow, or candidate is >=20% faster
      if (!incOk || tested.ms <= incMs * 0.8) { chosen = { cand, cr, tested }; break; }
      if (!fallback || tested.ms < fallback.tested.ms) fallback = { cand, tested };
      await urApi('/network/remove-client', { client_id: cr.clientId });
    }
    if (!chosen && !incProvider && fallback) {
      // No incumbent provider recorded (it came from an earlier sync, so it
      // cannot be recreated) and nothing beat it: at least put the best
      // tested candidate back instead of leaving the account with no exit.
      console.log('auto screen: restoring best candidate', fallback.cand.client_id.slice(0, 8), fallback.tested.ms + 'ms');
      await urRemoveAll();
      const cr = await urCreateProxy(fallback.cand.client_id);
      if (!cr.error) chosen = { cand: fallback.cand, cr, tested: fallback.tested };
    }
    if (!chosen && incProvider) {
      console.log('auto screen: no faster clean candidate, restoring incumbent provider');
      await urRemoveAll();
      const cr = await urCreateProxy(incProvider);
      if (!cr.error) {
        const tested = await testCandidatePcr(cr.pcr);
        if (tested) chosen = { cand: { client_id: incProvider, city: 'restore' }, cr, tested };
      }
    }
    if (chosen) {
      const hp = hostPortFromPcr(chosen.cr.pcr) || { host: chosen.tested.host, port: chosen.tested.port };
      const id = 'auto-' + String(chosen.cand.client_id).slice(0, 8);
      const line = { uuidBuf: anchor.uuidBuf, ur_host: hp.host, ur_port: hp.port, id, path: anchor.path, provider: chosen.cand.client_id, auto: true };
      const now = Date.now();
      const curPool = LINES[anchor.path] || pool;
      for (const l of curPool) {
        const h = healthOf(l);
        // proxies removed on this account: mark same-edge/stale static lines unhealthy
        if (l.ur_host === line.ur_host && l.ur_port === line.ur_port) { h.ok = true; h.fails = 0; }
        else if (l.auto || l.ur_host === (incumbent && incumbent.ur_host)) { h.ok = false; h.fails = 99; }
      }
      LINES[anchor.path] = curPool.filter((l) => l.id !== line.id && !(l.auto && l.ur_host !== hp.host)).concat([line]);
      const h = healthOf(line);
      h.ok = true; h.ms = chosen.tested.ms; h.samples = 1; h.fails = 0; h.lastOkAt = now; h.lastProbeAt = now;
      urState.lastScreenAt = now;
      lastBestByPath.delete(anchor.path);
      console.log(`auto screen: switched ${line.id} exit=${chosen.tested.ip} city=${chosen.tested.city} latency=${chosen.tested.ms}ms`);
      try { warmSyncPools(); } catch {}
      reportBest();
    } else {
      console.log('auto screen: no acceptable candidate');
    }
  } catch (e) {
    console.log('auto screen: error', e.message);
  } finally {
    urState.running = false;
  }
}
let autoBadStreak = 0;
function autoWatch() {
  if (!UR_KEY || !AUTO_SCREEN || urState.running) return;
  const lines = allLines();
  if (!lines.length) return;
  const fresh = lines.filter((l) => { const h = healthOf(l); return h.samples > 0 && Date.now() - h.lastProbeAt < AUTO_PROBE_MS * 3 + 10000; });
  const healthy = fresh.filter((l) => healthOf(l).ok);
  const best = healthy.length ? orderLines(healthy)[0] : null;
  const bad = !best || healthOf(best).ms > AUTO_SLOW_MS;
  if (bad) autoBadStreak += 1; else autoBadStreak = 0;
  if (autoBadStreak >= 2) {
    autoBadStreak = 0;
    console.log('auto screen: degraded detected', best ? `best=${best.id} ${healthOf(best).ms}ms` : 'no healthy line');
    autoScreen('degraded');
    return;
  }
  if (AUTO_SCREEN_INTERVAL_MS > 0 && Date.now() - urState.lastScreenAt > AUTO_SCREEN_INTERVAL_MS) {
    const inc = orderLines(lines).find((l) => l.provider);
    if (inc) { console.log('auto screen: scheduled check'); autoScreen('scheduled'); }
    else urState.lastScreenAt = Date.now();
  }
}
if (UR_KEY) {
  syncActiveProxies();
  const syncTimer = setInterval(syncActiveProxies, 5 * 60 * 1000);
  if (syncTimer.unref) syncTimer.unref();
}
if (AUTO_PROBE_MS > 0) {
  const hpTimer = setInterval(healthProbeOnce, AUTO_PROBE_MS);
  if (hpTimer.unref) hpTimer.unref();
  setTimeout(healthProbeOnce, 4000);
  const awStart = setTimeout(() => {
    autoWatch();
    const awTimer = setInterval(autoWatch, AUTO_PROBE_MS);
    if (awTimer.unref) awTimer.unref();
  }, 12000);
}

server.listen(PORT, '0.0.0.0', () => console.log('listening on', PORT));
