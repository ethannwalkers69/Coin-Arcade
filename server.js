'use strict';
/*
 * COIN ARCADE v2 — backend. Virtual coins only: no deposits, withdrawals or cash value.
 *
 * ENVIRONMENT
 *   DATABASE_URL    (required)  Neon connection string
 *   SESSION_SECRET  (required in production) 32+ random characters
 *   NODE_ENV        "production" on Render (enables Secure cookies)
 *   ADMIN_USERNAME  (optional)  an ALREADY REGISTERED account to mark as admin at startup.
 *                   There is no admin UI in this version; only users.role is set.
 *   PORT            provided by Render
 *
 * DATABASE SCHEMA (created automatically; safe to run repeatedly)
 *   users               account, scrypt password hash, role, xp
 *   sessions            HMAC of the cookie token, CSRF token, expiry
 *   wallets             one integer balance per user, CHECK >= 0
 *   wallet_transactions append-only ledger of every balance change
 *   daily_rewards       last claim time (24h cooldown)
 *   idempotency_keys    stored responses so a repeated request cannot settle twice
 *   game_rounds         server-held state of Lucky 9, Hi-Lo, Dama and Unggoy-unggoyan games
 *   color_rounds        shared Color Game rounds (seed, hash, dice)
 *   color_bets          one bet per user per color per round
 *   game_history        finished games; "ref" is UNIQUE so a round is recorded once
 */

const express = require('express');
const crypto = require('crypto');
const path = require('path');
const { Pool, types } = require('pg');

types.setTypeParser(20, Number); // BIGINT -> Number (balances stay far below 2^53)

const PROD = process.env.NODE_ENV === 'production';
const PORT = process.env.PORT || 3000;
const { DATABASE_URL } = process.env;
if (!DATABASE_URL) { console.error('DATABASE_URL is not set.'); process.exit(1); }
let SECRET = process.env.SESSION_SECRET;
if (!SECRET || SECRET.length < 32) {
  if (PROD) { console.error('SESSION_SECRET must be at least 32 characters.'); process.exit(1); }
  console.warn('SESSION_SECRET missing/short: using a temporary one (development only).');
  SECRET = crypto.randomBytes(32).toString('hex');
}

/* ───────────────────────────── Database ───────────────────────────── */
const localDb = /@(localhost|127\.0\.0\.1)[:/]|sslmode=disable/.test(DATABASE_URL);
const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: localDb ? false : { rejectUnauthorized: true },
  max: 8,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 15000, // Neon may need a few seconds to wake up
});
pool.on('error', (e) => console.error('Idle database client error:', e.message));

const q = (text, params) => pool.query(text, params);

/** Run fn inside one transaction; any thrown error rolls everything back. */
async function tx(fn) {
  const client = await pool.connect();
  let broken = false;
  try {
    await client.query('BEGIN');
    const out = await fn(client);
    await client.query('COMMIT');
    return out;
  } catch (e) {
    try { await client.query('ROLLBACK'); } catch { broken = true; }
    throw e;
  } finally {
    client.release(broken);
  }
}

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS users (
     id SERIAL PRIMARY KEY, username VARCHAR(20) NOT NULL, password_hash TEXT NOT NULL,
     role VARCHAR(10) NOT NULL DEFAULT 'player', xp INTEGER NOT NULL DEFAULT 0,
     created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
  `CREATE UNIQUE INDEX IF NOT EXISTS users_username_ci ON users (lower(username))`,
  `CREATE TABLE IF NOT EXISTS sessions (
     token_hash CHAR(64) PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     csrf CHAR(48) NOT NULL, expires_at TIMESTAMPTZ NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS wallets (
     user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
     balance BIGINT NOT NULL CHECK (balance >= 0))`,
  `CREATE TABLE IF NOT EXISTS wallet_transactions (
     id BIGSERIAL PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     amount BIGINT NOT NULL, balance_after BIGINT NOT NULL, kind VARCHAR(30) NOT NULL,
     ref VARCHAR(80), created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
  `CREATE INDEX IF NOT EXISTS wt_user ON wallet_transactions (user_id, id DESC)`,
  `CREATE TABLE IF NOT EXISTS daily_rewards (
     user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, claimed_at TIMESTAMPTZ NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS idempotency_keys (
     user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, key VARCHAR(64) NOT NULL,
     action VARCHAR(20) NOT NULL, response TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
     PRIMARY KEY (user_id, key))`,
  `CREATE TABLE IF NOT EXISTS game_rounds (
     id SERIAL PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     game VARCHAR(20) NOT NULL, stake BIGINT NOT NULL DEFAULT 0, status VARCHAR(10) NOT NULL DEFAULT 'active',
     state TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
  `CREATE UNIQUE INDEX IF NOT EXISTS one_active_round ON game_rounds (user_id, game) WHERE status = 'active'`,
  `CREATE TABLE IF NOT EXISTS color_rounds (
     id BIGINT PRIMARY KEY, seed CHAR(64) NOT NULL, hash CHAR(64) NOT NULL, dice VARCHAR(40) NOT NULL,
     closes_at TIMESTAMPTZ NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS color_bets (
     id SERIAL PRIMARY KEY, round_id BIGINT NOT NULL REFERENCES color_rounds(id),
     user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, color VARCHAR(10) NOT NULL,
     stake BIGINT NOT NULL CHECK (stake > 0), payout BIGINT, settled BOOLEAN NOT NULL DEFAULT false,
     UNIQUE (round_id, user_id, color))`,
  `CREATE INDEX IF NOT EXISTS color_bets_open ON color_bets (round_id) WHERE NOT settled`,
  `CREATE TABLE IF NOT EXISTS game_history (
     id BIGSERIAL PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     game VARCHAR(20) NOT NULL, stake BIGINT NOT NULL, payout BIGINT NOT NULL, result VARCHAR(120) NOT NULL,
     ref VARCHAR(80) NOT NULL UNIQUE, created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
  `CREATE INDEX IF NOT EXISTS gh_user ON game_history (user_id, id DESC)`,
];

let dbReady = false;
async function initDatabase() {
  try {
    await tx(async (c) => {
      await c.query('SELECT pg_advisory_xact_lock(727001)'); // safe if two instances boot together
      for (const sql of SCHEMA) await c.query(sql);
      await c.query('DELETE FROM sessions WHERE expires_at < now()');
      await c.query("DELETE FROM idempotency_keys WHERE created_at < now() - interval '2 days'");
    });
    if (process.env.ADMIN_USERNAME) {
      const r = await q("UPDATE users SET role='admin' WHERE lower(username)=lower($1)", [process.env.ADMIN_USERNAME]);
      console.log(r.rowCount ? 'Admin role applied.' : 'ADMIN_USERNAME has no matching account yet.');
    }
    dbReady = true;
    console.log('Database ready.');
  } catch (e) {
    console.error('Database initialization failed, retrying in 5s:', e.message);
    setTimeout(initDatabase, 5000);
  }
}

/* ───────────────────────────── Helpers ───────────────────────────── */
class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
const wrap = (fn) => (req, res, next) => fn(req, res, next).catch(next);
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const hmac = (s) => crypto.createHmac('sha256', SECRET).update(s).digest('hex');

function toStake(value, min, max) {
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new HttpError(400, `Stake must be a whole number from ${min} to ${max} coins.`);
  }
  return value;
}

/** The only function that changes a balance. Always call it inside tx(). */
async function applyCoins(c, userId, amount, kind, ref) {
  const r = await c.query(
    'UPDATE wallets SET balance = balance + $2::bigint WHERE user_id=$1 AND balance + $2::bigint >= 0 RETURNING balance',
    [userId, amount]);
  if (!r.rowCount) throw new HttpError(400, 'Not enough coins.');
  const balance = r.rows[0].balance;
  await c.query('INSERT INTO wallet_transactions (user_id, amount, balance_after, kind, ref) VALUES ($1,$2,$3,$4,$5)',
    [userId, amount, balance, kind, ref]);
  return balance;
}

async function recordGame(c, userId, game, stake, payout, result, ref) {
  await c.query('INSERT INTO game_history (user_id, game, stake, payout, result, ref) VALUES ($1,$2,$3,$4,$5,$6)',
    [userId, game, stake, payout, result, ref]);
  await c.query('UPDATE users SET xp = xp + 10 WHERE id=$1', [userId]);
}

const getBalance = async (db, userId) =>
  (await db.query('SELECT balance FROM wallets WHERE user_id=$1', [userId])).rows[0].balance;

/** A repeated requestId returns the first response instead of running the action again. */
async function once(userId, requestId, action, fn) {
  if (typeof requestId !== 'string' || !/^[A-Za-z0-9-]{16,64}$/.test(requestId)) {
    throw new HttpError(400, 'Missing or invalid requestId.');
  }
  return tx(async (c) => {
    const ins = await c.query(
      'INSERT INTO idempotency_keys (user_id, key, action) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING',
      [userId, requestId, action]);
    if (!ins.rowCount) {
      const old = (await c.query('SELECT action, response FROM idempotency_keys WHERE user_id=$1 AND key=$2',
        [userId, requestId])).rows[0];
      if (old.action !== action) throw new HttpError(409, 'requestId was already used.');
      return { ...JSON.parse(old.response), replayed: true };
    }
    const out = await fn(c);
    await c.query('UPDATE idempotency_keys SET response=$3 WHERE user_id=$1 AND key=$2',
      [userId, requestId, JSON.stringify(out)]);
    return out;
  });
}

/* ───────────────────────────── Passwords & sessions ───────────────────────────── */
const SCRYPT = { N: 16384, r: 8, p: 1 };
const scrypt = (pw, salt) => new Promise((ok, no) =>
  crypto.scrypt(pw, salt, 64, SCRYPT, (e, k) => (e ? no(e) : ok(k))));
async function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  return `${salt}:${(await scrypt(pw, salt)).toString('hex')}`;
}
async function checkPassword(pw, stored) {
  const [salt, hex] = stored.split(':');
  return crypto.timingSafeEqual(await scrypt(pw, salt), Buffer.from(hex, 'hex'));
}
const DUMMY_HASH = `${'0'.repeat(32)}:${'0'.repeat(128)}`; // equalizes timing for unknown users

const COOKIE = 'arcade_sid';
const SESSION_DAYS = 7;
function readCookie(req, name) {
  for (const part of (req.headers.cookie || '').split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return v.join('=');
  }
  return null;
}
function setCookie(res, value, maxAge) {
  res.setHeader('Set-Cookie',
    `${COOKIE}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${PROD ? '; Secure' : ''}`);
}
async function startSession(req, res, userId) {
  const old = readCookie(req, COOKIE);
  if (old) await q('DELETE FROM sessions WHERE token_hash=$1', [hmac(old)]);
  const token = crypto.randomBytes(32).toString('hex');
  const csrf = crypto.randomBytes(24).toString('hex');
  await q(`INSERT INTO sessions (token_hash, user_id, csrf, expires_at)
           VALUES ($1,$2,$3, now() + interval '${SESSION_DAYS} days')`, [hmac(token), userId, csrf]);
  setCookie(res, token, SESSION_DAYS * 86400);
  return csrf;
}

/** Authentication + CSRF check for every state-changing request. */
const auth = wrap(async (req, res, next) => {
  const token = readCookie(req, COOKIE);
  const row = token && (await q(
    `SELECT s.csrf, s.token_hash, u.id, u.username, u.role FROM sessions s JOIN users u ON u.id=s.user_id
     WHERE s.token_hash=$1 AND s.expires_at > now()`, [hmac(token)])).rows[0];
  if (!row) throw new HttpError(401, 'Please log in.');
  if (req.method !== 'GET' && req.headers['x-csrf-token'] !== row.csrf) {
    throw new HttpError(403, 'Security token mismatch. Reload the page.');
  }
  req.user = row;
  next();
});

/* In-memory fixed-window rate limiter (suitable for a single Render instance). */
const buckets = new Map();
function limit(name, max, windowMs, keyFn = (req) => req.ip) {
  return (req, res, next) => {
    const key = `${name}:${keyFn(req)}`;
    const now = Date.now();
    let b = buckets.get(key);
    if (!b || b.reset < now) buckets.set(key, (b = { n: 0, reset: now + windowMs }));
    if (++b.n > max) return next(new HttpError(429, 'Too many requests. Please wait a moment.'));
    next();
  };
}
setInterval(() => { const t = Date.now(); for (const [k, b] of buckets) if (b.reset < t) buckets.delete(k); }, 60000).unref();
const actionLimit = limit('action', 90, 60000, (req) => req.user.id);

/* ───────────────────────────── Game rules ───────────────────────────── */
const START_COINS = 1000;
const DAILY_COINS = 500;

// Slot: 3 reels, one payline. Weights total 20 per reel.
const SLOT = {
  min: 10, max: 500,
  symbols: [
    { id: '🍒', weight: 6, triple: 8 },
    { id: '🍋', weight: 5, triple: 12 },
    { id: '🔔', weight: 4, triple: 20 },
    { id: '⭐', weight: 3, triple: 40 },
    { id: '💎', weight: 1, triple: 150 },
    { id: '7️⃣', weight: 1, triple: 300 },
  ],
  twoCherries: 1, // exactly two cherries, any position (stake returned); return is about 95%
};
const SLOT_TOTAL = SLOT.symbols.reduce((a, s) => a + s.weight, 0);
function slotPayoutMultiplier(reels) {
  if (reels[0] === reels[1] && reels[1] === reels[2]) return SLOT.symbols.find((s) => s.id === reels[0]).triple;
  return reels.filter((r) => r === '🍒').length === 2 ? SLOT.twoCherries : 0;
}
function slotReturnToPlayer() { // exact expected return, computed from the rules above
  let total = 0;
  for (const a of SLOT.symbols) for (const b of SLOT.symbols) for (const c of SLOT.symbols) {
    total += a.weight * b.weight * c.weight * slotPayoutMultiplier([a.id, b.id, c.id]);
  }
  return total / SLOT_TOTAL ** 3;
}
function spinReel() {
  let n = crypto.randomInt(SLOT_TOTAL);
  for (const s of SLOT.symbols) { if (n < s.weight) return s.id; n -= s.weight; }
}

// Color Game: three 6-color dice.
const COLOR = { colors: ['red', 'yellow', 'blue', 'green', 'white', 'pink'], min: 10, max: 500,
  cycleMs: 30000, betMs: 20000, settleGraceMs: 1500 };

// Lucky 9
const L9 = { min: 10, max: 500 };

// Perya Wheel: 24 slices, one spin. Slice values are total returns (stake included). Return = 23/24, about 95.8%.
const WHEEL = { min: 10, max: 500, slices: [10, 0, 1, 0, 2, 0, 1, 0, 3, 0, 1, 0, 2, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 0] };
const wheelReturnToPlayer = () => WHEEL.slices.reduce((a, m) => a + m, 0) / WHEEL.slices.length;

// Hi-Lo: guess if the next card is higher or lower (Ace low, ties lose). A correct guess pays edge / true probability,
// computed from the cards really left in the deck, so every offered guess returns about 98% on average (the small edge adds up over a long streak).
const HILO = { min: 10, max: 500, edge: 0.98, maxStreak: 10 };
const RANKS = ['A', '2', '3', '4', '5', '6', '7', '8', '9', '10', 'J', 'Q', 'K'];
const rankOf = (c) => RANKS.indexOf(c.r) + 1;
function hiloOdds(state) {
  const cur = rankOf(state.card), n = state.deck.length, out = {};
  for (const [name, test] of [['higher', (r) => r > cur], ['lower', (r) => r < cur]]) {
    const p = state.deck.filter((c) => test(rankOf(c))).length / n;
    const x = p ? Math.floor((HILO.edge / p) * 100) / 100 : 0;
    out[name] = x >= 1.05 ? { p, x } : null; // near-certain guesses are not offered
  }
  return out;
}
function newDeck() {
  const deck = [];
  for (const s of ['♠', '♥', '♦', '♣']) for (const r of ['A', '2', '3', '4', '5', '6', '7', '8', '9', '10', 'J', 'Q', 'K']) deck.push({ r, s });
  for (let i = deck.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    [deck[i], deck[j]] = [deck[j], deck[i]];
  }
  return deck;
}
const cardValue = (c) => (c.r === 'A' ? 1 : ['10', 'J', 'Q', 'K'].includes(c.r) ? 0 : Number(c.r));
const handValue = (h) => h.reduce((a, c) => a + cardValue(c), 0) % 10;
const isNatural = (h) => h.length === 2 && handValue(h) >= 8;

// Filipino Dama. Squares 0..63, red starts at the bottom and moves first.
const DIRS = [[-1, -1], [-1, 1], [1, -1], [1, 1]];
const inside = (r, c) => r >= 0 && r < 8 && c >= 0 && c < 8;
const owner = (p) => (p ? p.toLowerCase() : null);
const isKing = (p) => p === 'R' || p === 'B';

function newDamaBoard() {
  return Array.from({ length: 64 }, (_, i) => {
    const r = Math.floor(i / 8);
    if ((r + (i % 8)) % 2 === 0) return null;
    return r < 3 ? 'b' : r > 4 ? 'r' : null;
  });
}

/** All complete capture sequences starting at `from`. Captured pieces stay on the board until the move ends. */
function captureSequences(board, from) {
  const piece = board[from], me = owner(piece), out = [];
  const walk = (at, path, taken) => {
    let extended = false;
    for (const [dr, dc] of DIRS) {
      let r = Math.floor(at / 8) + dr, c = (at % 8) + dc;
      const empty = (i) => board[i] === null || i === from;
      if (isKing(piece)) while (inside(r, c) && empty(r * 8 + c)) { r += dr; c += dc; }
      if (!inside(r, c)) continue;
      const target = r * 8 + c;
      if (!board[target] || target === from || owner(board[target]) === me || taken.includes(target)) continue;
      r += dr; c += dc;
      while (inside(r, c) && empty(r * 8 + c)) {
        extended = true;
        walk(r * 8 + c, [...path, r * 8 + c], [...taken, target]);
        if (!isKing(piece)) break;
        r += dr; c += dc;
      }
    }
    if (!extended && taken.length) out.push({ from, path, captures: taken });
  };
  walk(from, [], []);
  return out;
}

/** Capture is mandatory, and the sequence capturing the most pieces must be taken. */
function legalMoves(board, turn) {
  const mine = board.map((p, i) => (owner(p) === turn ? i : -1)).filter((i) => i >= 0);
  const captures = mine.flatMap((i) => captureSequences(board, i));
  if (captures.length) {
    const most = Math.max(...captures.map((m) => m.captures.length));
    return captures.filter((m) => m.captures.length === most);
  }
  const moves = [];
  for (const from of mine) {
    const piece = board[from];
    for (const [dr, dc] of DIRS) {
      if (!isKing(piece) && dr !== (turn === 'r' ? -1 : 1)) continue;
      let r = Math.floor(from / 8) + dr, c = (from % 8) + dc;
      while (inside(r, c) && !board[r * 8 + c]) {
        moves.push({ from, path: [r * 8 + c], captures: [] });
        if (!isKing(piece)) break;
        r += dr; c += dc;
      }
    }
  }
  return moves;
}

function applyDamaMove(state, move) {
  const board = [...state.board];
  let piece = board[move.from];
  const wasMan = !isKing(piece);
  const to = move.path[move.path.length - 1];
  board[move.from] = null;
  for (const i of move.captures) board[i] = null;
  const lastRow = state.turn === 'r' ? 0 : 7;
  if (wasMan && Math.floor(to / 8) === lastRow) piece = piece.toUpperCase();
  board[to] = piece;
  const turn = state.turn === 'r' ? 'b' : 'r';
  const quiet = move.captures.length || wasMan ? 0 : state.quiet + 1;
  let winner = null;
  if (!legalMoves(board, turn).length) winner = state.turn;
  else if (quiet >= 40) winner = 'draw';
  return { board, turn, quiet, winner, version: state.version + 1, last: { from: move.from, path: move.path } };
}
const damaView = (s) => ({ ...s, moves: s.winner ? [] : legalMoves(s.board, s.turn) });

/* ───────────────────────────── App ───────────────────────────── */
const app = express();
app.set('trust proxy', 1); // Render terminates TLS in front of the app
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('Content-Security-Policy',
    "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; " +
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'");
  if (PROD) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
  if (req.path.startsWith('/api/')) res.setHeader('Cache-Control', 'no-store');
  next();
});
app.use(express.json({ limit: '10kb' }));
app.use((req, res, next) => {
  if (!req.body) req.body = {};
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    // Cross-site forms cannot send JSON without a CORS preflight, which is never granted.
    if (!String(req.headers['content-type'] || '').startsWith('application/json')) {
      return next(new HttpError(415, 'JSON required.'));
    }
  }
  next();
});

// Only index.html is served; server.js and package.json are never exposed.
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));

app.get('/api/health', wrap(async (req, res) => {
  try {
    await q('SELECT 1');
    res.status(dbReady ? 200 : 503).json({ ok: dbReady, database: dbReady ? 'connected' : 'initializing' });
  } catch (e) {
    console.error('Health check failed:', e.message);
    res.status(503).json({ ok: false, database: 'unreachable' });
  }
}));

app.use((req, res, next) =>
  next(!dbReady && req.path.startsWith('/api/') ? new HttpError(503, 'The server is starting. Try again shortly.') : undefined));

/* ── Accounts ── */
function credentials(body) {
  const { username, password } = body;
  if (typeof username !== 'string' || !/^[A-Za-z0-9_]{3,20}$/.test(username)) {
    throw new HttpError(400, 'Username: 3–20 letters, numbers or underscores.');
  }
  if (typeof password !== 'string' || password.length < 8 || password.length > 100) {
    throw new HttpError(400, 'Password: 8–100 characters.');
  }
  return { username, password };
}

app.post('/api/register', limit('register', 8, 3600000), wrap(async (req, res) => {
  const { username, password } = credentials(req.body);
  const hash = await hashPassword(password);
  const id = await tx(async (c) => {
    const r = await c.query(
      'INSERT INTO users (username, password_hash) VALUES ($1,$2) ON CONFLICT DO NOTHING RETURNING id', [username, hash]);
    if (!r.rowCount) throw new HttpError(409, 'That username is taken.');
    const userId = r.rows[0].id;
    await c.query('INSERT INTO wallets (user_id, balance) VALUES ($1, 0)', [userId]);
    await applyCoins(c, userId, START_COINS, 'welcome_bonus', 'register');
    return userId;
  });
  res.status(201).json({ csrf: await startSession(req, res, id) });
}));

app.post('/api/login',
  limit('login-ip', 20, 900000),
  limit('login-user', 10, 900000, (req) => `${req.ip}:${String(req.body.username).toLowerCase().slice(0, 20)}`),
  wrap(async (req, res) => {
    const { username, password } = credentials(req.body);
    const user = (await q('SELECT id, password_hash FROM users WHERE lower(username)=lower($1)', [username])).rows[0];
    const good = await checkPassword(password, user ? user.password_hash : DUMMY_HASH);
    if (!user || !good) throw new HttpError(401, 'Wrong username or password.');
    res.json({ csrf: await startSession(req, res, user.id) });
  }));

app.post('/api/logout', auth, wrap(async (req, res) => {
  await q('DELETE FROM sessions WHERE token_hash=$1', [req.user.token_hash]);
  setCookie(res, '', 0);
  res.json({ ok: true });
}));

app.get('/api/me', auth, wrap(async (req, res) => {
  const id = req.user.id;
  const u = (await q(`SELECT u.username, u.role, u.xp, u.created_at, w.balance, d.claimed_at
    FROM users u JOIN wallets w ON w.user_id=u.id LEFT JOIN daily_rewards d ON d.user_id=u.id WHERE u.id=$1`, [id])).rows[0];
  const stats = (await q(`SELECT game, COUNT(*)::int AS played,
      (COUNT(*) FILTER (WHERE payout > stake))::int AS won,
      COALESCE(SUM(payout - stake),0)::bigint AS net
    FROM game_history WHERE user_id=$1 GROUP BY game ORDER BY game`, [id])).rows;
  const nextReward = u.claimed_at ? new Date(u.claimed_at).getTime() + 86400000 : 0;
  res.json({
    csrf: req.user.csrf,
    user: { username: u.username, role: u.role, xp: u.xp, level: Math.floor(u.xp / 100) + 1, createdAt: u.created_at },
    balance: u.balance,
    reward: { amount: DAILY_COINS, availableInMs: Math.max(0, nextReward - Date.now()) },
    stats,
  });
}));

/* ── Wallet, history, leaderboard ── */
app.post('/api/daily-reward', auth, actionLimit, wrap(async (req, res) => {
  const balance = await tx(async (c) => {
    // The conditional upsert locks the row, so parallel claims cannot both succeed.
    const r = await c.query(`INSERT INTO daily_rewards (user_id, claimed_at) VALUES ($1, now())
      ON CONFLICT (user_id) DO UPDATE SET claimed_at = now()
      WHERE daily_rewards.claimed_at <= now() - interval '24 hours' RETURNING user_id`, [req.user.id]);
    if (!r.rowCount) throw new HttpError(409, 'Daily reward already claimed. Come back later.');
    return applyCoins(c, req.user.id, DAILY_COINS, 'daily_reward', 'daily');
  });
  res.json({ balance, amount: DAILY_COINS });
}));

const PAGE = 15;
const pageOf = (req) => Math.min(Math.max(parseInt(req.query.page, 10) || 1, 1), 1000);
const paged = (rows, page) => ({ rows: rows.slice(0, PAGE), page, hasMore: rows.length > PAGE });

app.get('/api/wallet', auth, wrap(async (req, res) => {
  const page = pageOf(req);
  const rows = (await q(`SELECT amount, balance_after, kind, created_at FROM wallet_transactions
    WHERE user_id=$1 ORDER BY id DESC LIMIT $2 OFFSET $3`, [req.user.id, PAGE + 1, (page - 1) * PAGE])).rows;
  res.json(paged(rows, page));
}));

app.get('/api/history', auth, wrap(async (req, res) => {
  const page = pageOf(req);
  const rows = (await q(`SELECT game, stake, payout, result, created_at FROM game_history
    WHERE user_id=$1 ORDER BY id DESC LIMIT $2 OFFSET $3`, [req.user.id, PAGE + 1, (page - 1) * PAGE])).rows;
  res.json(paged(rows, page));
}));

// Ranked by net coins won (payouts minus stakes) in every coin game; Dama and Unggoy-unggoyan use no coins.
app.get('/api/leaderboard', auth, wrap(async (req, res) => {
  const page = pageOf(req);
  const rows = (await q(`SELECT u.username, SUM(h.payout - h.stake)::bigint AS net, COUNT(*)::int AS played
    FROM game_history h JOIN users u ON u.id=h.user_id WHERE h.game NOT IN ('dama','unggoy')
    GROUP BY u.id, u.username ORDER BY net DESC, u.id LIMIT $1 OFFSET $2`, [PAGE + 1, (page - 1) * PAGE])).rows;
  res.json({ ...paged(rows, page), pageSize: PAGE });
}));

app.get('/api/rules', (req, res) => res.json({
  slot: { min: SLOT.min, max: SLOT.max, symbols: SLOT.symbols, twoCherries: SLOT.twoCherries, rtp: slotReturnToPlayer() },
  color: { colors: COLOR.colors, min: COLOR.min, max: COLOR.max, betSeconds: COLOR.betMs / 1000, cycleSeconds: COLOR.cycleMs / 1000 },
  lucky9: { min: L9.min, max: L9.max },
  bingo: { min: BINGO.min, max: BINGO.max, prizeTimes: BINGO.prizeTimes },
  wheel: { min: WHEEL.min, max: WHEEL.max, slices: WHEEL.slices, rtp: wheelReturnToPlayer() },
  hilo: { min: HILO.min, max: HILO.max, edge: HILO.edge, maxStreak: HILO.maxStreak },
}));

/* ── Slot machine ── */
app.post('/api/slot/spin', auth, actionLimit, wrap(async (req, res) => {
  const stake = toStake(req.body.stake, SLOT.min, SLOT.max);
  const out = await once(req.user.id, req.body.requestId, 'slot', async (c) => {
    const ref = `slot:${req.user.id}:${req.body.requestId}`;
    await applyCoins(c, req.user.id, -stake, 'slot_stake', ref);
    const reels = [spinReel(), spinReel(), spinReel()];
    const payout = stake * slotPayoutMultiplier(reels);
    if (payout) await applyCoins(c, req.user.id, payout, 'slot_payout', ref);
    await recordGame(c, req.user.id, 'slot', stake, payout, reels.join(' '), ref);
    return { reels, stake, payout, balance: await getBalance(c, req.user.id) };
  });
  res.json(out);
}));

/* ── Color Game ── */
let pendingBets = true; // lets the settle timer stay idle (and Neon sleep) when nothing is open

function diceFromSeed(seed) {
  const dice = [];
  for (let i = 0; dice.length < 3; i++) {
    for (const byte of crypto.createHash('sha256').update(`${seed}:${i}`).digest()) {
      if (byte < 252 && dice.length < 3) dice.push(COLOR.colors[byte % 6]); // rejection sampling: no modulo bias
    }
  }
  return dice;
}
async function currentRound() {
  const id = Math.floor(Date.now() / COLOR.cycleMs);
  const closes = id * COLOR.cycleMs + COLOR.betMs;
  const seed = crypto.randomBytes(32).toString('hex');
  const dice = diceFromSeed(seed).join(',');
  await q(`INSERT INTO color_rounds (id, seed, hash, dice, closes_at) VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`,
    [id, seed, sha256(seed), dice, new Date(closes).toISOString()]);
  const row = (await q('SELECT seed, hash, dice FROM color_rounds WHERE id=$1', [id])).rows[0];
  return { id, closes, ends: (id + 1) * COLOR.cycleMs, ...row };
}

async function settleColor() {
  const cutoff = new Date(Date.now() - COLOR.settleGraceMs).toISOString();
  await tx(async (c) => {
    const bets = (await c.query(`SELECT b.id, b.user_id, b.color, b.stake, b.round_id, r.dice
      FROM color_bets b JOIN color_rounds r ON r.id=b.round_id
      WHERE NOT b.settled AND r.closes_at <= $1
      ORDER BY b.user_id, b.id LIMIT 200 FOR UPDATE OF b SKIP LOCKED`, [cutoff])).rows;
    for (const b of bets) {
      const dice = b.dice.split(',');
      const matches = dice.filter((d) => d === b.color).length;
      const payout = matches ? b.stake * (matches + 1) : 0;
      const ref = `color:${b.id}`;
      if (payout) await applyCoins(c, b.user_id, payout, 'color_payout', ref);
      await c.query('UPDATE color_bets SET settled=true, payout=$2 WHERE id=$1', [b.id, payout]);
      await recordGame(c, b.user_id, 'color', b.stake, payout, `${b.color} ×${matches} (${dice.join('/')})`, ref);
    }
  });
  pendingBets = (await q('SELECT 1 FROM color_bets WHERE NOT settled LIMIT 1')).rowCount > 0;
}
let settling = false;
setInterval(async () => {
  if (!dbReady || !pendingBets || settling) return;
  settling = true;
  try { await settleColor(); } catch (e) { console.error('Color settlement failed:', e.message); }
  settling = false;
}, 1000).unref();

app.get('/api/color/state', auth, wrap(async (req, res) => {
  const round = await currentRound();
  if (pendingBets) await settleColor();
  const closed = Date.now() >= round.closes;
  const myBets = (await q('SELECT color, stake, payout, settled FROM color_bets WHERE round_id=$1 AND user_id=$2 ORDER BY id',
    [round.id, req.user.id])).rows;
  const history = (await q(`SELECT id, dice, seed, hash FROM color_rounds WHERE closes_at <= $1 ORDER BY id DESC LIMIT 10`,
    [new Date().toISOString()])).rows;
  res.json({
    roundId: round.id, hash: round.hash, open: !closed,
    msToClose: Math.max(0, round.closes - Date.now()), msToNext: Math.max(0, round.ends - Date.now()),
    result: closed ? { dice: round.dice.split(','), seed: round.seed } : null, // never sent while betting is open
    myBets, history: history.map((h) => ({ roundId: h.id, dice: h.dice.split(','), seed: h.seed, hash: h.hash })),
    balance: await getBalance(pool, req.user.id),
  });
}));

app.post('/api/color/bet', auth, actionLimit, wrap(async (req, res) => {
  const stake = toStake(req.body.stake, COLOR.min, COLOR.max);
  const { color, roundId, requestId } = req.body;
  if (!COLOR.colors.includes(color)) throw new HttpError(400, 'Unknown color.');
  await currentRound();
  const out = await once(req.user.id, requestId, 'color', async (c) => {
    const now = Date.now();
    const id = Math.floor(now / COLOR.cycleMs);
    if (roundId !== id || now >= id * COLOR.cycleMs + COLOR.betMs) throw new HttpError(409, 'Betting is closed for that round.');
    const r = await c.query(`INSERT INTO color_bets (round_id, user_id, color, stake) VALUES ($1,$2,$3,$4)
      ON CONFLICT DO NOTHING RETURNING id`, [id, req.user.id, color, stake]);
    if (!r.rowCount) throw new HttpError(409, 'You already placed a bet on that color this round.');
    const balance = await applyCoins(c, req.user.id, -stake, 'color_stake', `color:${r.rows[0].id}`);
    return { balance };
  });
  pendingBets = true;
  res.json(out);
}));

/* ── Lucky 9 ── */
function lucky9View(row) {
  const s = JSON.parse(row.state);
  const done = row.status === 'done';
  return {
    id: row.id, stake: row.stake, status: row.status,
    player: s.player, playerValue: handValue(s.player),
    dealer: done ? s.dealer : s.dealer.map(() => null), // dealer cards never leave the server early
    dealerValue: done ? handValue(s.dealer) : null,
    outcome: s.outcome || null, payout: s.payout ?? null,
    actions: done ? [] : ['hit', 'stand'],
  };
}
async function lucky9Settle(c, userId, row, state) {
  const p = handValue(state.player), d = handValue(state.dealer);
  state.outcome = p === 0 ? 'loss' : p > d ? 'win' : p < d ? 'loss' : 'push'; // a hand totalling 0, 10, 20 or 30 always loses
  state.payout = state.outcome === 'win' ? row.stake * 2 : state.outcome === 'push' ? row.stake : 0;
  delete state.deck;
  const ref = `lucky9:${row.id}`;
  if (state.payout) await applyCoins(c, userId, state.payout, 'lucky9_payout', ref);
  await recordGame(c, userId, 'lucky9', row.stake, state.payout, `${state.outcome}: you ${p}, dealer ${d}`, ref);
  row.status = 'done';
}
const saveRound = (c, row, state) => {
  row.state = JSON.stringify(state);
  return c.query('UPDATE game_rounds SET state=$2, status=$3 WHERE id=$1', [row.id, row.state, row.status]);
};
const activeRound = async (db, userId, game, lock = '') =>
  (await db.query(`SELECT * FROM game_rounds WHERE user_id=$1 AND game=$2 AND status='active' ${lock}`, [userId, game])).rows[0];

app.get('/api/lucky9', auth, wrap(async (req, res) => {
  const row = await activeRound(pool, req.user.id, 'lucky9');
  res.json({ round: row ? lucky9View(row) : null });
}));

app.post('/api/lucky9/deal', auth, actionLimit, wrap(async (req, res) => {
  const stake = toStake(req.body.stake, L9.min, L9.max);
  const out = await once(req.user.id, req.body.requestId, 'lucky9-deal', async (c) => {
    const deck = newDeck().filter((c) => !['J', 'Q', 'K'].includes(c.r)); // Lucky 9 uses A to 10 only
    const state = { player: [deck.pop()], dealer: [deck.pop()] };
    state.player.push(deck.pop());
    state.dealer.push(deck.pop());
    state.deck = deck;
    const r = await c.query(`INSERT INTO game_rounds (user_id, game, stake, state) VALUES ($1,'lucky9',$2,$3)
      ON CONFLICT DO NOTHING RETURNING *`, [req.user.id, stake, JSON.stringify(state)]);
    if (!r.rowCount) throw new HttpError(409, 'Finish your current Lucky 9 hand first.');
    const row = r.rows[0];
    await applyCoins(c, req.user.id, -stake, 'lucky9_stake', `lucky9:${row.id}`);
    if (isNatural(state.player) || isNatural(state.dealer)) {
      await lucky9Settle(c, req.user.id, row, state);
      await saveRound(c, row, state);
    }
    return { round: lucky9View(row), balance: await getBalance(c, req.user.id) };
  });
  res.json(out);
}));

app.post('/api/lucky9/action', auth, actionLimit, wrap(async (req, res) => {
  const { action, roundId } = req.body;
  if (action !== 'hit' && action !== 'stand') throw new HttpError(400, 'Choose hit or stand.');
  const out = await tx(async (c) => {
    const row = await activeRound(c, req.user.id, 'lucky9', 'FOR UPDATE');
    if (!row || row.id !== roundId) throw new HttpError(409, 'That hand is already finished.');
    const state = JSON.parse(row.state);
    if (action === 'hit') state.player.push(state.deck.pop());
    if (handValue(state.dealer) <= 5) state.dealer.push(state.deck.pop());
    await lucky9Settle(c, req.user.id, row, state);
    await saveRound(c, row, state);
    return { round: lucky9View(row), balance: await getBalance(c, req.user.id) };
  });
  res.json(out);
}));

/* ── Dama (local two-player; the server holds the board and validates every move) ── */
app.get('/api/dama', auth, wrap(async (req, res) => {
  const row = await activeRound(pool, req.user.id, 'dama');
  res.json({ game: row ? { id: row.id, ...damaView(JSON.parse(row.state)) } : null });
}));

app.post('/api/dama/new', auth, actionLimit, wrap(async (req, res) => {
  const state = { board: newDamaBoard(), turn: 'r', quiet: 0, winner: null, version: 0, last: null };
  const row = await tx(async (c) => {
    await c.query("UPDATE game_rounds SET status='abandoned' WHERE user_id=$1 AND game='dama' AND status='active'", [req.user.id]);
    const r = await c.query(`INSERT INTO game_rounds (user_id, game, state) VALUES ($1,'dama',$2)
      ON CONFLICT DO NOTHING RETURNING id`, [req.user.id, JSON.stringify(state)]);
    if (!r.rowCount) throw new HttpError(409, 'A new game was already started.');
    return r.rows[0];
  });
  res.status(201).json({ game: { id: row.id, ...damaView(state) } });
}));

app.post('/api/dama/move', auth, limit('dama', 120, 60000, (r) => r.user.id), wrap(async (req, res) => {
  const { gameId, version, from, path: steps, resign } = req.body;
  const game = await tx(async (c) => {
    const row = await activeRound(c, req.user.id, 'dama', 'FOR UPDATE');
    if (!row || row.id !== gameId) throw new HttpError(409, 'That game is no longer active.');
    let state = JSON.parse(row.state);
    if (version !== state.version) throw new HttpError(409, 'The board changed. Reloading.');
    if (resign === true) {
      state = { ...state, winner: state.turn === 'r' ? 'b' : 'r', version: state.version + 1 };
    } else {
      const move = legalMoves(state.board, state.turn).find((m) =>
        m.from === from && Array.isArray(steps) && m.path.length === steps.length && m.path.every((s, i) => s === steps[i]));
      if (!move) throw new HttpError(422, 'Illegal move.');
      state = applyDamaMove(state, move);
    }
    if (state.winner) {
      row.status = 'done';
      const text = state.winner === 'draw' ? 'Local game: draw' : `Local game: ${state.winner === 'r' ? 'Red' : 'Black'} won`;
      await recordGame(c, req.user.id, 'dama', 0, 0, text, `dama:${row.id}`);
    }
    await saveRound(c, row, state);
    return { id: row.id, ...damaView(state) };
  });
  res.json({ game });
}));

/* ── Unggoy-unggoyan (Old Maid). Player 0 is the user, the rest are computer players. No coins. ── */
function shuffle(a) {
  for (let i = a.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}
function dropPairs(hand) {
  const single = new Map();
  let pairs = 0;
  for (const card of hand) {
    if (single.has(card.r)) { single.delete(card.r); pairs++; } else single.set(card.r, card);
  }
  return { hand: shuffle([...single.values()]), pairs };
}
function newUnggoy(opponents) {
  const deck = newDeck();
  const hidden = deck.pop(); // one unknown card is set aside, so exactly one card can never be paired
  const hands = Array.from({ length: opponents + 1 }, () => []);
  deck.forEach((card, i) => hands[i % hands.length].push(card));
  let pairs = 0;
  const state = { hidden, turn: 0, version: 0, loser: null, events: [],
    hands: hands.map((h) => { const d = dropPairs(h); pairs += d.pairs; return d.hand; }) };
  state.pairs = pairs;
  playBots(state);
  return state;
}
const nextHolder = (state, from) => {
  for (let k = 1; k < state.hands.length; k++) {
    const i = (from + k) % state.hands.length;
    if (state.hands[i].length) return i;
  }
  return null;
};
/** Sets the loser once only one player still holds cards. */
function checkEnd(state) {
  const holding = state.hands.map((h, i) => (h.length ? i : -1)).filter((i) => i >= 0);
  if (holding.length === 1) state.loser = holding[0];
  return state.loser !== null;
}
function drawCard(state, who, index) {
  const from = nextHolder(state, who);
  const card = state.hands[from].splice(index, 1)[0];
  const d = dropPairs([...state.hands[who], card]);
  state.hands[who] = d.hand;
  state.pairs += d.pairs;
  // A computer-to-computer draw stays secret unless it forms a pair, which is dropped face up.
  state.events.push({ who, from, pair: d.pairs ? card.r : null, card: who === 0 || from === 0 || d.pairs ? card : null });
  state.turn = (who + 1) % state.hands.length;
}
/** Runs computer turns until it is the user's turn or the game is over. */
function playBots(state) {
  for (let guard = 0; guard < 5000 && !checkEnd(state); guard++) {
    if (!state.hands[state.turn].length) { state.turn = (state.turn + 1) % state.hands.length; continue; }
    if (state.turn === 0) return;
    drawCard(state, state.turn, crypto.randomInt(state.hands[nextHolder(state, state.turn)].length));
  }
}
function unggoyView(id, s) {
  const done = s.loser !== null;
  return { id, version: s.version, done, loser: s.loser, hand: s.hands[0], counts: s.hands.map((h) => h.length),
    target: done ? null : nextHolder(s, 0), pairs: s.pairs, events: s.events.slice(-40), hidden: done ? s.hidden : null };
}
async function finishUnggoy(c, userId, row, state) {
  if (state.loser === null) return;
  row.status = 'done';
  await recordGame(c, userId, 'unggoy', 0, 0,
    state.loser === 0 ? 'You were left with the unggoy' : `Safe: Computer ${state.loser} was the unggoy`, `unggoy:${row.id}`);
}

app.get('/api/unggoy', auth, wrap(async (req, res) => {
  const row = await activeRound(pool, req.user.id, 'unggoy');
  res.json({ game: row ? unggoyView(row.id, JSON.parse(row.state)) : null });
}));

app.post('/api/unggoy/new', auth, actionLimit, wrap(async (req, res) => {
  const { opponents } = req.body;
  if (![1, 2, 3].includes(opponents)) throw new HttpError(400, 'Choose 1 to 3 opponents.');
  const game = await tx(async (c) => {
    await c.query("UPDATE game_rounds SET status='abandoned' WHERE user_id=$1 AND game='unggoy' AND status='active'", [req.user.id]);
    const state = newUnggoy(opponents);
    const r = await c.query(`INSERT INTO game_rounds (user_id, game, state) VALUES ($1,'unggoy',$2)
      ON CONFLICT DO NOTHING RETURNING *`, [req.user.id, JSON.stringify(state)]);
    if (!r.rowCount) throw new HttpError(409, 'A new game was already started.');
    await finishUnggoy(c, req.user.id, r.rows[0], state);
    await saveRound(c, r.rows[0], state);
    return unggoyView(r.rows[0].id, state);
  });
  res.status(201).json({ game });
}));

app.post('/api/unggoy/draw', auth, limit('unggoy', 120, 60000, (r) => r.user.id), wrap(async (req, res) => {
  const { gameId, version, index } = req.body;
  const game = await tx(async (c) => {
    const row = await activeRound(c, req.user.id, 'unggoy', 'FOR UPDATE');
    if (!row || row.id !== gameId) throw new HttpError(409, 'That game is no longer active.');
    const state = JSON.parse(row.state);
    if (version !== state.version || state.turn !== 0) throw new HttpError(409, 'The table changed. Reloading.');
    const from = nextHolder(state, 0);
    if (!Number.isInteger(index) || index < 0 || index >= state.hands[from].length) throw new HttpError(422, 'Pick one of the face-down cards.');
    state.events = [];
    drawCard(state, 0, index);
    playBots(state);
    state.version++;
    await finishUnggoy(c, req.user.id, row, state);
    await saveRound(c, row, state);
    return unggoyView(row.id, state);
  });
  res.json({ game });
}));

/* ── Perya Bingo: your card against three computer cards, one shared draw. ── */
const BINGO = { min: 10, max: 500, players: 4, prizeTimes: 3.8 }; // fair 25% chance each, so about 95% return
const BINGO_LINES = (() => {
  const n = [0, 1, 2, 3, 4];
  return [...n.map((r) => n.map((c) => r * 5 + c)), ...n.map((c) => n.map((r) => r * 5 + c)),
    n.map((i) => i * 6), n.map((i) => 4 + i * 4)];
})();
const range = (from, to) => Array.from({ length: to - from + 1 }, (_, i) => from + i);
/** 25 numbers, row by row. Columns B-I-N-G-O draw from 1-15 ... 61-75; 0 is the free centre. */
function bingoCard() {
  const cols = [0, 1, 2, 3, 4].map((c) => shuffle(range(c * 15 + 1, c * 15 + 15)).slice(0, 5).sort((a, b) => a - b));
  const card = range(0, 24).map((i) => cols[i % 5][Math.floor(i / 5)]);
  card[12] = 0;
  return card;
}
function playBingo(players = BINGO.players) {
  const cards = Array.from({ length: players }, bingoCard);
  const balls = shuffle(range(1, 75));
  const called = new Set([0]);
  for (let n = 0; n < balls.length; n++) {
    called.add(balls[n]);
    const winners = cards.map((card, i) => (BINGO_LINES.some((l) => l.every((x) => called.has(card[x]))) ? i : -1)).filter((i) => i >= 0);
    if (winners.length) return { cards, calls: balls.slice(0, n + 1), winners };
  }
  throw new Error('unreachable: all 75 balls always complete a line');
}

app.post('/api/bingo/play', auth, actionLimit, wrap(async (req, res) => {
  const stake = toStake(req.body.stake, BINGO.min, BINGO.max);
  const out = await once(req.user.id, req.body.requestId, 'bingo', async (c) => {
    const ref = `bingo:${req.user.id}:${req.body.requestId}`;
    await applyCoins(c, req.user.id, -stake, 'bingo_stake', ref);
    const game = playBingo();
    const won = game.winners.includes(0);
    const payout = won ? Math.floor((stake * BINGO.prizeTimes) / game.winners.length) : 0; // ties split the prize
    if (payout) await applyCoins(c, req.user.id, payout, 'bingo_payout', ref);
    const result = won ? `Bingo on ball ${game.calls.length}${game.winners.length > 1 ? ' (shared)' : ''}`
      : `Computer ${game.winners[0]} got bingo on ball ${game.calls.length}`;
    await recordGame(c, req.user.id, 'bingo', stake, payout, result, ref);
    return { ...game, stake, payout, balance: await getBalance(c, req.user.id) };
  });
  res.json(out);
}));

/* ── Perya Wheel ── */
app.post('/api/wheel/spin', auth, actionLimit, wrap(async (req, res) => {
  const stake = toStake(req.body.stake, WHEEL.min, WHEEL.max);
  const out = await once(req.user.id, req.body.requestId, 'wheel', async (c) => {
    const ref = `wheel:${req.user.id}:${req.body.requestId}`;
    await applyCoins(c, req.user.id, -stake, 'wheel_stake', ref);
    const index = crypto.randomInt(WHEEL.slices.length);
    const mult = WHEEL.slices[index], payout = stake * mult;
    if (payout) await applyCoins(c, req.user.id, payout, 'wheel_payout', ref);
    await recordGame(c, req.user.id, 'wheel', stake, payout, mult ? `${mult}×` : 'No prize', ref);
    return { index, mult, stake, payout, balance: await getBalance(c, req.user.id) };
  });
  res.json(out);
}));

/* ── Hi-Lo (the deck stays on the server; only the card on the table is sent) ── */
function hiloView(row) {
  const s = JSON.parse(row.state), done = row.status === 'done';
  return { id: row.id, stake: row.stake, status: row.status, card: s.card, prev: s.prev, streak: s.streak, mult: s.mult,
    cashout: s.streak ? Math.floor(row.stake * s.mult) : 0, odds: done ? null : hiloOdds(s), outcome: s.outcome || null, payout: s.payout ?? null };
}
async function hiloSettle(c, userId, row, state, outcome, payout) {
  state.outcome = outcome; state.payout = payout; delete state.deck; row.status = 'done';
  const ref = `hilo:${row.id}`;
  if (payout) await applyCoins(c, userId, payout, 'hilo_payout', ref);
  await recordGame(c, userId, 'hilo', row.stake, payout,
    outcome === 'loss' ? `Missed after ${state.streak} correct` : `Cashed out ×${state.mult} after ${state.streak}`, ref);
  await saveRound(c, row, state);
}
const hiloLocked = async (c, req) => {
  const row = await activeRound(c, req.user.id, 'hilo', 'FOR UPDATE');
  if (!row || row.id !== req.body.roundId) throw new HttpError(409, 'That game is already finished.');
  return row;
};

app.get('/api/hilo', auth, wrap(async (req, res) => {
  const row = await activeRound(pool, req.user.id, 'hilo');
  res.json({ round: row ? hiloView(row) : null });
}));

app.post('/api/hilo/deal', auth, actionLimit, wrap(async (req, res) => {
  const stake = toStake(req.body.stake, HILO.min, HILO.max);
  const out = await once(req.user.id, req.body.requestId, 'hilo-deal', async (c) => {
    let deck, state;
    do { // never start on a card with no playable guess (Ace or King), or the stake would be stuck
      deck = newDeck();
      state = { card: deck.pop(), deck, prev: null, streak: 0, mult: 1 };
    } while (!hiloOdds(state).higher && !hiloOdds(state).lower);
    const r = await c.query(`INSERT INTO game_rounds (user_id, game, stake, state) VALUES ($1,'hilo',$2,$3)
      ON CONFLICT DO NOTHING RETURNING *`, [req.user.id, stake, JSON.stringify(state)]);
    if (!r.rowCount) throw new HttpError(409, 'Finish your current Hi-Lo game first.');
    await applyCoins(c, req.user.id, -stake, 'hilo_stake', `hilo:${r.rows[0].id}`);
    return { round: hiloView(r.rows[0]), balance: await getBalance(c, req.user.id) };
  });
  res.json(out);
}));

app.post('/api/hilo/guess', auth, actionLimit, wrap(async (req, res) => {
  const { guess } = req.body;
  if (guess !== 'higher' && guess !== 'lower') throw new HttpError(400, 'Choose higher or lower.');
  const out = await tx(async (c) => {
    const row = await hiloLocked(c, req);
    const state = JSON.parse(row.state);
    const odds = hiloOdds(state)[guess];
    if (!odds) throw new HttpError(422, 'That guess is not available.');
    state.prev = state.card; state.card = state.deck.pop();
    const a = rankOf(state.card), b = rankOf(state.prev);
    const correct = guess === 'higher' ? a > b : a < b;
    if (correct) { state.streak++; state.mult = Math.floor(state.mult * odds.x * 100) / 100; }
    if (!correct) await hiloSettle(c, req.user.id, row, state, 'loss', 0);
    else if (state.streak >= HILO.maxStreak) await hiloSettle(c, req.user.id, row, state, 'cashout', Math.floor(row.stake * state.mult));
    else await saveRound(c, row, state);
    return { round: hiloView(row), balance: await getBalance(c, req.user.id), correct };
  });
  res.json(out);
}));

app.post('/api/hilo/cashout', auth, actionLimit, wrap(async (req, res) => {
  const out = await tx(async (c) => {
    const row = await hiloLocked(c, req);
    const state = JSON.parse(row.state);
    if (!state.streak) throw new HttpError(409, 'Make at least one correct guess first.');
    await hiloSettle(c, req.user.id, row, state, 'cashout', Math.floor(row.stake * state.mult));
    return { round: hiloView(row), balance: await getBalance(c, req.user.id) };
  });
  res.json(out);
}));

/* ── Errors ── */
app.use((req, res) => res.status(404).json({ error: 'Not found.' }));
app.use((err, req, res, next) => { // eslint-disable-line no-unused-vars
  let status = err.status || err.statusCode || 500;
  let message = err.message;
  if (err.type === 'entity.parse.failed') message = 'Invalid JSON.';
  if (status >= 500 && !(err instanceof HttpError)) {
    console.error(`${req.method} ${req.path} failed:`, err.code || '', err.message);
    status = 500;
    message = 'Something went wrong. Please try again.';
  }
  res.status(status).json({ error: message });
});

if (require.main === module) {
  app.listen(PORT, '0.0.0.0', () => console.log(`Listening on port ${PORT}`));
  initDatabase();
  process.on('SIGTERM', () => pool.end().finally(() => process.exit(0)));
}
module.exports = { wheelReturnToPlayer, hiloOdds, playBingo, newUnggoy, drawCard, playBots, nextHolder, legalMoves, applyDamaMove, newDamaBoard, slotReturnToPlayer, handValue, diceFromSeed };
