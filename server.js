// Paper Trader web server: serves the site and fetches Yahoo Finance data for it.
// With DATABASE_URL set (e.g. a Neon Postgres URL), people sign up for their own accounts
// and each account's portfolio is saved in the database. Without it, trades stay in the
// visitor's browser.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 8777;
const DB_URL = process.env.DATABASE_URL || '';

/* ---------- database ---------- */
let pool = null, dbReady = Promise.resolve();
if (DB_URL) {
  const { Pool } = require('pg');
  const isLocal = /@(localhost|127\.0\.0\.1)[:/]/.test(DB_URL);
  pool = new Pool({ connectionString: DB_URL, ssl: isLocal ? false : { rejectUnauthorized: false }, max: 5, idleTimeoutMillis: 30000 });
  dbReady = pool.query(`
    CREATE TABLE IF NOT EXISTS pt_users (
      id BIGSERIAL PRIMARY KEY,
      username TEXT NOT NULL,
      pass_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now());
    CREATE UNIQUE INDEX IF NOT EXISTS pt_users_username ON pt_users (lower(username));
    CREATE TABLE IF NOT EXISTS pt_sessions (
      token_hash TEXT PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES pt_users(id) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL);
    CREATE TABLE IF NOT EXISTS pt_portfolios (
      user_id BIGINT PRIMARY KEY REFERENCES pt_users(id) ON DELETE CASCADE,
      data JSONB NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
  `).then(() => {
    console.log('Database ready');
    pool.query('DELETE FROM pt_sessions WHERE expires_at < now()').catch(() => {});
  });
  dbReady.catch(e => console.error('Database setup failed:', e.message));
}

/* ---------- accounts ---------- */
const SESSION_DAYS = 60;
const SCRYPT = { N: 16384, r: 8, p: 1 };
const sha256 = t => crypto.createHash('sha256').update(t).digest('hex');
function hashPassword(pw) {
  return new Promise((resolve, reject) => {
    const salt = crypto.randomBytes(16);
    crypto.scrypt(pw, salt, 64, SCRYPT, (err, key) => err ? reject(err) : resolve('scrypt$' + salt.toString('hex') + '$' + key.toString('hex')));
  });
}
function checkPassword(pw, stored) {
  return new Promise(resolve => {
    const [kind, saltHex, keyHex] = String(stored).split('$');
    if (kind !== 'scrypt' || !saltHex || !keyHex) return resolve(false);
    crypto.scrypt(pw, Buffer.from(saltHex, 'hex'), 64, SCRYPT, (err, key) => {
      if (err) return resolve(false);
      const want = Buffer.from(keyHex, 'hex');
      resolve(want.length === key.length && crypto.timingSafeEqual(want, key));
    });
  });
}
function parseCookies(req) {
  const out = {};
  String(req.headers.cookie || '').split(';').forEach(part => {
    const i = part.indexOf('=');
    if (i > 0) { try { out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); } catch (e) {} }
  });
  return out;
}
function sessionCookie(req, token, maxAge) {
  const secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
  return 'pt_session=' + token + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=' + maxAge + secure;
}
async function currentUser(req) {
  const token = parseCookies(req).pt_session;
  if (!token) return null;
  const q = await pool.query('SELECT u.id, u.username FROM pt_sessions s JOIN pt_users u ON u.id = s.user_id WHERE s.token_hash = $1 AND s.expires_at > now()', [sha256(token)]);
  return q.rows[0] || null;
}
async function startSession(req, userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  await pool.query("INSERT INTO pt_sessions (token_hash, user_id, expires_at) VALUES ($1, $2, now() + make_interval(days => $3))", [sha256(token), userId, SESSION_DAYS]);
  return sessionCookie(req, token, SESSION_DAYS * 86400);
}
// Simple per-IP limit on log-in and sign-up attempts.
const attempts = new Map();
function tooMany(req) {
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
  const now = Date.now(), list = (attempts.get(ip) || []).filter(t => now - t < 15 * 60e3);
  list.push(now); attempts.set(ip, list);
  if (attempts.size > 5000) attempts.clear();
  return list.length > 20;
}
function sameOrigin(req) {
  const o = req.headers.origin;
  if (!o) return true;
  try { return new URL(o).host === req.headers.host; } catch (e) { return false; }
}
function readBody(req, limit = 5e6) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > limit) { reject(new Error('too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
const validState = d => d && typeof d === 'object' && !Array.isArray(d) && d.settings && typeof d.settings === 'object';

async function handleApi(req, res, url) {
  const p = url.pathname;
  if (!pool) {
    if (p === '/api/state' || p === '/api/me') return json(res, 200, { _mode: 'browser' });
    return json(res, 404, { error: 'Accounts are not turned on for this site.' });
  }
  await dbReady;
  if (req.method === 'POST' && !sameOrigin(req)) return json(res, 403, { error: 'forbidden' });

  if (p === '/api/signup' || p === '/api/login') {
    if (req.method !== 'POST') return json(res, 405, { error: 'POST only' });
    if (tooMany(req)) return json(res, 429, { error: 'Too many tries. Wait 15 minutes and try again.' });
    let body;
    try { body = JSON.parse(await readBody(req, 2e6)); } catch (e) { return json(res, 400, { error: 'Bad request' }); }
    const username = String(body.username || '').trim(), password = String(body.password || '');
    if (p === '/api/signup') {
      if (!/^[A-Za-z0-9_.-]{3,30}$/.test(username)) return json(res, 400, { error: 'Username: 3 to 30 letters, numbers, dots, dashes or underscores.' });
      if (password.length < 8 || password.length > 200) return json(res, 400, { error: 'Password must be at least 8 characters.' });
      const hash = await hashPassword(password);
      let id;
      try { id = (await pool.query('INSERT INTO pt_users (username, pass_hash) VALUES ($1, $2) RETURNING id', [username, hash])).rows[0].id; }
      catch (e) { if (e.code === '23505') return json(res, 409, { error: 'That username is taken.' }); throw e; }
      if (validState(body.state)) await pool.query('INSERT INTO pt_portfolios (user_id, data) VALUES ($1, $2) ON CONFLICT (user_id) DO NOTHING', [id, body.state]);
      return json(res, 200, { ok: true, username }, { 'Set-Cookie': await startSession(req, id) });
    }
    const u = (await pool.query('SELECT id, username, pass_hash FROM pt_users WHERE lower(username) = lower($1)', [username])).rows[0];
    let ok = false;
    if (u) ok = await checkPassword(password, u.pass_hash);
    else await hashPassword(password); // same timing whether or not the user exists
    if (!ok) return json(res, 401, { error: 'Wrong username or password.' });
    return json(res, 200, { ok: true, username: u.username }, { 'Set-Cookie': await startSession(req, u.id) });
  }

  if (p === '/api/logout') {
    if (req.method !== 'POST') return json(res, 405, { error: 'POST only' });
    const token = parseCookies(req).pt_session;
    if (token) await pool.query('DELETE FROM pt_sessions WHERE token_hash = $1', [sha256(token)]);
    return json(res, 200, { ok: true }, { 'Set-Cookie': sessionCookie(req, '', 0) });
  }

  const user = await currentUser(req);
  if (p === '/api/me') return json(res, 200, { accounts: true, username: user ? user.username : null });
  if (p === '/api/state') {
    if (!user) return json(res, 401, { error: 'login' });
    if (req.method === 'POST') {
      let data;
      try { data = JSON.parse(await readBody(req)); } catch (e) { return json(res, 400, { error: 'Bad data' }); }
      if (!validState(data)) return json(res, 400, { error: 'Bad data' });
      await pool.query('INSERT INTO pt_portfolios (user_id, data, updated_at) VALUES ($1, $2, now()) ON CONFLICT (user_id) DO UPDATE SET data = EXCLUDED.data, updated_at = now()', [user.id, data]);
      return json(res, 200, { ok: true });
    }
    const q = await pool.query('SELECT data FROM pt_portfolios WHERE user_id = $1', [user.id]);
    return json(res, 200, q.rows[0] ? q.rows[0].data : {});
  }
  return json(res, 404, { error: 'Not found' });
}

/* ---------- Yahoo Finance proxy ---------- */
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36';
const ALLOWED = /^(v8\/finance\/chart\/|v1\/finance\/search\?|v10\/finance\/quoteSummary\/)/;
let cookie = '', crumb = null, crumbAt = 0;
const jar = new Map();
function keep(r) { for (const c of (r.headers.getSetCookie ? r.headers.getSetCookie() : [])) { const kv = c.split(';')[0], i = kv.indexOf('='); if (i > 0) jar.set(kv.slice(0, i), kv.slice(i + 1)); } cookie = [...jar].map(([k, v]) => k + '=' + v).join('; '); }
// follow redirects by hand so cookies from every hop are kept
async function getPage(url, opts = {}) {
  for (let hop = 0; hop < 8; hop++) {
    const r = await fetch(url, { ...opts, redirect: 'manual', headers: { 'User-Agent': UA, Accept: 'text/html,application/json,*/*', ...(cookie ? { Cookie: cookie } : {}), ...(opts.headers || {}) } });
    keep(r);
    const loc = r.headers.get('location');
    if (r.status >= 300 && r.status < 400 && loc) { url = new URL(loc, url).href; opts = { method: 'GET' }; continue; }
    return { r, url, text: await r.text() };
  }
  throw new Error('too many redirects');
}
async function tryCrumb() {
  for (const h of ['query1', 'query2']) {
    try {
      const r = await fetch(`https://${h}.finance.yahoo.com/v1/test/getcrumb`, { headers: { 'User-Agent': UA, Cookie: cookie } });
      const t = (await r.text()).trim();
      if (r.ok && t && !t.includes('<') && t.length < 40) return t;
      console.log('yahoo getcrumb', h, r.status, JSON.stringify(t.slice(0, 80)));
    } catch (e) {}
  }
  return null;
}
async function getCrumb() {
  crumbAt = Date.now();
  try { await getPage('https://fc.yahoo.com'); } catch (e) {}
  crumb = await tryCrumb();
  if (crumb) return console.log('yahoo crumb ok');
  // Yahoo shows visitors in Europe a consent page before it gives a cookie (the site owner agreed to accept it)
  try {
    const p = await getPage('https://finance.yahoo.com/');
    const val = n => (p.text.match(new RegExp('name="' + n + '"\\s+value="([^"]*)"')) || [])[1];
    const csrf = val('csrfToken'), sid = val('sessionId');
    if (csrf && sid) {
      const body = new URLSearchParams({ csrfToken: csrf, sessionId: sid, originalDoneUrl: 'https://finance.yahoo.com/', namespace: 'yahoo' });
      body.append('agree', 'agree'); body.append('agree', 'agree');
      const action = (p.text.match(/<form[^>]*action="([^"]*)"/) || [])[1];
      await getPage(new URL(action || ('/v2/collectConsent?sessionId=' + encodeURIComponent(sid)), p.url).href, { method: 'POST', body: body.toString(), headers: { 'Content-Type': 'application/x-www-form-urlencoded' } });
      try { await getPage('https://fc.yahoo.com'); } catch (e) {}
    }
    crumb = await tryCrumb();
    console.log('yahoo consent:', p.url.split('?')[0], csrf ? 'form found' : 'no form', crumb ? 'crumb ok' : 'no crumb', 'cookies:', [...jar.keys()].join(','));
  } catch (e) { console.log('yahoo consent failed', e.message); }
}
const cache = new Map();
async function yahoo(u, retry = true) {
  const hit = cache.get(u);
  if (hit && Date.now() - hit.t < (u.startsWith('v10/') || u.includes('range=2y') || u.includes('range=1y') ? 15 * 60e3 : 30000)) return hit;
  let url = 'https://query1.finance.yahoo.com/' + u;
  const needsCrumb = u.startsWith('v10/');
  if (needsCrumb) {
    if ((!crumb && Date.now() - crumbAt > 60e3) || Date.now() - crumbAt > 6 * 3600e3) await getCrumb();
    if (crumb) url += (url.includes('?') ? '&' : '?') + 'crumb=' + encodeURIComponent(crumb);
  }
  const r = await fetch(url, { headers: { 'User-Agent': UA, Accept: 'application/json', ...(cookie ? { Cookie: cookie } : {}) } });
  if (!r.ok) {
    if (needsCrumb && retry && (r.status === 401 || r.status === 403)) { crumb = null; if (Date.now() - crumbAt > 60e3) crumbAt = 0; return yahoo(u, false); }
    throw new Error('Yahoo Finance answered ' + r.status);
  }
  const out = { t: Date.now(), body: Buffer.from(await r.arrayBuffer()) };
  cache.set(u, out);
  if (cache.size > 900) cache.delete(cache.keys().next().value);
  return out;
}

/* ---------- HTTP ---------- */
const files = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/index.html': ['index.html', 'text/html; charset=utf-8'],
  '/lightweight-charts.js': ['lightweight-charts.js', 'application/javascript; charset=utf-8'],
  '/icon.svg': ['icon.svg', 'image/svg+xml'],
  '/favicon.ico': ['icon-192.png', 'image/png'],
  '/apple-touch-icon.png': ['apple-touch-icon.png', 'image/png'],
  '/icon-192.png': ['icon-192.png', 'image/png'],
  '/icon-512.png': ['icon-512.png', 'image/png'],
  '/manifest.json': ['manifest.json', 'application/manifest+json'],
};
const fileCache = {};
for (const [, [f]] of Object.entries(files)) fileCache[f] = fs.readFileSync(path.join(__dirname, f));

function send(res, code, type, body, extra = {}) {
  res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...extra });
  res.end(body);
}
const json = (res, code, obj, extra) => send(res, code, 'application/json', JSON.stringify(obj), extra);

http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    const f = files[url.pathname];
    if (f && req.method === 'GET') return send(res, 200, f[1], fileCache[f[0]], { 'X-Frame-Options': 'DENY' });
    if (url.pathname === '/healthz') return send(res, 200, 'text/plain', 'ok');
    if (url.pathname === '/api/yahoo') {
      const u = url.searchParams.get('u') || '';
      if (!ALLOWED.test(u)) return json(res, 400, { error: 'bad request' });
      const r = await yahoo(u);
      return send(res, 200, 'application/json; charset=utf-8', r.body);
    }
    if (url.pathname.startsWith('/api/')) return await handleApi(req, res, url);
    send(res, 404, 'text/plain', 'Not found');
  } catch (e) {
    console.error(e);
    try { json(res, 502, { error: String(e.message || e) }); } catch (err) {}
  }
}).listen(PORT, () => console.log('Paper Trader listening on ' + PORT));
