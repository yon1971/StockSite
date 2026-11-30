// Paper Trader web server: serves the site and fetches Yahoo Finance data for it.
// With DATABASE_URL set (e.g. a Neon Postgres URL), trades are saved in the database and
// protected by APP_PASSWORD. Without it, trades stay in the visitor's browser.
const http = require('http');
const fs = require('fs');
const path = require('path');

const crypto = require('crypto');
const PORT = process.env.PORT || 8777;
const DB_URL = process.env.DATABASE_URL || '';
const APP_PASSWORD = process.env.APP_PASSWORD || '';
let pool = null;
if (DB_URL) {
  const { Pool } = require('pg');
  pool = new Pool({ connectionString: DB_URL, ssl: { rejectUnauthorized: false }, max: 3, idleTimeoutMillis: 30000 });
  pool.query('CREATE TABLE IF NOT EXISTS paper_trader_state (id TEXT PRIMARY KEY, data JSONB NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now())')
    .then(() => console.log('Database ready'))
    .catch(e => console.error('Database setup failed:', e.message));
}
function authorized(req) {
  if (!APP_PASSWORD) return true;
  const given = Buffer.from(String(req.headers['x-app-key'] || ''));
  const want = Buffer.from(APP_PASSWORD);
  return given.length === want.length && crypto.timingSafeEqual(given, want);
}
function readBody(req, limit = 5e6) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > limit) { reject(new Error('too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36';
const ALLOWED = /^(v8\/finance\/chart\/|v1\/finance\/search\?|v10\/finance\/quoteSummary\/)/;
const files = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/index.html': ['index.html', 'text/html; charset=utf-8'],
  '/lightweight-charts.js': ['lightweight-charts.js', 'application/javascript; charset=utf-8'],
};
const fileCache = {};
for (const [, [f]] of Object.entries(files)) fileCache[f] = fs.readFileSync(path.join(__dirname, f));

let cookie = '', crumb = null, crumbAt = 0;
async function getCrumb() {
  try {
    const r = await fetch('https://fc.yahoo.com', { headers: { 'User-Agent': UA }, redirect: 'manual' });
    const sc = r.headers.getSetCookie ? r.headers.getSetCookie() : [];
    if (sc.length) cookie = sc.map(c => c.split(';')[0]).join('; ');
  } catch (e) {}
  try {
    const r = await fetch('https://query1.finance.yahoo.com/v1/test/getcrumb', { headers: { 'User-Agent': UA, Cookie: cookie } });
    crumb = r.ok ? (await r.text()).trim() : null; crumbAt = Date.now();
  } catch (e) { crumb = null; }
}

const cache = new Map();
async function yahoo(u, retry = true) {
  const hit = cache.get(u);
  if (hit && Date.now() - hit.t < (u.startsWith('v10/') || u.includes('range=2y') ? 15 * 60e3 : 30000)) return hit;
  let url = 'https://query1.finance.yahoo.com/' + u;
  const needsCrumb = u.startsWith('v10/');
  if (needsCrumb) {
    if (!crumb || Date.now() - crumbAt > 6 * 3600e3) await getCrumb();
    if (crumb) url += (url.includes('?') ? '&' : '?') + 'crumb=' + encodeURIComponent(crumb);
  }
  const r = await fetch(url, { headers: { 'User-Agent': UA, Accept: 'application/json', ...(cookie ? { Cookie: cookie } : {}) } });
  if (!r.ok) {
    if (needsCrumb && retry && (r.status === 401 || r.status === 403)) { crumb = null; return yahoo(u, false); }
    throw new Error('Yahoo Finance answered ' + r.status);
  }
  const out = { t: Date.now(), body: Buffer.from(await r.arrayBuffer()) };
  cache.set(u, out);
  if (cache.size > 500) cache.delete(cache.keys().next().value);
  return out;
}

function send(res, code, type, body, extra = {}) {
  res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...extra });
  res.end(body);
}

http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    const f = files[url.pathname];
    if (f && req.method === 'GET') return send(res, 200, f[1], fileCache[f[0]]);
    if (url.pathname === '/api/state') {
      if (!pool) return send(res, 200, 'application/json', JSON.stringify({ _mode: 'browser' }));
      if (!authorized(req)) return send(res, 401, 'application/json', '{"error":"password"}');
      if (req.method === 'POST') {
        const body = await readBody(req);
        const data = JSON.parse(body);
        if (!data || typeof data !== 'object' || !data.settings) return send(res, 400, 'application/json', '{"error":"bad data"}');
        await pool.query('INSERT INTO paper_trader_state (id, data, updated_at) VALUES ($1, $2, now()) ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data, updated_at = now()', ['main', data]);
        return send(res, 200, 'application/json', '{"ok":true}');
      }
      const q = await pool.query('SELECT data FROM paper_trader_state WHERE id = $1', ['main']);
      return send(res, 200, 'application/json', JSON.stringify(q.rows[0] ? q.rows[0].data : {}));
    }
    if (url.pathname === '/healthz') return send(res, 200, 'text/plain', 'ok');
    if (url.pathname === '/api/yahoo') {
      const u = url.searchParams.get('u') || '';
      if (!ALLOWED.test(u)) return send(res, 400, 'application/json', '{"error":"bad request"}');
      const r = await yahoo(u);
      return send(res, 200, 'application/json; charset=utf-8', r.body);
    }
    send(res, 404, 'text/plain', 'Not found');
  } catch (e) {
    send(res, 502, 'application/json', JSON.stringify({ error: String(e.message || e) }));
  }
}).listen(PORT, () => console.log('Paper Trader listening on ' + PORT));
