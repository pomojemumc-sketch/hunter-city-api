'use strict';
// HUNTER CITY API (Render, darmowy plan)
//  - kody serwerow: host dostaje unikalny 4-cyfrowy kod (1000-9999) -> gracze wpisuja kod, API zwraca IP:port hosta
//  - sprawdzenie, czy host jest osiagalny z internetu (polaczenie TCP na port gry)
//  - konta graczy: nick + haslo (scrypt z sola, nigdy jawnie), token sesji, profil (skin, statystyki)
const http = require('http');
const crypto = require('crypto');
const net = require('net');

const PORT = process.env.PORT || 10000;
const HOST_TTL_MS = 120 * 1000;           // host bez heartbeatu przez 2 min znika z listy
const CODE_KEEP_MS = 15 * 60 * 1000;      // ten sam host moze odzyskac swoj kod przez 15 min
const VERSION = 'hc-api-7';

// ---------------------------------------------------------------- baza (Postgres) albo pamiec
let pool = null;
const mem = { accounts: new Map(), tokens: new Map() };
async function dbInit() {
  if (!process.env.DATABASE_URL) { console.log('[db] brak DATABASE_URL - konta tylko w pamieci'); return; }
  const { Pool } = require('pg');
  pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.DATABASE_URL.includes('render.com') ? { rejectUnauthorized: false } : undefined, max: 4 });
  await pool.query('CREATE TABLE IF NOT EXISTS accounts (id SERIAL PRIMARY KEY, nick TEXT NOT NULL, nick_lc TEXT UNIQUE NOT NULL, salt TEXT NOT NULL, hash TEXT NOT NULL, profile JSONB NOT NULL DEFAULT \'{}\'::jsonb, created TIMESTAMPTZ DEFAULT now(), updated TIMESTAMPTZ DEFAULT now())');
  await pool.query('CREATE TABLE IF NOT EXISTS tokens (token_hash TEXT PRIMARY KEY, account_id INT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, expires TIMESTAMPTZ NOT NULL)');
  console.log('[db] Postgres gotowy');
}
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
function scrypt(pw, salt) { return new Promise((res, rej) => crypto.scrypt(pw, salt, 64, { N: 16384, r: 8, p: 1 }, (e, k) => e ? rej(e) : res(k.toString('hex')))); }

async function accGet(nickLc) {
  if (!pool) return mem.accounts.get(nickLc) || null;
  const r = await pool.query('SELECT * FROM accounts WHERE nick_lc=$1', [nickLc]); return r.rows[0] || null;
}
async function accCreate(nick, salt, hash, profile) {
  if (!pool) { const a = { id: mem.accounts.size + 1, nick, nick_lc: nick.toLowerCase(), salt, hash, profile }; mem.accounts.set(a.nick_lc, a); return a; }
  const r = await pool.query('INSERT INTO accounts (nick, nick_lc, salt, hash, profile) VALUES ($1,$2,$3,$4,$5) RETURNING *', [nick, nick.toLowerCase(), salt, hash, profile]); return r.rows[0];
}
async function accSaveProfile(acc, profile) {
  if (!pool) { acc.profile = profile; return; }
  await pool.query('UPDATE accounts SET profile=$1, updated=now() WHERE id=$2', [profile, acc.id]);
}
async function tokenNew(acc) {
  const t = crypto.randomBytes(32).toString('hex');
  const exp = new Date(Date.now() + 180 * 24 * 3600 * 1000);
  if (!pool) mem.tokens.set(sha(t), { acc: acc.nick_lc, exp });
  else await pool.query('INSERT INTO tokens (token_hash, account_id, expires) VALUES ($1,$2,$3)', [sha(t), acc.id, exp]);
  return t;
}
async function tokenAcc(t) {
  if (!t || t.length < 20) return null;
  if (!pool) { const e = mem.tokens.get(sha(t)); return e && e.exp > new Date() ? mem.accounts.get(e.acc) : null; }
  const r = await pool.query('SELECT a.* FROM tokens t JOIN accounts a ON a.id=t.account_id WHERE t.token_hash=$1 AND t.expires>now()', [sha(t)]); return r.rows[0] || null;
}

// ---------------------------------------------------------------- pomocnicze
function clientIp(req) {
  const xf = (req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  let ip = xf || req.socket.remoteAddress || '';
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  return ip;
}
// host polaczony z serwerem kodow przez IPv6: gra podaje swoje publiczne IPv4 (api.ipify.org / UPnP), bo gra laczy sie po IPv4
function hostIp(ip, b) { return isIPv4(ip) ? ip : ((b && isIPv4(b.ip4) && !isPrivate(b.ip4)) ? b.ip4 : ip); }
function send(res, code, obj) {
  const b = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'Access-Control-Allow-Origin': '*' });
  res.end(b);
}
function body(req) {
  return new Promise((res) => {
    let d = ''; req.on('data', c => { d += c; if (d.length > 20000) req.destroy(); });
    req.on('end', () => { try { res(d ? JSON.parse(d) : {}); } catch { res(null); } });
    req.on('error', () => res(null));
  });
}
const NICK_RE = /^[A-Za-z0-9_\-\.]{3,16}$/;
const isIPv4 = s => /^\d{1,3}(\.\d{1,3}){3}$/.test(s) && s.split('.').every(o => +o <= 255);
const isPrivate = s => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(s);

// prosty limit zadan na IP
const hits = new Map();
function limited(ip, key, max, perMs) {
  const k = ip + '|' + key, now = Date.now();
  let e = hits.get(k); if (!e || now - e.t > perMs) { e = { t: now, n: 0 }; hits.set(k, e); }
  return ++e.n > max;
}
setInterval(() => { const now = Date.now(); for (const [k, e] of hits) if (now - e.t > 600000) hits.delete(k); }, 60000).unref();

// ---------------------------------------------------------------- serwery gier (pamiec - dane ulotne z natury)
const hosts = new Map();     // code -> host
const reserved = new Map();  // code -> { secret, until } (kod zwolniony, host moze go odzyskac)
function sweep() {
  const now = Date.now();
  for (const [c, h] of hosts) if (now - h.seen > HOST_TTL_MS) { hosts.delete(c); reserved.set(c, { secret: h.secret, until: now + CODE_KEEP_MS }); }
  for (const [c, r] of reserved) if (now > r.until) reserved.delete(c);
}
setInterval(sweep, 15000).unref();
function newCode() {
  for (let i = 0; i < 2000; i++) { const c = String(1000 + crypto.randomInt(9000)); if (!hosts.has(c) && !reserved.has(c)) return c; }
  for (let n = 1000; n <= 9999; n++) { const c = String(n); if (!hosts.has(c)) return c; }
  return null;
}
function probe(ip, port, ms = 3500) {
  return new Promise((res) => {
    if (!isIPv4(ip) || isPrivate(ip)) return res(false);
    const s = net.connect({ host: ip, port, timeout: ms });
    const done = v => { s.destroy(); res(v); };
    s.on('connect', () => done(true)); s.on('timeout', () => done(false)); s.on('error', () => done(false));
  });
}
const dns = require('dns').promises;
function validTunnel(t) { t = String(t || '').trim(); return /^[A-Za-z0-9.\-]{3,90}:\d{1,5}$/.test(t) ? t : ''; }
async function probeTunnel(t, ms = 3500) {
  if (!t) return null;
  const i = t.lastIndexOf(':'); const host = t.slice(0, i), port = parseInt(t.slice(i + 1));
  try { const a = isIPv4(host) ? host : (await dns.lookup(host, { family: 4 })).address; if (isPrivate(a)) return false; return await probe(a, port, ms); } catch (e) { return false; }
}
function addrs(h) {
  // kolejnosc prob u dolaczajacego: LAN (gdy ta sama siec) -> publiczne IP:port -> tunel
  const out = [];
  out.push({ kind: 'public', addr: h.ip + ':' + h.port, reachable: h.reachable });
  if (h.tunnel) out.push({ kind: 'tunnel', addr: h.tunnel, reachable: h.tunnelReachable });
  return out;
}
function listHost(h) {
  return { code: h.code, name: h.name, hostNick: h.hostNick, players: h.players, maxPlayers: h.maxPlayers, version: h.version, reachable: h.reachable || !!h.tunnelReachable };
}
function pubHost(h, reqIp) {
  return { code: h.code, ip: h.ip, port: h.port, lanIps: h.lanIps, sameNetwork: reqIp === h.ip, name: h.name, hostNick: h.hostNick, players: h.players, maxPlayers: h.maxPlayers, version: h.version, reachable: h.reachable, tunnel: h.tunnel || '', tunnelReachable: h.tunnelReachable, addrs: addrs(h), ageS: Math.round((Date.now() - h.created) / 1000) };
}

async function route(req, res) {
  const u = new URL(req.url, 'http://x'); const p = u.pathname; const ip = clientIp(req);
  if (req.method === 'OPTIONS') { res.writeHead(204, { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Content-Type, Authorization', 'Access-Control-Allow-Methods': 'GET, POST, PUT' }); return res.end(); }
  if (p === '/' || p === '/health') return send(res, 200, { ok: true, service: 'Hunter City API', version: VERSION, servers: hosts.size, db: !!pool });
  if (p === '/api/myip') return send(res, 200, { ip });

  // ---- hostowanie
  if (p === '/api/host' && req.method === 'POST') {
    if (limited(ip, 'host', 20, 60000)) return send(res, 429, { error: 'Za dużo prób - poczekaj minutę.' });
    const b = await body(req); if (!b) return send(res, 400, { error: 'zły JSON' });
    const port = Math.max(1, Math.min(65535, parseInt(b.port) || 7777));
    let code = null, secret = null;
    const want = String(b.wantCode || '');
    if (/^\d{4}$/.test(want) && b.secret) {
      const cur = hosts.get(want), r = reserved.get(want);
      if ((cur && cur.secret === b.secret) || (r && r.secret === b.secret)) { code = want; secret = b.secret; reserved.delete(want); }
    }
    if (!code) { code = newCode(); secret = crypto.randomBytes(16).toString('hex'); }
    if (!code) return send(res, 503, { error: 'Brak wolnych kodów.' });
    const lanIps = (Array.isArray(b.lanIps) ? b.lanIps : []).filter(isIPv4).slice(0, 6);
    const old = hosts.get(code);
    const hip = hostIp(ip, b);
    const h = { code, secret, ip: hip, port, lanIps, name: String(b.name || '').slice(0, 40), hostNick: String(b.hostNick || '').slice(0, 16), players: parseInt(b.players) || 1, maxPlayers: parseInt(b.maxPlayers) || 16, version: String(b.version || '').slice(0, 24), created: old ? old.created : Date.now(), seen: Date.now(), reachable: null, tunnel: validTunnel(b.tunnel), tunnelReachable: null };
    hosts.set(code, h);
    [h.reachable, h.tunnelReachable] = await Promise.all([probe(hip, port), probeTunnel(h.tunnel)]);
    console.log('[host] ' + code + ' ' + hip + ':' + port + ' reachable=' + h.reachable);
    return send(res, 200, { code, secret, publicIp: hip, port, reachable: h.reachable, tunnel: h.tunnel, tunnelReachable: h.tunnelReachable, ipIsPrivate: isPrivate(hip) });
  }
  if (p === '/api/heartbeat' && req.method === 'POST') {
    const b = await body(req); if (!b) return send(res, 400, { error: 'zły JSON' });
    const h = hosts.get(String(b.code || ''));
    if (!h || h.secret !== b.secret) return send(res, 404, { error: 'Nieznany kod - zarejestruj ponownie.' });
    h.seen = Date.now(); h.players = parseInt(b.players) || h.players;
    { const hip = hostIp(ip, b); if (h.ip !== hip) { h.ip = hip; h.reachable = null; } }
    if (b.tunnel !== undefined) { const t = validTunnel(b.tunnel); if (t !== h.tunnel) { h.tunnel = t; h.tunnelReachable = null; } }
    if (b.recheck || h.reachable === null) h.reachable = await probe(h.ip, h.port);
    if (h.tunnel && (b.recheck || h.tunnelReachable === null)) h.tunnelReachable = await probeTunnel(h.tunnel);
    return send(res, 200, { ok: true, code: h.code, publicIp: h.ip, reachable: h.reachable, tunnel: h.tunnel, tunnelReachable: h.tunnelReachable });
  }
  if (p === '/api/unhost' && req.method === 'POST') {
    const b = await body(req) || {};
    const h = hosts.get(String(b.code || ''));
    if (h && h.secret === b.secret) { hosts.delete(h.code); reserved.set(h.code, { secret: h.secret, until: Date.now() + CODE_KEEP_MS }); }
    return send(res, 200, { ok: true });
  }
  let m = p.match(/^\/api\/lookup\/(\d{4})$/);
  if (m && req.method === 'GET') {
    if (limited(ip, 'lookup', 60, 60000)) return send(res, 429, { error: 'Za dużo prób - poczekaj minutę.' });
    const h = hosts.get(m[1]);
    if (!h) return send(res, 404, { error: 'Nie ma serwera z kodem ' + m[1] + ' (host musi mieć włączoną grę w trybie Hostuj grę).' });
    return send(res, 200, pubHost(h, ip));
  }
  if (p === '/api/servers' && req.method === 'GET') {
    const list = [...hosts.values()].sort((a, b) => b.players - a.players).slice(0, 30).map(listHost);
    return send(res, 200, { servers: list });
  }

  // ---- konta
  if ((p === '/api/register' || p === '/api/login') && req.method === 'POST') {
    if (limited(ip, 'auth', 12, 60000)) return send(res, 429, { error: 'Za dużo prób logowania - poczekaj minutę.' });
    const b = await body(req); if (!b) return send(res, 400, { error: 'zły JSON' });
    const nick = String(b.nick || '').trim(), pw = String(b.password || '');
    if (!NICK_RE.test(nick)) return send(res, 400, { error: 'Nick: 3-16 znaków (litery, cyfry, _ - .)' });
    if (pw.length < 4 || pw.length > 64) return send(res, 400, { error: 'Hasło: 4-64 znaki.' });
    let acc = await accGet(nick.toLowerCase());
    if (p === '/api/register') {
      if (acc) return send(res, 409, { error: 'Ten nick ma już konto - zaloguj się.' });
      const salt = crypto.randomBytes(16).toString('hex');
      const prof = (b.profile && typeof b.profile === 'object') ? b.profile : {};
      acc = await accCreate(nick, salt, await scrypt(pw, salt), JSON.stringify(cleanProfile(prof)));
    } else {
      if (!acc) return send(res, 404, { error: 'Nie ma konta o takim nicku.' });
      const h = await scrypt(pw, acc.salt);
      if (!crypto.timingSafeEqual(Buffer.from(h, 'hex'), Buffer.from(acc.hash, 'hex'))) return send(res, 401, { error: 'Złe hasło.' });
    }
    const token = await tokenNew(acc);
    return send(res, 200, { ok: true, nick: acc.nick, token, profile: typeof acc.profile === 'string' ? JSON.parse(acc.profile) : acc.profile });
  }
  if (p === '/api/profile') {
    const t = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    const acc = await tokenAcc(t);
    if (!acc) return send(res, 401, { error: 'Sesja wygasła - zaloguj się ponownie.' });
    if (req.method === 'GET') return send(res, 200, { ok: true, nick: acc.nick, profile: typeof acc.profile === 'string' ? JSON.parse(acc.profile) : acc.profile });
    if (req.method === 'PUT' || req.method === 'POST') {
      const b = await body(req); if (!b || typeof b.profile !== 'object') return send(res, 400, { error: 'zły JSON' });
      const prof = cleanProfile(b.profile);
      await accSaveProfile(acc, JSON.stringify(prof));
      return send(res, 200, { ok: true });
    }
  }
  return send(res, 404, { error: 'nie ma takiej ścieżki' });
}
function cleanProfile(p) {
  const out = {};
  if (typeof p.skin === 'string') out.skin = p.skin.slice(0, 200);
  const st = (p.stats && typeof p.stats === 'object') ? p.stats : {};
  out.stats = {};
  for (const k of ['kills', 'pvpKills', 'deaths', 'nights', 'playSec', 'bestMin', 'eggs']) { const v = Number(st[k]); if (Number.isFinite(v) && v >= 0) out.stats[k] = Math.min(Math.floor(v), 1e9); }
  // FAZA 3: portfel
  const m = Number(p.money); if (Number.isFinite(m) && m >= 0) out.money = Math.min(Math.floor(m), 9999999);
  const u = Number(p.upgrades); if (Number.isFinite(u) && u >= 0) out.upgrades = Math.floor(u) & 15;
  const g = Number(p.garage); if (Number.isFinite(g) && g >= 0) out.garage = Math.floor(g) & 0xFFFFF;   // FAZA 4: pojazdy + tuning
  const ac = Number(p.ach); if (Number.isFinite(ac) && ac >= 0) out.ach = Math.floor(ac) & 0xFFFF;   // FAZA 5: osiagniecia
  const mi = Number(p.missions); if (Number.isFinite(mi) && mi >= 0) out.missions = Math.min(999999, Math.floor(mi));   // FAZA 5: wykonane misje
  if (typeof p.clan === 'string') { const c = p.clan.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 5); out.clan = c.length >= 2 ? c : ''; }   // FAZA 6: tag klanu
  return out;
}

const srv = http.createServer((req, res) => { route(req, res).catch(e => { console.error(e); send(res, 500, { error: 'Błąd serwera API.' }); }); });
dbInit().catch(e => { console.error('[db] init nieudany, konta w pamieci:', e.message); pool = null; }).finally(() => srv.listen(PORT, () => console.log('Hunter City API na porcie ' + PORT)));
