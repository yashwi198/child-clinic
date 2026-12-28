'use strict';
/* CHILD CLINIC server. It stores locked records and never has the key that opens them.
   Three gates stand before a record: the website password (SITE_PASSWORD), the doctor's own password, and approval of the device. */
const http = require('http'), fs = require('fs'), path = require('path'), zlib = require('zlib'), { createHash, createHmac, randomBytes, randomInt, timingSafeEqual } = require('crypto'), { Pool } = require('pg');
const SITE = process.env.SITE_PASSWORD || '', MAX = 12e6, OPEN = process.env.LOCAL_TEST === '1';
const pool = process.env.DATABASE_URL ? new Pool({ connectionString: process.env.DATABASE_URL, max: 5, ssl: /sslmode=require/.test(process.env.DATABASE_URL) ? { rejectUnauthorized: true } : undefined }) : null;
const sha = s => createHash('sha256').update(s).digest('hex'), same = (a, b) => { const x = Buffer.from(sha(String(a))), y = Buffer.from(sha(String(b))); return timingSafeEqual(x, y); };
const SCHEMA = `
CREATE TABLE IF NOT EXISTS clinic(one boolean PRIMARY KEY DEFAULT true CHECK(one), vault text NOT NULL, vault_no int NOT NULL DEFAULT 1, pw_salt text NOT NULL, pw_hash text NOT NULL, rc_salt text NOT NULL, rc_hash text NOT NULL, seq bigint NOT NULL DEFAULT 0, letters int NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS devices(id text PRIMARY KEY, name text NOT NULL, token_hash text NOT NULL UNIQUE, letter text NOT NULL, code text NOT NULL, status text NOT NULL CHECK(status IN ('waiting','approved','removed')), made timestamptz NOT NULL DEFAULT now(), seen timestamptz);
CREATE TABLE IF NOT EXISTS recs(id text PRIMARY KEY, rev bigint NOT NULL, ct text NOT NULL, at timestamptz NOT NULL DEFAULT now(), device text NOT NULL);
CREATE INDEX IF NOT EXISTS recs_rev ON recs(rev);
CREATE TABLE IF NOT EXISTS old_recs(id text NOT NULL, rev bigint NOT NULL, ct text NOT NULL, at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(id, rev));
CREATE TABLE IF NOT EXISTS access_log(n bigserial PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(), device text, act text NOT NULL, ip text);`;

class Stop extends Error { constructor(code, text, more) { super(text); this.code = code; this.more = more; } }
const str = (x, max, min = 1) => { if (typeof x !== 'string' || x.length < min || x.length > max) throw new Stop(400, 'The request is not valid.'); return x; };
/* Wrong passwords are counted for everyone together, because an address can be changed easily.
   Between tooMany() and miss() there must be no "await": otherwise many guesses sent at the same moment would all pass the limit. */
const wrong = { site: [], pw: [] }, LIMIT = { site: 50, pw: 10 };
const tooMany = k => { wrong[k] = wrong[k].filter(t => Date.now() - t < 9e5); if (wrong[k].length >= LIMIT[k]) throw new Stop(429, 'Too many wrong passwords. Try again in 15 minutes.'); };
const miss = async (k, text, note) => { wrong[k].push(Date.now()); await note?.(); await new Promise(r => setTimeout(r, OPEN ? 10 : 1000)); throw new Stop(403, text); };
const log = (q, device, act) => pool.query('INSERT INTO access_log(device,act,ip) VALUES($1,$2,$3)', [device, act, q.ip]);
async function tx(f) { const c = await pool.connect(); try { await c.query('BEGIN'); const r = await f(c); await c.query('COMMIT'); return r; } catch (e) { await c.query('ROLLBACK').catch(() => { }); throw e; } finally { c.release(); } }
const LET = 'CDEFGHJKLMNPQRSTUVWXYZAB', letter = n => (n >= LET.length ? letter(Math.floor(n / LET.length) - 1) : '') + LET[n % LET.length];
async function addDevice(c, name, status) {
  const n = (await c.query('UPDATE clinic SET letters=letters+1 RETURNING letters')).rows[0].letters - 1, d = { id: randomBytes(9).toString('hex'), token: randomBytes(32).toString('hex'), letter: letter(n), code: String(randomInt(1e6)).padStart(6, '0') };
  await c.query('INSERT INTO devices(id,name,token_hash,letter,code,status,seen) VALUES($1,$2,$3,$4,$5,$6,now())', [d.id, name, sha(d.token), d.letter, d.code, status]); return d;
}
async function who(q, any) {
  const t = /^Bearer ([0-9a-f]{64})$/.exec(q.headers.authorization || ''); if (!t) throw new Stop(401, 'This device is not connected.');
  const d = (await pool.query('SELECT id,name,letter,code,status,seen FROM devices WHERE token_hash=$1', [sha(t[1])])).rows[0]; if (!d || d.status === 'removed') throw new Stop(403, 'This device was removed.', { removed: true });
  if (!any && d.status !== 'approved') throw new Stop(403, 'This device is waiting for approval.', { waiting: true });
  if (!d.seen || Date.now() - d.seen > 6e4) { await pool.query('UPDATE devices SET seen=now() WHERE id=$1', [d.id]); if (!d.seen || Date.now() - d.seen > 36e5) await log(q, d.id, 'opened'); } return d;
}
const clinic = async () => (await pool.query('SELECT * FROM clinic')).rows[0];
const secret = a => { if (!a) throw new Stop(400, 'The request is not valid.'); return [str(a.salt, 64, 16), sha(str(a.key, 128, 32))]; };

const API = {
  async state() { const c = await clinic(); return { clinic: !!c, pwSalt: c?.pw_salt, rcSalt: c?.rc_salt }; },
  /* Only once: the first device brings the locked key and becomes the first approved device. */
  async setup(q, b) {
    const pw = secret(b.pw), rc = secret(b.rc), v = str(b.vault, 5000), name = str(b.name, 60);
    const d = await tx(async c => { const r = await c.query('INSERT INTO clinic(vault,pw_salt,pw_hash,rc_salt,rc_hash) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING', [v, ...pw, ...rc]); if (!r.rowCount) throw new Stop(409, 'The clinic records are already set up. Connect this device instead.'); return addDevice(c, name, 'approved'); });
    await log(q, d.id, 'clinic set up'); return { ...d, vaultNo: 1 };
  },
  async join(q, b) {
    const c = await clinic(), name = str(b.name, 60), k = str(b.key, 128, 32); if (!c) throw new Stop(404, 'No clinic records are here yet.'); tooMany('pw');
    if (!same(sha(k), b.recovery ? c.rc_hash : c.pw_hash)) await miss('pw', b.recovery ? 'That recovery code is not correct.' : 'That is not the password that opens the software on your first device. It is different from the website password.', () => log(q, null, `wrong ${b.recovery ? 'recovery code' : 'password'} from "${name}"`));
    if ((await pool.query("SELECT count(*)::int n FROM devices WHERE status='waiting'")).rows[0].n >= 5) throw new Stop(429, 'Too many devices are waiting. Approve or refuse them first.');
    const d = await tx(x => addDevice(x, name, b.recovery ? 'approved' : 'waiting')); await log(q, d.id, b.recovery ? 'connected with the recovery code' : 'asked to connect'); return d;
  },
  async me(q) { const d = await who(q, true); if (d.status !== 'approved') return { status: d.status, code: d.code }; const c = await clinic(); return { status: d.status, vault: c.vault, vaultNo: c.vault_no }; },
  async devices(q) { const d = await who(q); return { me: d.id, list: (await pool.query("SELECT id,name,letter,status,made,seen,CASE WHEN status='waiting' THEN code END code FROM devices ORDER BY made")).rows, log: (await pool.query('SELECT l.at,l.act,l.ip,d.name FROM access_log l LEFT JOIN devices d ON d.id=l.device ORDER BY n DESC LIMIT 100')).rows }; },
  async approve(q, b) { const d = await who(q), r = await pool.query("UPDATE devices SET status='approved' WHERE id=$1 AND code=$2 AND status='waiting' RETURNING name", [str(b.id, 40), str(b.code, 6, 6)]); if (!r.rowCount) throw new Stop(409, 'That device is no longer waiting, or the number is different.'); await log(q, d.id, `approved "${r.rows[0].name}"`); return {}; },
  async remove(q, b) { const d = await who(q); if (b.id === d.id) throw new Stop(409, 'Use another device to remove this one.'); const r = await pool.query("UPDATE devices SET status='removed' WHERE id=$1 AND status<>'removed' RETURNING name", [str(b.id, 40)]); if (r.rowCount) await log(q, d.id, `removed "${r.rows[0].name}"`); return {}; },
  async vault(q, b) { const d = await who(q), pw = secret(b.pw), rc = b.rc ? secret(b.rc) : [null, null], r = await pool.query('UPDATE clinic SET vault=$1,pw_salt=$2,pw_hash=$3,rc_salt=COALESCE($5,rc_salt),rc_hash=COALESCE($6,rc_hash),vault_no=vault_no+1 WHERE vault_no=$4 RETURNING vault_no', [str(b.vault, 5000), ...pw, b.no | 0, ...rc]); if (!r.rowCount) throw new Stop(409, 'The password was changed on another device first.'); await log(q, d.id, b.rc ? 'made a new recovery code' : 'changed the password'); return { vaultNo: r.rows[0].vault_no }; },
  /* A change is taken only when it was made on the newest version. Otherwise the device must first look at the newer one. */
  async push(q, b) {
    const d = await who(q); if (!Array.isArray(b.items) || !b.items.length || b.items.length > 200) throw new Stop(400, 'The request is not valid.'); b.items.forEach(x => { if (!/^[0-9a-f]{64}$/.test(x?.id)) throw new Stop(400, 'The request is not valid.'); str(x.ct, MAX); if (!Number.isSafeInteger(x.base) || x.base < 0) throw new Stop(400, 'The request is not valid.'); });
    return tx(async c => {
      let seq = +(await c.query('SELECT seq FROM clinic FOR UPDATE')).rows[0].seq; const out = [];
      for (const x of b.items) {
        const was = (await c.query('SELECT rev,ct FROM recs WHERE id=$1', [x.id])).rows[0], rev = was ? +was.rev : 0; if (was && was.ct === x.ct) { out.push({ id: x.id, rev }); continue; } if (rev !== x.base) { out.push({ id: x.id, newer: true }); continue; }
        seq++; if (was && !x.purge && was.ct.length < 2e5) await c.query('INSERT INTO old_recs(id,rev,ct) VALUES($1,$2,$3)', [x.id, rev, was.ct]); if (x.purge) await c.query('DELETE FROM old_recs WHERE id=$1', [x.id]);
        await c.query('INSERT INTO recs(id,rev,ct,device) VALUES($1,$2,$3,$4) ON CONFLICT(id) DO UPDATE SET rev=$2,ct=$3,device=$4,at=now()', [x.id, seq, x.ct, d.id]); out.push({ id: x.id, rev: seq });
      }
      await c.query('UPDATE clinic SET seq=$1', [seq]); return { items: out };
    });
  },
  async pull(q, b) {
    await who(q); if (!Number.isSafeInteger(b.since) || b.since < 0) throw new Stop(400, 'The request is not valid.'); const c = await clinic(), meta = (await pool.query('SELECT id,rev,length(ct) n FROM recs WHERE rev>$1 AND rev<=$2 ORDER BY rev LIMIT 300', [b.since, c.seq])).rows;
    let n = 0; const take = []; for (const r of meta) { if (take.length && n + r.n > 6e6) break; n += r.n; take.push(r.id); } // large records travel in smaller parts
    const items = take.length ? (await pool.query('SELECT id,rev,ct FROM recs WHERE id=ANY($1) ORDER BY rev', [take])).rows.map(r => ({ id: r.id, rev: +r.rev, ct: r.ct })) : [], more = take.length < meta.length || meta.length === 300;
    return { items, more, upto: more ? +meta[take.length - 1].rev : +c.seq, vaultNo: c.vault_no };
  }
};

/* ---------- the website ---------- */
const file = f => fs.readFileSync(path.join(__dirname, f)), app = file('app.html'), gz = zlib.gzipSync(app), sw = file('sw.js'), ICONS = Object.fromEntries(['icon.png', 'icon-192.png'].map(f => ['/' + f, file(f)])), man = JSON.stringify({ name: 'CHILD CLINIC', short_name: 'CHILD CLINIC', id: '/', start_url: '/', scope: '/', lang: 'en', display: 'standalone', background_color: '#eef2f4', theme_color: '#17354a', icons: [{ src: '/icon.png', sizes: '512x512', type: 'image/png', purpose: 'any' }, { src: '/icon.png', sizes: '512x512', type: 'image/png', purpose: 'maskable' }, { src: '/icon-192.png', sizes: '192x192', type: 'image/png', purpose: 'any' }] });
const SHOW = "if(/iPhone|iPad|iPod/.test(navigator.userAgent)||navigator.platform==='MacIntel'&&navigator.maxTouchPoints>1)if(!navigator.standalone&&!matchMedia('(display-mode: standalone)').matches)document.getElementById('i').hidden=false;document.getElementById('s').onchange=e=>{document.getElementsByName('p')[0].type=e.target.checked?'text':'password'}";
const HEAD = { 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex, nofollow', 'X-Frame-Options': 'DENY', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cross-Origin-Opener-Policy': 'same-origin', 'Cross-Origin-Resource-Policy': 'same-origin', 'Strict-Transport-Security': 'max-age=31536000', 'Permissions-Policy': 'camera=(), microphone=(), geolocation=()', 'Content-Security-Policy': `default-src 'none'; script-src 'sha256-${createHash('sha256').update(SHOW).digest('base64')}'; style-src 'unsafe-inline'; img-src 'self'; manifest-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'` };
/* Only the scripts that are in app.html may run, each named by its fingerprint. Text that gets into the page can never run as a program. */
const prints = [...app.toString().matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => `'sha256-${createHash('sha256').update(m[1]).digest('base64')}'`).join(' ');
const APPCSP = `default-src 'none'; script-src ${prints}; style-src 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' https://graph.facebook.com; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`;
const pass = () => createHmac('sha256', SITE).update('child-clinic-site-1').digest('hex'), inside = q => same(/(?:^|;\s*)site=([0-9a-f]{64})/.exec(q.headers.cookie || '')?.[1] || '', pass());
const enter = t => `<!DOCTYPE html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="apple-mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-title" content="CHILD CLINIC"><link rel="manifest" href="/manifest.json"><link rel="apple-touch-icon" href="/icon.png"><title>CHILD CLINIC</title><style>body{font:16px system-ui;background:#eef2f4;color:#1d2b38}form{max-width:360px;margin:12vh auto;background:#fff;padding:26px;border-radius:12px}h1{font-size:22px;margin:0 0 12px}input,button{font:inherit;width:100%;box-sizing:border-box;padding:10px;margin:8px 0;border:1px solid #b9c5ce;border-radius:7px}button{background:#1b5e86;color:#fff}</style><form method="post" action="/enter"><h1>CHILD CLINIC</h1><p id="i" hidden style="background:#e3eff6;padding:10px;border-radius:7px"><b>Put the app on this device first.</b> In Safari press the Share button, then "Add to Home Screen", then "Add". Open CHILD CLINIC from its icon and continue there.</p>${t ? `<p style="color:#a61b1b">${t}</p>` : ''}<label>Website password<input type="password" name="p" required autofocus autocapitalize="none" autocorrect="off" spellcheck="false" autocomplete="current-password"></label><label><input type="checkbox" id="s" style="width:auto"> Show what I type</label><button>Continue</button></form><script>${SHOW}</script></html>`;
const read = (q, max) => new Promise((ok, no) => { const a = []; let n = 0; q.on('data', d => { n += d.length; if (n > max) { no(new Stop(413, 'The request is too large.')); q.destroy(); } else a.push(d); }); q.on('end', () => ok(Buffer.concat(a).toString())); q.on('error', no); });
async function handle(q, r) {
  const u = q.url.split('?')[0], send = (code, body, type, more) => { r.writeHead(code, { ...HEAD, 'Content-Type': type, ...more }); r.end(q.method === 'HEAD' ? undefined : body); }, json = (code, o) => send(code, JSON.stringify(o), 'application/json');
  /* The first address in x-forwarded-for can be invented by the sender. Render's network sets the other two itself. */
  q.ip = String(q.headers['cf-connecting-ip'] || String(q.headers['x-forwarded-for'] || '').split(',').pop() || q.socket.remoteAddress || '').trim().slice(0, 60);
  if (u === '/healthz') return send(200, 'ok', 'text/plain');
  if (SITE.length < 12) return send(503, 'The site is closed. Set SITE_PASSWORD (at least 12 characters) in Render, under Environment.', 'text/plain');
  if (u === '/enter' && q.method === 'POST') { try { const p = new URLSearchParams(await read(q, 5000)).get('p') || ''; tooMany('site'); if (!same(p, SITE)) await miss('site', 'That is not the website password. It is the SITE_PASSWORD that you set in Render, not the password that opens your records.'); } catch (e) { if (!(e instanceof Stop)) throw e; return send(e.code, enter(e.message), 'text/html; charset=utf-8'); } return send(303, '', 'text/plain', { Location: '/', 'Set-Cookie': `site=${pass()}; Path=/; Max-Age=31536000; HttpOnly; SameSite=Lax${OPEN ? '' : '; Secure'}` }); }
  /* The name and icon are open, because a phone asks for them without the website password while it installs the app. They hold nothing about patients. */
  if (['GET', 'HEAD'].includes(q.method)) { if (u === '/manifest.json') return send(200, man, 'application/manifest+json'); if (Object.hasOwn(ICONS, u)) return send(200, ICONS[u], 'image/png', { 'Cross-Origin-Resource-Policy': 'cross-origin' }); }
  if (!inside(q)) return u.startsWith('/api/') ? json(401, { error: 'Open the website again and type its password.', site: true }) : u === '/' ? send(401, enter(''), 'text/html; charset=utf-8') : send(404, 'Not found', 'text/plain');
  if (u.startsWith('/api/')) {
    /* Only an approved device may send much. Everything else is short. */
    const f = Object.hasOwn(API, u.slice(5)) && API[u.slice(5)]; if (!f || q.method !== 'POST') return json(404, { error: 'Not found' }); if (!pool) return json(503, { error: 'The shared database is not set up yet.', none: true }); if (!/^application\/json/.test(q.headers['content-type'] || '')) return json(415, { error: 'The request is not valid.' });
    const push = u === '/api/push'; if (push) await who(q); let b; const t = await read(q, push ? MAX * 1.2 : 20000); try { b = JSON.parse(t || '{}'); if (!b || typeof b !== 'object') throw 0; } catch { throw new Stop(400, 'The request is not valid.'); } return json(200, await f(q, b));
  }
  if (!['GET', 'HEAD'].includes(q.method)) return send(405, 'Not allowed', 'text/plain');
  if (u === '/') return send(200, gz, 'text/html; charset=utf-8', { 'Content-Encoding': 'gzip', 'X-App': '1', 'Content-Security-Policy': APPCSP }); if (u === '/sw.js') return send(200, sw, 'text/javascript', { 'Content-Security-Policy': "default-src 'none'; connect-src 'self'" });
  return send(404, 'Not found', 'text/plain');
}
const server = http.createServer((q, r) => handle(q, r).catch(e => { const known = e instanceof Stop; if (!known) console.error('Request failed:', e.code || '', e.message); if (!r.headersSent) { r.writeHead(known ? e.code : 500, { ...HEAD, 'Content-Type': 'application/json' }); r.end(JSON.stringify({ error: known ? e.message : 'The server had a problem. Nothing was lost on this device.', ...(known && e.more) })); } }));
/* Old versions are kept 30 days and the access record 400 days. */
const tidy = () => pool && Promise.all([pool.query("DELETE FROM old_recs WHERE at<now()-interval '30 days'"), pool.query("DELETE FROM access_log WHERE at<now()-interval '400 days'"), pool.query("DELETE FROM devices WHERE status='waiting' AND made<now()-interval '1 day'")]).catch(e => console.error('Tidy failed:', e.message));
(async () => { if (pool) { pool.on('error', e => console.error('Database:', e.message)); await pool.query(SCHEMA); tidy(); setInterval(tidy, 6 * 36e5).unref(); } server.requestTimeout = 12e4; server.listen(process.env.PORT || 10000, '0.0.0.0', () => console.log('Ready', pool ? 'with' : 'without', 'database')); })().catch(e => { console.error('Could not start:', e.message); process.exit(1); });
