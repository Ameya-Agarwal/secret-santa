// Secret Santa API — Cloudflare Pages Function backed by D1 (binding name: DB)
// Env: ADMIN_KEY (secret) unlocks the organiser endpoints.

const SESSION_DAYS = 60;
const MAX_FAILS = 10, LOCK_MS = 15 * 60 * 1000;
let schemaReady = false;

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers } });
const err = (msg, status = 400) => json({ error: msg }, status);

async function ensureSchema(db) {
  if (schemaReady) return;
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL, pass TEXT, salt TEXT, wish TEXT NOT NULL DEFAULT '[]', joined INTEGER NOT NULL, fails INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user_id TEXT NOT NULL, created INTEGER NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS assignments (giver TEXT PRIMARY KEY, receiver TEXT NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL)`),
  ]);
  schemaReady = true;
}

const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const randHex = n => hex(crypto.getRandomValues(new Uint8Array(n)));
async function hashPass(pass, saltHex) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveBits']);
  const salt = new Uint8Array(saltHex.match(/../g).map(h => parseInt(h, 16)));
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 100000 }, key, 256));
}
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

const okEmail = e => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e) && e.length <= 120;
const clean = (s, n) => String(s ?? '').trim().slice(0, n);
function cleanWish(list) {
  if (!Array.isArray(list)) return [];
  return list.slice(0, 25).map(i => {
    const text = clean(i?.text, 120), link = clean(i?.link, 400);
    return { text, link: /^https:\/\//i.test(link) ? link : '' };
  }).filter(i => i.text);
}

async function getSettings(db) {
  const { results } = await db.prepare('SELECT k, v FROM settings').all();
  const s = Object.fromEntries(results.map(r => [r.k, r.v]));
  return { budget: s.budget || '', date: s.date || '', drawn: s.drawn === '1', ids: JSON.parse(s.ids || '[]'), blocks: JSON.parse(s.blocks || '[]') };
}
const setSetting = (db, k, v) => db.prepare('INSERT INTO settings (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v').bind(k, String(v));

function cookieToken(req) {
  const m = (req.headers.get('cookie') || '').match(/(?:^|;\s*)ss_session=([a-f0-9]{64})/);
  return m ? m[1] : null;
}
async function currentUser(db, req) {
  const t = cookieToken(req);
  if (!t) return null;
  const row = await db.prepare('SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ? AND s.created > ?')
    .bind(t, Date.now() - SESSION_DAYS * 864e5).first();
  return row || null;
}
const sessionCookie = (token, maxAge) => `ss_session=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;

const rnd = n => crypto.getRandomValues(new Uint32Array(1))[0] % n;
function shuffle(a) { for (let i = a.length - 1; i > 0; i--) { const j = rnd(i + 1); [a[i], a[j]] = [a[j], a[i]]; } return a; }

// Returns Map giver -> receiver, or null if the "keep apart" rules make it impossible.
// Prefers one big loop (nobody can work out their Santa by elimination); falls back to any valid draw.
function makeDraw(ids, blocks) {
  const bad = new Set();
  for (const [a, b] of blocks) { bad.add(a + '|' + b); bad.add(b + '|' + a); }
  const ok = (g, r) => g !== r && !bad.has(g + '|' + r);
  for (let t = 0; t < 3000; t++) {
    const loop = shuffle(ids.slice());
    if (loop.every((g, i) => ok(g, loop[(i + 1) % loop.length]))) return new Map(loop.map((g, i) => [g, loop[(i + 1) % loop.length]]));
  }
  // backtracking search with random order
  const givers = shuffle(ids.slice()), used = new Set(), out = new Map();
  let steps = 0;
  const go = k => {
    if (k === givers.length) return true;
    if (++steps > 200000) return false;
    const g = givers[k];
    for (const r of shuffle(ids.filter(r => !used.has(r) && ok(g, r)))) {
      used.add(r); out.set(g, r);
      if (go(k + 1)) return true;
      used.delete(r); out.delete(g);
    }
    return false;
  };
  return go(0) ? out : null;
}

function staleInfo(settings, userIds) {
  const late = userIds.filter(i => !settings.ids.includes(i)).length;
  const gone = settings.ids.filter(i => !userIds.includes(i)).length;
  return { late, gone };
}

export async function onRequest({ request, env, params }) {
  if (!env.DB) return err('Database not connected. Add a D1 binding named DB in Cloudflare Pages settings.', 500);
  const db = env.DB;
  await ensureSchema(db);
  const route = (params.route || []).join('/');
  const method = request.method;

  let body = {};
  if (method !== 'GET') {
    if (!(request.headers.get('content-type') || '').includes('application/json')) return err('Expected JSON', 415);
    try { body = await request.json(); } catch { return err('Bad JSON'); }
  }

  // ---------- public / participant routes ----------
  if (route === 'login' && method === 'POST') {
    const email = clean(body.email, 120).toLowerCase(), pass = String(body.pass || ''), name = clean(body.name, 60);
    if (!okEmail(email)) return err("That email doesn't look right.");
    if (pass.length < 6 || pass.length > 100) return err('Passcode must be at least 6 characters.');
    let u = await db.prepare('SELECT * FROM users WHERE email = ?').bind(email).first();
    const now = Date.now();
    if (!u) {
      if (!name) return json({ needName: true, error: "Welcome! You're new here — add your name to join." }, 400);
      const salt = randHex(16), id = randHex(12);
      await db.prepare('INSERT INTO users (id, email, name, pass, salt, wish, joined) VALUES (?, ?, ?, ?, ?, ?, ?)')
        .bind(id, email, name, await hashPass(pass, salt), salt, '[]', now).run();
      u = { id };
    } else if (!u.pass) {
      // organiser reset this passcode: the next one entered becomes the new one
      const salt = randHex(16);
      await db.prepare('UPDATE users SET pass = ?, salt = ?, fails = 0, locked_until = 0 WHERE id = ?').bind(await hashPass(pass, salt), salt, u.id).run();
    } else {
      if (u.locked_until > now) return err('Too many wrong passcodes. Try again in 15 minutes, or ask the organiser to reset yours.', 429);
      const ok = safeEqual(await hashPass(pass, u.salt), u.pass);
      if (!ok) {
        const fails = u.fails + 1;
        await db.prepare('UPDATE users SET fails = ?, locked_until = ? WHERE id = ?').bind(fails >= MAX_FAILS ? 0 : fails, fails >= MAX_FAILS ? now + LOCK_MS : 0, u.id).run();
        return err('Wrong passcode for that email.', 401);
      }
      await db.prepare('UPDATE users SET fails = 0 WHERE id = ?').bind(u.id).run();
    }
    const token = randHex(32);
    await db.prepare('INSERT INTO sessions (token, user_id, created) VALUES (?, ?, ?)').bind(token, u.id, now).run();
    return json({ ok: true }, 200, { 'set-cookie': sessionCookie(token, SESSION_DAYS * 86400) });
  }

  if (route === 'logout' && method === 'POST') {
    const t = cookieToken(request);
    if (t) await db.prepare('DELETE FROM sessions WHERE token = ?').bind(t).run();
    return json({ ok: true }, 200, { 'set-cookie': sessionCookie('', 0) });
  }

  if (route.startsWith('admin')) return admin(route, method, body, request, env, db);

  const me = await currentUser(db, request);
  if (!me) return err('Not logged in', 401);

  if (route === 'state' && method === 'GET') {
    const [{ results: users }, settings, a] = await Promise.all([
      db.prepare('SELECT id, name, wish FROM users ORDER BY name COLLATE NOCASE').all(),
      getSettings(db),
      db.prepare('SELECT receiver FROM assignments WHERE giver = ?').bind(me.id).first(),
    ]);
    let match = null;
    if (settings.drawn && a) {
      const r = await db.prepare('SELECT name, email, wish FROM users WHERE id = ?').bind(a.receiver).first();
      match = r ? { name: r.name, email: r.email, wish: JSON.parse(r.wish) } : { gone: true };
    }
    return json({
      me: { id: me.id, name: me.name, email: me.email, wish: JSON.parse(me.wish) },
      people: users.filter(u => u.id !== me.id).map(u => ({ name: u.name, wish: JSON.parse(u.wish) })),
      count: users.length,
      game: { budget: settings.budget, date: settings.date, drawn: settings.drawn, inDraw: settings.ids.includes(me.id) },
      match,
    });
  }

  if (route === 'me' && method === 'PUT') {
    const name = clean(body.name, 60);
    if (!name) return err('Please enter your name.');
    await db.prepare('UPDATE users SET name = ? WHERE id = ?').bind(name, me.id).run();
    return json({ ok: true });
  }

  if (route === 'wish' && method === 'PUT') {
    await db.prepare('UPDATE users SET wish = ? WHERE id = ?').bind(JSON.stringify(cleanWish(body.wish)), me.id).run();
    return json({ ok: true });
  }

  return err('Not found', 404);
}

async function admin(route, method, body, request, env, db) {
  if (!env.ADMIN_KEY) return err('ADMIN_KEY is not set in Cloudflare.', 500);
  if (!safeEqual(request.headers.get('x-admin-key') || '', env.ADMIN_KEY)) return err('Wrong organiser key.', 403);

  const loadAll = async () => {
    const { results } = await db.prepare('SELECT id, name, email, wish, pass IS NULL AS reset FROM users ORDER BY name COLLATE NOCASE').all();
    return results;
  };

  if (route === 'admin' && method === 'GET') {
    const [users, settings] = await Promise.all([loadAll(), getSettings(db)]);
    return json({
      people: users.map(u => ({ id: u.id, name: u.name, email: u.email, wishes: JSON.parse(u.wish).length, reset: !!u.reset })),
      game: { budget: settings.budget, date: settings.date, drawn: settings.drawn },
      blocks: settings.blocks.filter(([a, b]) => users.some(u => u.id === a) && users.some(u => u.id === b)),
      ...staleInfo(settings, users.map(u => u.id)),
    });
  }

  if (route === 'admin/settings' && method === 'PUT') {
    const date = /^\d{4}-\d{2}-\d{2}$/.test(body.date || '') ? body.date : '';
    await db.batch([setSetting(db, 'budget', clean(body.budget, 40)), setSetting(db, 'date', date)]);
    return json({ ok: true });
  }

  if (route === 'admin/blocks' && method === 'PUT') {
    const ids = new Set((await loadAll()).map(u => u.id));
    const seen = new Set(), blocks = [];
    for (const pair of Array.isArray(body.blocks) ? body.blocks.slice(0, 200) : []) {
      if (!Array.isArray(pair) || pair.length !== 2) continue;
      const [a, b] = pair.map(String).sort();
      if (a === b || !ids.has(a) || !ids.has(b) || seen.has(a + '|' + b)) continue;
      seen.add(a + '|' + b); blocks.push([a, b]);
    }
    await setSetting(db, 'blocks', JSON.stringify(blocks)).run();
    return json({ ok: true, blocks });
  }

  if (route === 'admin/draw' && method === 'POST') {
    const ids = (await loadAll()).map(u => u.id);
    if (ids.length < 3) return err('You need at least 3 people to draw names.');
    const { blocks } = await getSettings(db);
    const pairs = makeDraw(ids, blocks.filter(([a, b]) => ids.includes(a) && ids.includes(b)));
    if (!pairs) return err('No draw is possible with these "keep apart" rules. Remove one or two and try again.');
    const stmts = [db.prepare('DELETE FROM assignments')];
    for (const [g, r] of pairs) stmts.push(db.prepare('INSERT INTO assignments (giver, receiver) VALUES (?, ?)').bind(g, r));
    stmts.push(setSetting(db, 'drawn', '1'), setSetting(db, 'ids', JSON.stringify(ids)));
    await db.batch(stmts);
    return json({ ok: true, count: ids.length });
  }

  if (route === 'admin/undo' && method === 'POST') {
    await db.batch([db.prepare('DELETE FROM assignments'), setSetting(db, 'drawn', '0'), setSetting(db, 'ids', '[]')]);
    return json({ ok: true });
  }

  const m = route.match(/^admin\/person\/([a-f0-9]{24})(\/reset)?$/);
  if (m && method === 'POST' && m[2]) {
    await db.batch([
      db.prepare('UPDATE users SET pass = NULL, salt = NULL, fails = 0, locked_until = 0 WHERE id = ?').bind(m[1]),
      db.prepare('DELETE FROM sessions WHERE user_id = ?').bind(m[1]),
    ]);
    return json({ ok: true });
  }
  if (m && method === 'DELETE' && !m[2]) {
    await db.batch([
      db.prepare('DELETE FROM users WHERE id = ?').bind(m[1]),
      db.prepare('DELETE FROM sessions WHERE user_id = ?').bind(m[1]),
      db.prepare('DELETE FROM assignments WHERE giver = ?').bind(m[1]),
    ]);
    return json({ ok: true });
  }

  return err('Not found', 404);
}
