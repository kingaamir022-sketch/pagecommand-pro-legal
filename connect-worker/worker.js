/* PageCommand Pro Connect Relay — Cloudflare Worker (free tier).
 *
 * Lets a Facebook profile logged in ANYWHERE (RDP, IXBrowser, phone,
 * another PC) connect to the owner's PageCommand Pro app, which polls
 * this worker and decrypts the result locally.
 *
 * Secrets (Worker secrets, NEVER in code/chat/repo):
 *   META_APP_ID, META_APP_SECRET, RELAY_KEY
 * Bindings:
 *   RELAY_KV — KV namespace; every record carries a <=15 min TTL.
 *              Without it an in-memory Map is used (dev only: a worker
 *              restart loses pending links, which then just expire).
 *
 * Security shape:
 *  - /links and /claim require Authorization: Bearer RELAY_KEY, so
 *    strangers cannot use this worker as a token exchanger.
 *  - The OAuth state secret is stored only as its SHA-256 hash.
 *  - The exchanged token is encrypted to the PC app's per-link ECDH
 *    public key before storage; only ciphertext rests in KV, max
 *    15 minutes, deleted on first claim. The worker cannot read it
 *    back (it never holds the private key).
 *  - Identity is checked against the expected profile before the
 *    token is sealed; a mismatch stores only a failure marker.
 *  - Basic per-IP rate limits on every endpoint.
 */
const TTL_MS = 15 * 60 * 1000;
const GRAPH = 'v27.0';
const mem = new Map();

function store(env) {
  if (env && env.RELAY_KV) return env.RELAY_KV;
  return {
    async get(k) { const e = mem.get(k); if (!e || Date.now() > e.exp) { mem.delete(k); return null; } return e.v; },
    async put(k, v, opts) { mem.set(k, { v, exp: Date.now() + ((opts && opts.expirationTtl) || 900) * 1000 }); },
    async delete(k) { mem.delete(k); },
  };
}
function json(obj, status) {
  return new Response(JSON.stringify(obj), { status: status || 200, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
}
function htmlPage(title, body) {
  return new Response('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' + title + '</title></head><body style="font-family:system-ui,sans-serif;max-width:520px;margin:60px auto;padding:0 20px;text-align:center;color:#141f3d"><h2>' + title + '</h2><p>' + body + '</p></body></html>',
    { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
}
async function sha256Hex(s) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(s || '')));
  return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, '0')).join('');
}
function safeEq(a, b) {
  const x = String(a || ''), y = String(b || '');
  if (!x || x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return diff === 0;
}
function authed(req, env) {
  return Boolean(env.RELAY_KEY) && safeEq(req.headers.get('Authorization') || '', 'Bearer ' + env.RELAY_KEY);
}
async function rateLimit(env, req, bucket, limit) {
  const ip = req.headers.get('CF-Connecting-IP') || 'unknown';
  const kv = store(env);
  const key = 'rl:' + bucket + ':' + ip + ':' + Math.floor(Date.now() / 60000);
  const n = Number(await kv.get(key)) || 0;
  if (n >= limit) return false;
  await kv.put(key, String(n + 1), { expirationTtl: 120 });
  return true;
}
const RESERVED = new Set(['profile.php', 'people', 'pages', 'groups', 'events', 'watch', 'marketplace', 'gaming', 'login', 'dialog', 'sharer', 'share.php', 'photo', 'photos', 'videos', 'reels', 'stories', 'help', 'settings', 'me', 'home.php']);
function identityFromUrl(url) {
  const out = { id: null, username: null };
  if (!url || typeof url !== 'string') return out;
  let u; try { u = new URL(url); } catch { return out; }
  const idParam = u.searchParams.get('id');
  if (idParam && /^\d+$/.test(idParam)) out.id = idParam;
  const segs = u.pathname.split('/').filter(s => s !== '');
  const first = segs.length ? decodeURIComponent(segs[0]) : '';
  if (first) {
    if (/^\d+$/.test(first)) { if (!out.id) out.id = first; }
    else if (!RESERVED.has(first.toLowerCase())) out.username = first.toLowerCase();
  }
  return out;
}
function verifyIdentity(expected, identity) {
  const exp = expected || { id: null, username: null };
  const act = identityFromUrl(identity && identity.link);
  if (identity && identity.id != null && String(identity.id) !== '') act.id = String(identity.id);
  if (exp.id && act.id && exp.id === act.id) return true;
  if (exp.id && act.id && exp.idKind === 'meta') return false;
  // URL/global id vs app-scoped /me id: not comparable, never refuse
  // on that alone (v2.64.3). Username mismatch still refuses.
  if (exp.username && act.username) return exp.username === act.username;
  return true; // not determinable: the one-time state remains the gate
}
function b64url(buf) {
  let s = '';
  const bytes = new Uint8Array(buf);
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
async function sealForApp(publicKeyJwk, claimId, payloadObj) {
  const appPub = await crypto.subtle.importKey('jwk', publicKeyJwk, { name: 'ECDH', namedCurve: 'P-256' }, true, []);
  const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: appPub }, eph.privateKey, 256);
  const hkdfKey = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  const aes = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new TextEncoder().encode(String(claimId)), info: new TextEncoder().encode('pcp-connect-relay-v1') },
    hkdfKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aes, new TextEncoder().encode(JSON.stringify(payloadObj)));
  const epk = await crypto.subtle.exportKey('jwk', eph.publicKey);
  return { v: 1, epk: { kty: epk.kty, crv: epk.crv, x: epk.x, y: epk.y }, iv: b64url(iv), ct: b64url(ct) };
}
async function graphJson(url) {
  const r = await fetch(url);
  return r.json().catch(() => ({}));
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const kv = store(env);
    if (url.pathname === '/health') return json({ ok: true, service: 'pcp-connect-relay' });

    if (url.pathname === '/links' && req.method === 'POST') {
      if (!authed(req, env)) return json({ error: 'unauthorized' }, 401);
      if (!(await rateLimit(env, req, 'links', 30))) return json({ error: 'rate limited' }, 429);
      let b; try { b = await req.json(); } catch { return json({ error: 'bad json' }, 400); }
      if (!/^[a-f0-9]{24}$/.test(b.claimId || '') || !/^[a-f0-9]{64}$/.test(b.stateHash || '') ||
          !b.publicKeyJwk || b.publicKeyJwk.kty !== 'EC' || b.publicKeyJwk.crv !== 'P-256' || !b.publicKeyJwk.x || !b.publicKeyJwk.y) {
        return json({ error: 'bad link registration' }, 400);
      }
      const ttlMs = Math.min(Math.max(Number(b.ttlMs) || TTL_MS, 60000), TTL_MS);
      await kv.put('link:' + b.claimId, JSON.stringify({
        stateHash: b.stateHash, publicKeyJwk: b.publicKeyJwk,
        expected: b.expected || { id: null, username: null },
        profileName: String(b.profileName || '').slice(0, 120),
        expiresAt: Date.now() + ttlMs,
      }), { expirationTtl: Math.ceil(ttlMs / 1000) });
      return json({ ok: true, callbackUrl: url.origin + '/oauth/callback' });
    }

    if (url.pathname === '/oauth/callback' && req.method === 'GET') {
      if (!(await rateLimit(env, req, 'cb', 30))) return htmlPage('Too many attempts', 'Thodi dair baad dobara koshish karein.');
      const code = url.searchParams.get('code') || '';
      const state = url.searchParams.get('state') || '';
      const m = state.match(/^cl2\.([a-f0-9]{24})\.([a-f0-9]{48})$/);
      if (!code || !m) return htmlPage('Link theek nahi', 'Yeh connect link mukammal nahi hai. App se naya link bana kar dobara koshish karein.');
      const claimId = m[1];
      const raw = await kv.get('link:' + claimId);
      if (!raw) return htmlPage('Link expire ho gaya', 'Yeh link expire ya istemal ho chuka hai. App se naya link bana kar dobara koshish karein.');
      const link = JSON.parse(raw);
      await kv.delete('link:' + claimId); // one-time, even on failure
      if (Date.now() > link.expiresAt || !safeEq(await sha256Hex(m[2]), link.stateHash)) {
        return htmlPage('Link expire ho gaya', 'Yeh link expire ho chuka hai. App se naya link bana kar dobara koshish karein.');
      }
      try {
        const redirectUri = url.origin + '/oauth/callback';
        const ex = await graphJson('https://graph.facebook.com/' + GRAPH + '/oauth/access_token?client_id=' + encodeURIComponent(env.META_APP_ID) +
          '&client_secret=' + encodeURIComponent(env.META_APP_SECRET) + '&redirect_uri=' + encodeURIComponent(redirectUri) + '&code=' + encodeURIComponent(code));
        if (!ex.access_token) throw new Error('exchange failed: ' + ((ex.error && (ex.error.message || ex.error.code)) || 'unknown'));
        let token = ex.access_token, expiresIn = ex.expires_in || null;
        const ll = await graphJson('https://graph.facebook.com/' + GRAPH + '/oauth/access_token?grant_type=fb_exchange_token&client_id=' + encodeURIComponent(env.META_APP_ID) +
          '&client_secret=' + encodeURIComponent(env.META_APP_SECRET) + '&fb_exchange_token=' + encodeURIComponent(token));
        if (ll.access_token) { token = ll.access_token; expiresIn = ll.expires_in || expiresIn; }
        const me = await graphJson('https://graph.facebook.com/' + GRAPH + '/me?fields=id,name,link,picture.type(large)&access_token=' + encodeURIComponent(token));
        if (!me.id) throw new Error('identity failed');
        const identity = { id: String(me.id), name: me.name || '', link: me.link || '', pictureUrl: (me.picture && me.picture.data && me.picture.data.url) || null };
        if (!verifyIdentity(link.expected, identity)) {
          await kv.put('result:' + claimId, JSON.stringify({ status: 'failed', reason: 'identity-mismatch' }), { expirationTtl: 900 });
          return htmlPage('Ghalat profile', 'Yeh Facebook profile woh nahi hai jis ke liye link bana tha, is liye kuch connect nahi hua. Sahi profile login karke naya link istemal karein.');
        }
        const sealed = await sealForApp(link.publicKeyJwk, claimId, { token, expiresIn, identity });
        await kv.put('result:' + claimId, JSON.stringify({ status: 'ready', payload: sealed }), { expirationTtl: 900 });
        return htmlPage('Connect ho gaya ✓', 'Profile PageCommand Pro mein connect ho rahi hai. Yeh tab band kar sakte hain.');
      } catch (e) {
        await kv.put('result:' + claimId, JSON.stringify({ status: 'failed', reason: 'exchange-failed', detail: String(e && e.message || '').slice(0,200) }), { expirationTtl: 900 });
        return htmlPage('Connect nahi hua', 'Meta se permission mukammal nahi hui. App se naya link bana kar dobara koshish karein.');
      }
    }

    if (url.pathname === '/claim' && req.method === 'POST') {
      if (!authed(req, env)) return json({ error: 'unauthorized' }, 401);
      if (!(await rateLimit(env, req, 'claim', 120))) return json({ error: 'rate limited' }, 429);
      let b; try { b = await req.json(); } catch { return json({ error: 'bad json' }, 400); }
      if (!/^[a-f0-9]{24}$/.test(b.claimId || '')) return json({ error: 'bad claim' }, 400);
      const raw = await kv.get('result:' + b.claimId);
      if (!raw) {
        const pending = await kv.get('link:' + b.claimId);
        return json({ status: pending ? 'pending' : 'expired' });
      }
      await kv.delete('result:' + b.claimId); // one-time claim
      return json(JSON.parse(raw));
    }

    return json({ error: 'not found' }, 404);
  },
};
