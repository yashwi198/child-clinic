/* Keeps a copy of the software (never of records) so that it opens without internet. */
const NAME = 'opd-app-1';
self.addEventListener('install', e => { self.skipWaiting(); e.waitUntil((async () => { const r = await fetch('/', { credentials: 'same-origin' }); if (r.ok && r.headers.get('X-App') === '1') await (await caches.open(NAME)).put('/', r); })()); });
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url); if (e.request.method !== 'GET' || u.origin !== location.origin || u.pathname !== '/') return;
  e.respondWith((async () => {
    const c = await caches.open(NAME), kept = await c.match('/');
    const fresh = fetch(e.request).then(async r => { if (r.ok && r.headers.get('X-App') === '1') await c.put('/', r.clone()); return r; }); if (!kept) return fresh; fresh.catch(() => { });
    const r = await Promise.race([fresh.catch(() => null), new Promise(ok => setTimeout(ok, 4000, null))]); return r && r.status < 500 ? r : kept;
  })());
});
