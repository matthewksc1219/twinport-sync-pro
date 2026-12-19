// Service worker：首次開啟需要網絡，之後離線可用。只快取自家靜態檔，唔快取用戶資料。
const CACHE = "twinport-v1.0.0";
const ASSETS = ["./", "index.html", "style.css", "app.js", "core.js",
  "manifest.webmanifest", "icon-192.png", "icon-512.png"];
self.addEventListener("install", e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(ASSETS)).then(() => self.skipWaiting()));
});
self.addEventListener("activate", e => {
  e.waitUntil(caches.keys().then(keys =>
    Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k)))));
});
self.addEventListener("fetch", e => {
  if (e.request.method !== "GET") return;
  const url = new URL(e.request.url);
  if (url.origin !== self.location.origin) return; // WebDAV 等外部請求唔快取
  e.respondWith(caches.match(e.request).then(hit => hit || fetch(e.request)));
});
