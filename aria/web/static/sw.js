/* Service worker: makes Aria installable and the shell load instantly.
 *
 * It caches the app shell ONLY. Analysis results are never cached - they come
 * from files on your machine that change, and a stale import table shown as
 * current would be worse than no answer at all.
 */

// Bump this whenever a shell file changes, or browsers keep serving the old
// one from cache and the fix never reaches anybody.
const CACHE = "aria-shell-v2";
const SHELL = [
  "/",
  "/index.html",
  "/styles.css",
  "/app.js",
  "/manifest.webmanifest",
  "/icon-192.png",
  "/icon-512.png",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(SHELL)).then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(
        keys.filter((key) => key !== CACHE).map((key) => caches.delete(key))
      ))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);

  // Never cache the API. Analysis must always be live.
  if (url.pathname.startsWith("/api/")) return;
  if (event.request.method !== "GET") return;

  event.respondWith(
    caches.match(event.request).then((hit) => hit || fetch(event.request))
  );
});
