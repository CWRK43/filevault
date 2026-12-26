"use strict";
/* FileVault service worker: caches only this app's own files, so the
   installed web app works fully offline. Files you lock or unlock are
   never fetched, cached or sent anywhere. */
const CACHE_PREFIX = "filevault-";
const CACHE = CACHE_PREFIX + "v2";
const ASSETS = [
  ".", "index.html", "styles.css", "app.js", "vault.js",
  "manifest.webmanifest", "icon-192.png", "icon-512.png",
  "icon-maskable-512.png", "apple-touch-icon.png",
];
self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS))
    .then(() => self.skipWaiting()));
});
self.addEventListener("activate", (event) => {
  event.waitUntil(caches.keys()
    .then((keys) => Promise.all(keys.filter((k) => k.startsWith(CACHE_PREFIX) && k !== CACHE)
      .map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});
self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== "GET" || url.origin !== self.location.origin) return;
  // Stale-while-revalidate: instant offline start from cache, and the
  // cache is refreshed in the background so updates arrive next launch
  // instead of the installed app serving v1 forever.
  event.respondWith(caches.match(event.request, {ignoreSearch: true}).then((hit) => {
    const refresh = fetch(event.request).then((res) => {
      if (res && res.ok) {
        const copy = res.clone();
        caches.open(CACHE).then((c) => c.put(event.request, copy));
      }
      return res;
    }).catch(() => hit);
    return hit || refresh;
  }));
});
