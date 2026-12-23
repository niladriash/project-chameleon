/* Project Chameleon — Offline-first Service Worker */
"use strict";

const CACHE_NAME = "chameleon-v10";
const APP_SHELL = [
    "./",
    "./guide/",
    "./404.html",
    "./manifest.json",
    "./assets/css/style.css",
    "./assets/js/crypto.js",
    "./assets/js/codec.js",
    "./assets/js/mp3-parser.js",
    "./assets/js/stego-header.js",
    "./assets/js/stego-backends.js",
    "./assets/js/mp3-stego.js",
    "./assets/js/ui.js",
    "./assets/js/app.js",
    "./assets/img/Chameleon-logos.webp",
    "./assets/img/favicon.ico",
    "./assets/img/image4.webp",
    "./assets/img/image5.webp",
    "./assets/img/mp3.svg"
];

self.addEventListener("install", (event) => {
    event.waitUntil(
        caches.open(CACHE_NAME).then((cache) => cache.addAll(APP_SHELL))
    );
    self.skipWaiting();
});

self.addEventListener("activate", (event) => {
    event.waitUntil(
        caches.keys().then((keys) =>
            Promise.all(
                keys
                    .filter((key) => key !== CACHE_NAME)
                    .map((key) => caches.delete(key))
            )
        )
    );
    self.clients.claim();
});

self.addEventListener("fetch", (event) => {
    if (event.request.method !== "GET") return;
    const url = new URL(event.request.url);
    if (url.origin !== self.location.origin) return;

    const isNavigation =
        event.request.mode === "navigate" ||
        (event.request.headers.get("accept") || "").includes("text/html");

    if (isNavigation) {
        // Network-first for HTML so deployments never serve stale cached pages/links.
        event.respondWith(
            fetch(event.request)
                .then((response) => {
                    if (response && response.ok && response.type === "basic") {
                        const copy = response.clone();
                        caches.open(CACHE_NAME).then((cache) => cache.put(event.request, copy));
                    }
                    return response;
                })
                .catch(() => caches.match(event.request).then((c) => c || caches.match("./")))
        );
        return;
    }

    // Cache-first for static assets with network fallback.
    event.respondWith(
        caches.match(event.request).then((cached) => {
            if (cached) return cached;
            return fetch(event.request).then((response) => {
                if (response && response.ok && response.type === "basic") {
                    const copy = response.clone();
                    caches.open(CACHE_NAME).then((cache) => cache.put(event.request, copy));
                }
                return response;
            });
        })
    );
});
