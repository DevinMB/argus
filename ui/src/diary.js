// The usage diary's side in the browser (design decision 26): while the owner has
// it on, which pages they look at and for how long, the errors the UI shows them,
// and the notes they write. Changes they make are kept by the server itself.
// Nothing here runs while the diary is off.

const FLUSH_MS = 5_000;
let config = { on: false, csrf: null };
let queue = [];
let timer = null;

export function page() {
  return (window.location.hash || "#/").slice(0, 200);
}

export function setDiary(on, csrf) {
  config = { on: !!on && !!csrf, csrf };
  if (!config.on) queue = [];
}

export function diaryOn() {
  return config.on;
}

export function record(kind, fields = {}) {
  if (!config.on) return;
  queue.push({ kind, page: page(), ...fields });
  if (queue.length >= 50) flush();
  else if (!timer) timer = setTimeout(() => flush(), FLUSH_MS);
}

export function flush(leaving = false) {
  clearTimeout(timer);
  timer = null;
  if (!config.on || !queue.length) return Promise.resolve();
  const events = queue.splice(0, 50).map((e) => ({ ...e, detail: (e.detail ?? "").slice(0, 2000) }));
  return fetch("/api/usage/events", {
    method: "POST",
    keepalive: leaving, // a tab being closed still sends its last page
    headers: { "Content-Type": "application/json", "X-CSRF-Token": config.csrf },
    body: JSON.stringify({ events }),
  }).catch(() => {});
}

// Time on each page: the page that was open is written down when it changes,
// when the tab is hidden, and when it is closed. Hidden time does not count.
export function watchPages() {
  let current = page();
  let since = document.visibilityState === "visible" ? Date.now() : null;
  const close = () => {
    if (since !== null) record("page", { page: current, ms: Date.now() - since });
    since = null;
  };
  const onHash = () => {
    close();
    current = page();
    since = document.visibilityState === "visible" ? Date.now() : null;
  };
  const onVisible = () => {
    if (document.visibilityState === "visible") {
      current = page();
      since = Date.now();
    } else {
      close();
      flush(true);
    }
  };
  window.addEventListener("hashchange", onHash);
  document.addEventListener("visibilitychange", onVisible);
  window.addEventListener("pagehide", onVisible);
  return () => {
    window.removeEventListener("hashchange", onHash);
    document.removeEventListener("visibilitychange", onVisible);
    window.removeEventListener("pagehide", onVisible);
  };
}

// Every error the UI shows is in an element with role="alert" (or an error
// banner): one observer writes each one down once per page, word for word.
export function watchErrors(root = document.body) {
  const seen = new Set();
  const look = () => {
    for (const el of root.querySelectorAll('[role="alert"], .banner-error')) {
      const text = el.textContent.trim();
      const key = `${page()}|${text}`;
      if (text && !seen.has(key)) {
        seen.add(key);
        record("error", { detail: text });
      }
    }
  };
  let pending = null;
  const obs = new MutationObserver(() => {
    if (!pending) pending = setTimeout(() => { pending = null; look(); }, 300);
  });
  obs.observe(root, { childList: true, subtree: true, characterData: true });
  return () => { obs.disconnect(); clearTimeout(pending); };
}
