// PJAX for the two server-rendered pages; admin sections keep their local router.
(() => {
  "use strict";
  const version = document.querySelector('meta[name="kb-asset-version"]').content;
  const pages = window.KBPages = window.KBPages || {};
  const scripts = new Map([...document.querySelectorAll("script[src]")].map(script => [script.src, Promise.resolve()]));
  let mounted = null, pending = null, sequence = 0;
  let displayed = new URL(location.href);
  history.scrollRestoration = "manual";

  // Actual interaction renews the shared session; polling and idle tabs do not.
  let renewedAt = 0, renewing = false;
  async function renewOnActivity(event) {
    const login = document.querySelector("#loginView");
    if (!event.isTrusted || document.visibilityState !== "visible" ||
        (login && login.offsetParent !== null) ||
        renewing || Date.now() - renewedAt < 60000) return;
    renewing = true;
    renewedAt = Date.now();
    try {
      await fetch("/api/session/renew", {
        method: "POST", credentials: "same-origin", headers: {"X-KB-CSRF": "1"}
      });
    } catch { /* The normal API flow reports expired sessions and network errors. */ }
    finally { renewing = false; }
  }
  ["pointerdown", "keydown", "wheel", "touchstart"].forEach(type =>
    document.addEventListener(type, renewOnActivity, {passive: true}));

  function allowed(url) {
    return url.origin === location.origin && ["/", "/admin"].includes(url.pathname);
  }
  function saveScroll() {
    history.replaceState({ ...history.state, kbScroll: [scrollX, scrollY] }, "", location.href);
  }
  function scopeFor(root, state) {
    const controller = new AbortController(), cleanups = [], timers = new Set();
    return {
      root, state, signal: controller.signal,
      active: () => !controller.signal.aborted,
      on(target, event, callback, options) {
        target.addEventListener(event, callback, options);
        cleanups.push(() => target.removeEventListener(event, callback, options));
      },
      cleanup(callback) { cleanups.push(callback); },
      timeout(callback, delay) {
        const id = window.setTimeout(() => {
          timers.delete(id);
          if (!controller.signal.aborted) callback();
        }, delay);
        timers.add(id);
        return id;
      },
      async fetch(url, options = {}) {
        if (controller.signal.aborted) throw new DOMException("Page closed", "AbortError");
        const request = new AbortController();
        const abort = () => request.abort();
        const signals = [controller.signal, options.signal].filter(Boolean);
        signals.forEach(signal => {
          if (signal.aborted) request.abort();
          else signal.addEventListener("abort", abort, { once: true });
        });
        try {
          const response = await fetch(url, { ...options, signal: request.signal });
          // Consume the response while the page cancellation is still attached.
          const content = await response.text();
          if (controller.signal.aborted) throw new DOMException("Page closed", "AbortError");
          return { ok: response.ok, status: response.status, text: async () => content };
        } finally {
          signals.forEach(signal => signal.removeEventListener("abort", abort));
        }
      },
      dispose() {
        controller.abort();
        timers.forEach(id => clearTimeout(id));
        cleanups.reverse().forEach(callback => callback());
      }
    };
  }
  function fields(root) {
    return [...root.querySelectorAll("input[id],textarea[id],select[id]")].filter(el =>
      !["password", "file", "hidden", "submit", "button"].includes(el.type) &&
      !el.matches("[data-language-select],[data-secret-input]") &&
      !el.closest("[data-secret-field],.secret-field"));
  }
  function capture(scope) {
    const controls = fields(scope.root);
    return {
      page: scope.root.dataset.page,
      state: scope.snapshot?.(),
      values: controls.map(el => ({ id: el.id, value: el.value, checked: el.checked })),
      focus: controls.includes(document.activeElement) ? document.activeElement.id : null,
      scroll: [scrollX, scrollY]
    };
  }
  function restore(scope, saved) {
    if (!saved || saved.page !== scope.root.dataset.page) return;
    for (const el of fields(scope.root)) {
      const value = saved.values.find(item => item.id === el.id);
      if (!value) continue;
      el.value = value.value;
      if (typeof value.checked === "boolean") el.checked = value.checked;
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
    }
    if (saved.focus) scope.root.querySelector("#" + CSS.escape(saved.focus))?.focus({ preventScroll: true });
  }
  async function mount(saved) {
    const root = document.body;
    const scope = scopeFor(root, saved?.page === root.dataset.page ? saved.state : null);
    mounted = scope;
    I18n.mount(root);
    document.title = I18n.t(document.title);
    await pages[root.dataset.page](scope);
    if (scope.active()) restore(scope, saved);
    return scope;
  }
  function loadScript(src) {
    if (scripts.has(src)) return scripts.get(src);
    const loaded = new Promise((resolve, reject) => {
      const script = document.createElement("script");
      script.src = src;
      script.onload = resolve;
      script.onerror = () => { script.remove(); scripts.delete(src); reject(new Error("Page asset unavailable")); };
      document.head.appendChild(script);
    });
    scripts.set(src, loaded);
    return loaded;
  }
  async function go(target, options = {}) {
    const url = new URL(target, location.href);
    if (!allowed(url)) { location.assign(url.href); return; }
    const id = ++sequence;
    pending?.abort();
    const controller = new AbortController();
    pending = controller;
    try {
      const response = await fetch(url.href, { credentials: "same-origin", cache: "no-store", signal: controller.signal });
      const destination = new URL(response.url);
      if (!response.ok || !allowed(destination) || !response.headers.get("Content-Type")?.includes("text/html")) throw new Error("Page unavailable");
      if (!response.redirected) destination.hash = url.hash;
      const next = new DOMParser().parseFromString(await response.text(), "text/html");
      const page = next.body.dataset.page;
      const style = next.querySelector("style[data-page-style]");
      const bootstrap = next.querySelector("script[data-page-bootstrap]");
      if (next.querySelector('meta[name="kb-asset-version"]')?.content !== version ||
          !["home", "admin"].includes(page) || !style || !bootstrap) throw new Error("Page version changed");
      for (const script of next.querySelectorAll("script[src]")) {
        const asset = new URL(script.getAttribute("src"), destination);
        if (asset.origin !== location.origin || !["/navigation.js", "/i18n.js", "/select.js", "/graph.js", "/memory-admin.js", "/markdown.js"].includes(asset.pathname) ||
            asset.searchParams.get("v") !== version) throw new Error("Unexpected page asset");
        if (asset.pathname !== "/navigation.js") await loadScript(asset.href);
      }
      if (controller.signal.aborted || id !== sequence) return;
      if (!pages[page]) {
        // Only the explicitly marked bootstrap from a same-version page is run.
        const script = document.createElement("script");
        script.textContent = bootstrap.textContent;
        document.head.appendChild(script);
        script.remove();
      }
      if (typeof pages[page] !== "function") throw new Error("Page bootstrap unavailable");
      const saved = options.preserve && mounted ? capture(mounted) : null;
      if (!options.pop) saveScroll();
      mounted?.dispose();
      document.dispatchEvent(new Event("kb:page-leave"));
      next.body.querySelectorAll("script").forEach(script => script.remove());
      document.querySelector("style[data-page-style]").replaceWith(document.importNode(style, true));
      document.body.replaceWith(document.importNode(next.body, true));
      document.title = next.title;
      if (options.replace || options.pop) history.replaceState({ ...history.state, kbScroll: options.pop ? history.state?.kbScroll : saved?.scroll || [0, 0] }, "", destination.href);
      else history.pushState({ kbScroll: [0, 0] }, "", destination.href);
      displayed = destination;
      const scope = await mount(saved);
      if (scope.active() && id === sequence) {
        const position = saved?.scroll || history.state?.kbScroll || [0, 0];
        window.scrollTo(...position);
      }
    } catch (error) {
      if (controller.signal.aborted || id !== sequence) return;
      if (options.replace || options.pop) location.replace(url.href);
      else location.assign(url.href);
    } finally {
      if (pending === controller) pending = null;
    }
  }
  document.addEventListener("click", event => {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const link = event.target.closest("a[href]");
    if (!link || link.hasAttribute("download") || (link.target && link.target !== "_self") || link.hasAttribute("data-no-pjax")) return;
    const url = new URL(link.href);
    if (!allowed(url) || (url.pathname === location.pathname && url.search === location.search)) return;
    event.preventDefault();
    void go(url.href);
  });
  window.addEventListener("popstate", () => {
    const url = new URL(location.href);
    if (url.pathname === displayed.pathname && url.search === displayed.search) {
      ++sequence;
      pending?.abort();
      displayed = url;
      window.scrollTo(...(history.state?.kbScroll || [0, 0]));
      return;
    }
    void go(url.href, { pop: true });
  });
  window.KBNavigation = Object.freeze({
    go,
    reload: () => go(location.href, { replace: true, preserve: true }),
    hash(value, replace = false) {
      if (location.hash === value) return;
      if (!replace) {
        ++sequence;
        pending?.abort();
      }
      saveScroll();
      history[replace ? "replaceState" : "pushState"]({ kbScroll: [0, 0] }, "", value);
      displayed = new URL(location.href);
      window.scrollTo(0, 0);
    }
  });
  document.addEventListener("DOMContentLoaded", async () => {
    await I18n.ready;
    saveScroll();
    try { await mount(); }
    catch { /* The page's API handlers display recoverable loading errors. */ }
  }, { once: true });
})();
