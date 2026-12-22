(() => {
  "use strict";
  const fallback = "en-US", preference = "kb-language";
  let locale = fallback, messages = Object.create(null), locales = [], direction = "ltr", switching = false;
  const boundSelectors = new WeakSet();
  const own = (key) => Object.prototype.hasOwnProperty.call(messages, key);
  const escape = (value) => String(value).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const decode = value => value.replace(/&(amp|lt|gt|quot|#34|#39);/g, (_, entity) => ({ amp: "&", lt: "<", gt: ">", quot: '"', "#34": '"', "#39": "'" }[entity]));
  const t = (key, ...values) => {
    const translated = own(key) ? messages[key] : key;
    return String(translated).replace(/\{(\d+)\}/g, (match, index) => index < values.length ? String(values[index] ?? "") : match);
  };
  const text = (strings, ...values) => t(strings.reduce((key, part, i) => key + (i ? `{${i - 1}}` : "") + part, ""), ...values);

  // Translate only template-owned text. Interpolations are restored last:
  // note contents, custom names and pre-escaped values never enter lookup.
  function html(strings, ...values) {
    const slot = index => `\uE000${index}\uE001`;
    const source = strings.reduce((out, part, i) => out + (i ? slot(i - 1) : "") + part, "");
    const fragment = content => {
      const slots = [];
      const trimmed = content.trim();
      const key = decode(trimmed).replace(/\s+/g, " ").replace(/\uE000(\d+)\uE001/g, (_, index) => `{${slots.push(Number(index)) - 1}}`);
      if (!own(key)) return content;
      const translated = escape(t(key));
      const restored = translated.replace(/\{(\d+)\}/g, (_, index) => slot(slots[Number(index)]));
      return content.slice(0, content.length - content.trimStart().length) + restored + content.slice(content.trimEnd().length);
    };
    const translated = source.split(/(<(?:[^>"']|"[^"]*"|'[^']*')*>)/g).map((part, index) => {
      if (index % 2 === 0) return fragment(part);
      return part.replace(/\b(title|placeholder|aria-label)=("([^"]*)"|'([^']*)')/g,
        (_, attr, quoted, double, single) => `${attr}=${quoted[0]}${fragment(double ?? single)}${quoted[0]}`);
    }).join("");
    return translated.replace(/\uE000(\d+)\uE001/g, (_, index) => String(values[index] ?? ""));
  }
  const markup = source => html([source]);
  function translateDOM(root) {
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    const nodes = [];
    while (walker.nextNode()) nodes.push(walker.currentNode);
    for (const node of nodes) {
      if (node.parentElement?.closest("script,style,pre,code,[data-no-i18n]")) continue;
      const key = node.textContent.trim().replace(/\s+/g, " ");
      if (key && own(key)) node.textContent = node.textContent.replace(node.textContent.trim(), t(key));
    }
    root.querySelectorAll("[title],[placeholder],[aria-label]").forEach(el => {
      if (el.closest("[data-no-i18n]")) return;
      for (const attr of ["title", "placeholder", "aria-label"]) {
        const key = el.getAttribute(attr);
        if (key && own(key)) el.setAttribute(attr, t(key));
      }
    });
  }
  async function json(path) {
    const response = await fetch(path, { cache: "no-store", credentials: "same-origin" });
    if (!response.ok) throw new Error("Language pack unavailable");
    return response.json();
  }
  function savedPreference(key) {
    try { return localStorage.getItem(key); }
    catch { return null; }
  }
  function matchLanguage(requested) {
    for (const code of requested) {
      const exact = locales.find(pack => pack.locale.toLowerCase() === code.toLowerCase());
      if (exact) return exact.locale;
      const base = code.split("-")[0].toLowerCase();
      const related = locales.find(pack => pack.locale.split("-")[0].toLowerCase() === base);
      if (related) return related.locale;
    }
    return fallback;
  }
  function fillSelectors() {
    const sig = locales.map(pack => `${pack.locale}:${pack.name}`).join("\n");
    document.querySelectorAll("select[data-language-select]").forEach(select => {
      if (select.dataset.localeSig !== sig) {
        select.replaceChildren(...locales.map(pack => {
          const option = document.createElement("option");
          option.value = pack.locale; option.textContent = pack.name;
          return option;
        }));
        select.dataset.localeSig = sig;
      }
      select.value = locale;
      select.setAttribute("aria-label", t("Language"));
      select.disabled = switching || !locales.length;
    });
  }
  function dateLocale() {
    try { return Intl.getCanonicalLocales(locale)[0]; }
    catch { return fallback; }
  }
  async function refreshLocales() {
    const manifest = await json("/api/locales");
    locales = manifest.locales;
    fillSelectors();
  }
  function mount(root) {
    document.documentElement.lang = locale;
    document.documentElement.dir = direction;
    translateDOM(root);
    fillSelectors();
    root.querySelectorAll("select[data-language-select]").forEach(select => {
      if (boundSelectors.has(select)) return;
      boundSelectors.add(select);
      select.addEventListener("change", async () => {
        if (switching || select.value === locale) return;
        const requested = select.value;
        switching = true;
        fillSelectors();
        try {
          const pack = await json("/api/locales/" + encodeURIComponent(requested));
          locale = pack.locale; direction = pack.direction; messages = pack.messages;
          try { localStorage.setItem(preference, locale); } catch {}
          await KBNavigation.reload();
        } catch { /* Keep the current page usable if a language pack fails. */ }
        finally {
          switching = false;
          fillSelectors();
        }
      });
      select.addEventListener("focus", () => refreshLocales().catch(() => {}));
    });
  }
  const ready = (async () => {
    try {
      await refreshLocales();
      const saved = savedPreference(preference);
      locale = matchLanguage(saved ? [saved] : (navigator.languages || [navigator.language || fallback]));
      let pack;
      try { pack = await json("/api/locales/" + encodeURIComponent(locale)); }
      catch { pack = await json("/api/locales/" + fallback); }
      locale = pack.locale; direction = pack.direction; messages = pack.messages;
    } catch { /* English source text remains usable when discovery fails. */ }
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "visible" && !document.activeElement?.matches("[data-language-select]")) refreshLocales().catch(() => {});
    });
    // Discovery is cheap and independent of the runtime configuration.
    setInterval(() => {
      if (document.visibilityState === "visible" && !document.activeElement?.matches("[data-language-select]")) refreshLocales().catch(() => {});
    }, 15000);
  })();
  function error(code, message) {
    if (own(message)) return t(message);
    const known = ({
      "invalid username or password": "Incorrect username or password",
      "invalid credentials": "Incorrect username or password",
      "current password is incorrect": "Current password is incorrect",
      "administrator session required": "Authentication required",
      "authentication required": "Authentication required",
      "admin role required": "Access denied",
      "X-KB-CSRF header required": "Request verification failed",
      "invalid JSON body": "Invalid arguments",
      "snapshot manager is not configured": "Snapshots are disabled",
      "runtime storage switching is not configured": "Storage switching is disabled"
    })[message];
    if (known) return t(known);
    const source = ({
      FORBIDDEN: "Access denied", UNAUTHORIZED: "Authentication required", CSRF_REQUIRED: "Request verification failed",
      INVALID_ARGUMENT: "Invalid arguments", INVALID_PATH: "Invalid path", NOT_FOUND: "Content not found",
      STALE_VERSION: "Stale version", CONFLICT: "Content conflict", LOCK_TIMEOUT: "Wait timed out",
      BUILTIN_ROLE: "Built-in roles cannot be modified", ROLE_IN_USE: "Role is in use",
      SEARCH_FAILED: "Search failed", SNAPSHOT_DISABLED: "Snapshots are disabled",
      SNAPSHOT_FAILED: "Snapshot failed", NON_FAST_FORWARD: "Fast-forward push is not possible",
      STORAGE_DISABLED: "Storage switching is disabled", RUNTIME_BUSY: "Configuration is being applied. Try again shortly",
      INTERNAL: "Operation failed"
    })[code];
    return source ? t(source) : message || t("Operation failed");
  }
  window.I18n = Object.freeze({
    t, text, html, markup, error, ready, mount, preference: savedPreference,
    get locale() { return locale; },
    date(value) {
      if (!value) return "—";
      const date = new Date(value);
      if (isNaN(date)) return escape(value);
      return new Intl.DateTimeFormat(dateLocale(), { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" }).format(date);
    },
    relative(value) {
      if (!value) return "—";
      const seconds = (new Date(value).getTime() - Date.now()) / 1000;
      if (isNaN(seconds)) return escape(value);
      const absolute = Math.abs(seconds);
      if (absolute < 60) return t("Just now");
      const unit = absolute < 3600 ? "minute" : absolute < 86400 ? "hour" : "day";
      const divisor = unit === "minute" ? 60 : unit === "hour" ? 3600 : 86400;
      if (absolute > 86400 * 30) return I18n.date(value);
      return new Intl.RelativeTimeFormat(dateLocale(), { numeric: "auto" }).format(Math.trunc(seconds / divisor), unit);
    }
  });
})();
