// Keep native select values and change events while placing the menu outside
// its trigger, including inside scrolling dialogs.
(() => {
  "use strict";
  const controls = new WeakMap();
  let opened = null, nextID = 0;

  function close(focus = false) {
    if (!opened) return;
    const { trigger, menu } = opened;
    menu.remove();
    trigger.setAttribute("aria-expanded", "false");
    trigger.removeAttribute("aria-activedescendant");
    opened = null;
    if (focus && trigger.isConnected) trigger.focus();
  }

  function position() {
    if (!opened) return;
    const { trigger, menu, select } = opened;
    const r = trigger.getBoundingClientRect(), gap = 6, edge = 8;
    if (!select.isConnected || select.disabled || !r.width || !r.height) { close(); return; }
    const below = Math.max(0, window.innerHeight - r.bottom - gap - edge);
    const above = Math.max(0, r.top - gap - edge);
    const up = below < Math.min(260, menu.scrollHeight) && above > below;
    menu.style.width = Math.min(r.width, window.innerWidth - edge * 2) + "px";
    menu.style.maxHeight = Math.min(260, up ? above : below) + "px";
    menu.style.left = Math.max(edge, Math.min(r.left, window.innerWidth - menu.offsetWidth - edge)) + "px";
    menu.style.top = (up ? r.top - gap - menu.offsetHeight : r.bottom + gap) + "px";
  }

  function activate(index) {
    if (!opened || !opened.items.length) return;
    opened.active = (index + opened.items.length) % opened.items.length;
    opened.items.forEach((item, i) => item.classList.toggle("active", i === opened.active));
    const item = opened.items[opened.active];
    opened.trigger.setAttribute("aria-activedescendant", item.id);
    item.scrollIntoView({ block: "nearest" });
  }

  function choose(index) {
    const state = opened;
    if (!state || !state.items[index]) return;
    const next = state.items[index].dataset.value;
    if (state.select.value !== next) {
      state.select.value = next;
      state.select.dispatchEvent(new Event("input", { bubbles: true }));
      state.select.dispatchEvent(new Event("change", { bubbles: true }));
    }
    refresh(state.select, state.trigger);
    close(true);
  }

  function setOptionLabel(element, label, badge) {
    if (element.textContent === label + badge) return;
    element.textContent = label;
    if (!badge) return;
    const tag = document.createElement("span");
    tag.className = "select-option-badge";
    tag.textContent = badge;
    element.appendChild(tag);
  }

  function open(select, trigger) {
    close();
    if (select.disabled) return;
    const menu = document.createElement("div");
    menu.className = "select-menu";
    menu.id = trigger.getAttribute("aria-controls");
    menu.setAttribute("role", "listbox");
    menu.setAttribute("aria-label", trigger.getAttribute("aria-label") || (window.I18n?.t("Options") ?? "Options"));
    const items = [];
    Array.from(select.options).forEach(option => {
      if (option.hidden) return;
      const item = document.createElement("div");
      item.className = "select-option";
      setOptionLabel(item, option.textContent, option.dataset.optionBadge || "");
      item.dataset.value = option.value;
      item.id = menu.id + "-option-" + menu.children.length;
      item.setAttribute("role", "option");
      item.setAttribute("aria-selected", String(option.selected));
      const disabled = option.disabled || (option.parentElement.tagName === "OPTGROUP" && option.parentElement.disabled);
      item.setAttribute("aria-disabled", String(disabled));
      if (!disabled) {
        const index = items.length;
        items.push(item);
        item.addEventListener("pointermove", () => {
          if (opened && opened.active !== index) activate(index);
        });
        item.addEventListener("click", () => choose(index));
      }
      menu.appendChild(item);
    });
    if (!items.length) return;
    menu.addEventListener("mousedown", e => e.preventDefault());
    document.body.appendChild(menu);
    opened = { select, trigger, menu, items, active: 0, search: "", searchAt: 0 };
    trigger.setAttribute("aria-expanded", "true");
    position();
    activate(Math.max(0, items.findIndex(item => item.dataset.value === select.value)));
  }

  function refresh(select, trigger) {
    const selected = select.selectedOptions[0];
    const label = selected?.textContent || (window.I18n?.t("Select") ?? "Select");
    setOptionLabel(trigger, label, selected?.dataset.optionBadge || "");
    if (trigger.disabled !== select.disabled) trigger.disabled = select.disabled;
    const fieldLabel = select.getAttribute("aria-label") || Array.from(select.labels || []).map(l => l.textContent.trim()).join(" ") ||
      select.closest(".field")?.querySelector("label")?.textContent.trim() || label;
    if (trigger.getAttribute("aria-label") !== fieldLabel) trigger.setAttribute("aria-label", fieldLabel);
  }

  function enhance() {
    if (opened && (!opened.select.isConnected || !opened.trigger.isConnected || opened.select.disabled)) close();
    document.querySelectorAll("select.select, select[data-language-select]").forEach(select => {
      let trigger = controls.get(select);
      if (!trigger) {
        trigger = document.createElement("button");
        trigger.type = "button";
        trigger.className = select.className + " select-trigger";
        trigger.style.cssText = select.style.cssText;
        trigger.setAttribute("role", "combobox");
        trigger.setAttribute("aria-haspopup", "listbox");
        trigger.setAttribute("aria-expanded", "false");
        trigger.setAttribute("aria-controls", "select-menu-" + ++nextID);
        if (select.matches("[data-language-select]")) {
          trigger.setAttribute("data-language-select", "");
          trigger.addEventListener("focus", () => {
            if (!select.disabled) select.dispatchEvent(new Event("focus"));
          });
        }
        select.classList.add("select-native");
        select.tabIndex = -1;
        select.setAttribute("aria-hidden", "true");
        select.after(trigger);
        controls.set(select, trigger);
        trigger.addEventListener("click", () => {
          if (opened?.trigger === trigger) close();
          else open(select, trigger);
        });
        select.addEventListener("change", () => refresh(select, trigger));
        select.labels?.forEach(label => label.addEventListener("click", e => { e.preventDefault(); trigger.focus(); }));
        trigger.addEventListener("keydown", e => {
          if (e.ctrlKey || e.metaKey || e.altKey) return;
          if (!["ArrowDown", "ArrowUp", "Home", "End", "Enter", " "].includes(e.key) && e.key.length !== 1) return;
          e.preventDefault();
          if (opened?.trigger !== trigger) { open(select, trigger); return; }
          if (e.key === "Enter" || e.key === " ") choose(opened.active);
          else if (e.key === "ArrowDown") activate(opened.active + 1);
          else if (e.key === "ArrowUp") activate(opened.active - 1);
          else if (e.key === "Home") activate(0);
          else if (e.key === "End") activate(opened.items.length - 1);
          else {
            const now = Date.now();
            opened.search = (now - opened.searchAt < 700 ? opened.search : "") + e.key.toLowerCase();
            opened.searchAt = now;
            const index = opened.items.findIndex(item => item.textContent.toLowerCase().startsWith(opened.search));
            if (index >= 0) activate(index);
          }
        });
      }
      refresh(select, trigger);
    });
  }

  document.addEventListener("keydown", e => {
    if (!opened) return;
    if (e.key === "Escape") { e.preventDefault(); e.stopImmediatePropagation(); close(true); }
    else if (e.key === "Tab") close();
  }, true);
  document.addEventListener("pointerdown", e => {
    if (opened && !opened.trigger.contains(e.target) && !opened.menu.contains(e.target)) close();
  });
  window.addEventListener("resize", position);
  document.addEventListener("scroll", position, true);
  document.addEventListener("kb:page-leave", () => close());
  let pendingEnhance = false;
  new MutationObserver(records => {
    const optionsChanged = opened && records.some(record => record.type === "childList" &&
      (record.target === opened.select || opened.select.contains(record.target)));
    const touchesSelect = optionsChanged || records.some(record => {
      if (record.target instanceof HTMLSelectElement) return true;
      for (const node of record.addedNodes) {
        if (node instanceof HTMLElement && (node.matches("select") || node.querySelector("select"))) return true;
      }
      return false;
    });
    if (!touchesSelect || pendingEnhance) return;
    pendingEnhance = true;
    queueMicrotask(() => {
      pendingEnhance = false;
      enhance();
      if (optionsChanged && opened) open(opened.select, opened.trigger);
    });
  }).observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["disabled", "selected", "aria-label"] });
  enhance();
})();
