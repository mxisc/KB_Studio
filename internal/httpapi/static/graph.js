/* KB Studio native Canvas knowledge-star-map renderer.
   No third-party graph library: force layout, curved links, glow sprites,
   nebula clusters and collision-aware labels are all drawn locally. */
window.KBGraph = function (canvas, options) {
  "use strict";
  options = options || {};
  let destroyed = false;
  const listeners = new AbortController();
  const onCanvas = (event, callback, options = {}) => canvas.addEventListener(event, callback, { ...options, signal: listeners.signal });
  let resizeObserver = null, intersectionObserver = null;
  const ctx = canvas.getContext("2d");
  const font = '-apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", "PingFang SC", sans-serif';
  const mono = 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';
  const PALETTES = {
    light: ["#6877c9", "#4f9ec7", "#4fae9d", "#6cae7d", "#c69a4b", "#cb8a5f", "#c07d97", "#c184ab", "#9a85cc", "#8a93b8"],
    dark: ["#8996ef", "#69b9d8", "#5fc2ad", "#83c795", "#d9b264", "#df9c70", "#d992ab", "#d79bbd", "#af9aef", "#9ba6c9"]
  };
  const motionPreference = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)");
  let reducedMotion = !!(motionPreference && motionPreference.matches);
  let theme = document.documentElement.dataset.theme === "dark" ? "dark" : "light";
  let palette = PALETTES[theme];
  let nodes = [], edges = [], groups = [], ranked = [], byPath = new Map();
  let hovered = null, selected = null, matches = null, groupFilter = null, colors = {};
  let width = 1, height = 1, dpr = 1, frame = null, lastPaint = null, dirty = true;
  let motionTime = 0, settleSteps = 0, autoFit = true, cameraTween = null, revealStart = 0;
  let gesture = null, pinch = null;
  let inViewport = true, layoutReady = true, layoutWorker = null, workerBusy = false, workerDT = 0;
  let workerImpulses = [];
  const camera = { x: 0, y: 0, scale: 1 }, pointers = new Map();
  const sprites = { glow: [], nebula: [] };
  const clamp = (value, min, max) => Math.max(min, Math.min(max, value));
  const hash = value => {
    let result = 2166136261;
    for (const c of String(value)) result = Math.imul(result ^ c.charCodeAt(0), 16777619);
    return result >>> 0;
  };
  const rgb = color => {
    const value = String(color || "").trim();
    const rgbMatch = value.match(/^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)/i);
    if (rgbMatch) return [Number(rgbMatch[1]), Number(rgbMatch[2]), Number(rgbMatch[3])];
    const hex = value.replace("#", "");
    if (hex.length === 3) return [parseInt(hex[0] + hex[0], 16), parseInt(hex[1] + hex[1], 16), parseInt(hex[2] + hex[2], 16)];
    return [parseInt(hex.slice(0, 2), 16) || 0, parseInt(hex.slice(2, 4), 16) || 0, parseInt(hex.slice(4, 6), 16) || 0];
  };
  const alpha = (color, opacity) => {
    const [r, g, b] = rgb(color);
    return `rgba(${r},${g},${b},${opacity})`;
  };
  const mix = (color, target, amount) => {
    const a = rgb(color), b = rgb(target);
    return `rgb(${Math.round(a[0] + (b[0] - a[0]) * amount)},${Math.round(a[1] + (b[1] - a[1]) * amount)},${Math.round(a[2] + (b[2] - a[2]) * amount)})`;
  };
  const groupColor = value => palette[hash(value) % palette.length];
  const groupIndex = value => hash(value) % palette.length;
  const shorten = (text, limit) => {
    const chars = Array.from(String(text));
    return chars.length > limit ? chars.slice(0, limit - 1).join("") + "…" : chars.join("");
  };
  const screen = node => ({ x: camera.x + node.x * camera.scale, y: camera.y + node.y * camera.scale });
  const world = point => ({ x: (point.x - camera.x) / camera.scale, y: (point.y - camera.y) / camera.scale });
  const radius = node => clamp(3.2 + Math.log2(1 + (node.degree || 0)) * 1.15, 2.8, 11);
  const localPoint = event => {
    const rect = canvas.getBoundingClientRect();
    return { x: event.clientX - rect.left, y: event.clientY - rect.top };
  };
  const activeNode = () => byPath.get(hovered || selected);
  const continuous = () => nodes.length > 1 && (!reducedMotion || performance.now() - revealStart < 1000);
  const insetLeft = () => (options.insetLeft ? Math.max(0, options.insetLeft()) : 0);

  /* ── sprites ───────────────────────────────────────────── */
  function makeSprite(size, paint) {
    const sprite = document.createElement("canvas");
    sprite.width = size; sprite.height = size;
    const sctx = sprite.getContext("2d");
    paint(sctx, size);
    return sprite;
  }
  function buildSprites() {
    sprites.glow = []; sprites.nebula = [];
    for (const color of palette) {
      sprites.glow.push(makeSprite(96, (sctx, size) => {
        const g = sctx.createRadialGradient(size / 2, size / 2, 0, size / 2, size / 2, size / 2);
        g.addColorStop(0, alpha(color, .55));
        g.addColorStop(.32, alpha(color, .26));
        g.addColorStop(.62, alpha(color, .08));
        g.addColorStop(1, alpha(color, 0));
        sctx.fillStyle = g; sctx.fillRect(0, 0, size, size);
      }));
      sprites.nebula.push(makeSprite(256, (sctx, size) => {
        const g = sctx.createRadialGradient(size / 2, size / 2, 0, size / 2, size / 2, size / 2);
        g.addColorStop(0, alpha(color, theme === "dark" ? .44 : .3));
        g.addColorStop(.28, alpha(color, theme === "dark" ? .24 : .16));
        g.addColorStop(.6, alpha(color, theme === "dark" ? .08 : .05));
        g.addColorStop(1, alpha(color, 0));
        sctx.fillStyle = g; sctx.fillRect(0, 0, size, size);
      }));
    }
  }

  /* ── scheduling / simulation ──────────────────────────── */
  function requestDraw() {
    dirty = true;
    schedule();
  }
  function schedule() {
    if (!destroyed && frame === null && layoutReady && inViewport && document.visibilityState !== "hidden") frame = requestAnimationFrame(tick);
  }
  function stopFrame() {
    if (frame !== null) cancelAnimationFrame(frame);
    frame = null;
    lastPaint = null;
  }
  function tick(time) {
    frame = null;
    if (destroyed || !layoutReady || !inViewport || document.visibilityState === "hidden") return;
    if (!dirty && lastPaint !== null && time - lastPaint < 30) { schedule(); return; }
    const dt = lastPaint === null ? 1 : clamp((time - lastPaint) / 33.333, .1, 1.5);
    lastPaint = time;
    if (!reducedMotion) motionTime += dt / 30;
    if (continuous() || settleSteps > 0 || (gesture && gesture.moved && gesture.node)) {
      if (layoutWorker) stepWorker(dt);
      else {
        simulate(dt, false);
        if (settleSteps > 0) settleSteps--;
      }
    }
    if (cameraTween) {
      const progress = clamp((time - cameraTween.start) / 400, 0, 1), ease = 1 - Math.pow(1 - progress, 3);
      for (const key of ["x", "y", "scale"]) camera[key] = cameraTween.from[key] + (cameraTween.to[key] - cameraTween.from[key]) * ease;
      if (progress === 1) cameraTween = null;
    }
    dirty = false;
    draw(time);
    if (continuous() || settleSteps > 0 || cameraTween || (gesture && gesture.moved && gesture.node)) schedule();
  }

  function refreshTheme() {
    theme = document.documentElement.dataset.theme === "dark" ? "dark" : "light";
    palette = PALETTES[theme];
    const style = getComputedStyle(canvas);
    colors = {
      text: style.getPropertyValue("--text").trim() || "#15181e",
      muted: style.getPropertyValue("--muted").trim() || "#6b7280",
      faint: style.getPropertyValue("--faint").trim() || "#9aa3af",
      surface: style.getPropertyValue("--graph-bg").trim() || "#fafbfc",
      border: style.getPropertyValue("--border").trim() || "#e5e8ee",
      edge: style.getPropertyValue("--graph-line").trim() || "#8290a7"
    };
    buildSprites();
    for (const group of groups) group.color = groupColor(group.name);
    for (const node of nodes) node.color = groupColor(node.cluster.name);
    requestDraw();
  }
  function resize() {
    const rect = canvas.getBoundingClientRect();
    const nextWidth = Math.max(1, rect.width), nextHeight = Math.max(1, rect.height);
    const nextDPR = clamp(window.devicePixelRatio || 1, 1, 2);
    if (nextWidth === width && nextHeight === height && nextDPR === dpr) return;
    camera.x += (nextWidth - width) / 2;
    camera.y += (nextHeight - height) / 2;
    width = nextWidth; height = nextHeight; dpr = nextDPR;
    canvas.width = Math.round(width * dpr); canvas.height = Math.round(height * dpr);
    cameraTween = null;
    if (autoFit && nodes.length) fit(false);
    requestDraw();
  }

  function layoutGroups() {
    const list = [...groups].sort((a, b) => b.nodes.length - a.nodes.length || a.name.localeCompare(b.name));
    const aspect = clamp(width / Math.max(1, height), .8, 1.7);
    const grow = group => 18 + 15 * Math.sqrt(group.nodes.length);
    for (const group of list) { group.radius = grow(group); group.x = 0; group.y = 0; group.vx = 0; group.vy = 0; }
    for (let i = 0; i < list.length; i++) {
      const angle = i * 2.399963229728653 + .7;
      const step = 42 + 22 * Math.sqrt(i);
      list[i].x = Math.cos(angle) * step * Math.sqrt(aspect);
      list[i].y = Math.sin(angle) * step / Math.sqrt(aspect);
    }
    // Relax cluster discs: repulsion keeps breathing room, weak centering keeps it compact.
    for (let step = 0; step < 260; step++) {
      for (let i = 0; i < list.length; i++) {
        const a = list[i];
        a.vx += -a.x * .0018; a.vy += -a.y * .0018;
        for (let j = i + 1; j < list.length; j++) {
          const b = list[j];
          let dx = b.x - a.x, dy = b.y - a.y;
          let distance = Math.hypot(dx, dy);
          const min = a.radius + b.radius + 52;
          if (distance < .01) { dx = Math.cos(i + j); dy = Math.sin(i + j); distance = 1; }
          if (distance < min) {
            const push = (min - distance) / distance * .09;
            a.vx -= dx * push; a.vy -= dy * push;
            b.vx += dx * push; b.vy += dy * push;
          }
        }
      }
      for (const group of list) {
        group.vx *= .82; group.vy *= .82;
        group.x += group.vx; group.y += group.vy;
      }
    }
    // Stretch the settled cluster field to the viewport aspect: wide screens read horizontally,
    // portrait screens stay tall instead of leaving dead side space.
    const stretch = clamp(Math.pow(clamp(width / Math.max(1, height), .45, 2.2) / 1.15, .65), .55, 1.6);
    for (const group of list) { group.x *= stretch; group.y *= clamp(1 / Math.sqrt(stretch), .8, 1.12); }
    for (const group of list) {
      group.nodes.forEach((node, i) => {
        const count = group.nodes.length;
        const angle = i * 2.399963229728653 + group.phase;
        const spacing = clamp(23 - Math.sqrt(count) * 1.15, 9, 19);
        const r = count === 1 ? 0 : spacing * Math.sqrt(i + .55);
        node.x = node.seedX = group.x + Math.cos(angle) * r;
        node.y = node.seedY = group.y + Math.sin(angle) * r;
        node.vx = node.vy = 0;
      });
    }
    for (const edge of edges) {
      edge.sameGroup = edge.from.cluster === edge.to.cluster;
      edge.length = edge.sameGroup ? 58 : Math.max(128, Math.hypot(edge.from.x - edge.to.x, edge.from.y - edge.to.y) * .92);
    }
  }
  function seedLayout() {
    layoutGroups();
    for (let i = 0; i < 55; i++) simulate(1, true);
  }
  // The worker runs these same force equations and seed layout. Canvas painting
  // stays here so curves, glass nodes, glows and labels keep their existing style.
  function workerReceive() {
    self.onmessage = ({ data }) => {
      if (data.type === "init") {
        width = data.width; height = data.height;
        nodes = data.nodes; groups = data.groups;
        for (const group of groups) group.nodes = group.indices.map(i => nodes[i]);
        for (const node of nodes) node.cluster = groups[node.groupIndex];
        edges = data.edges.map(edge => ({ from: nodes[edge.from], to: nodes[edge.to] }));
        layoutGroups();
        for (let i = 0; i < 85; i++) simulate(1, true);
        self.postMessage({
          type: "init",
          nodes: nodes.map(n => [n.x, n.y, n.seedX, n.seedY, n.vx, n.vy]),
          groups: groups.map(g => [g.x, g.y, g.radius]),
          edges: edges.map(e => [e.sameGroup, e.length])
        });
        return;
      }
      reducedMotion = data.reducedMotion; motionTime = data.motionTime;
      hovered = data.hovered; selected = data.selected;
      gesture = data.drag === null ? null : { node: nodes[data.drag] };
      for (const pin of data.pins) {
        const node = nodes[pin[0]];
        node.x = pin[1]; node.y = pin[2]; node.vx = node.vy = 0;
      }
      for (const impulse of data.impulses) {
        nodes[impulse[0]].vx += impulse[1]; nodes[impulse[0]].vy += impulse[2];
      }
      // Catch up with bounded substeps instead of changing the force constants.
      let remaining = data.dt;
      while (remaining > 0) {
        const dt = Math.min(1.5, remaining);
        simulate(dt, false); remaining -= dt;
      }
      const positions = new Float64Array(nodes.length * 4);
      for (const n of nodes) positions.set([n.x, n.y, n.vx, n.vy], n.index * 4);
      self.postMessage({ type: "step", positions }, [positions.buffer]);
    };
  }
  function finishLayout() {
    layoutReady = true;
    revealStart = performance.now();
    fit(false); requestDraw();
  }
  function stopWorker() {
    if (layoutWorker) layoutWorker.terminate();
    layoutWorker = null; workerBusy = false; workerDT = 0; workerImpulses = [];
  }
  function startLayout() {
    stopWorker();
    layoutReady = false;
    const fallback = () => {
      stopWorker();
      seedLayout();
      for (let i = 0; i < 30; i++) simulate(1, true);
      finishLayout();
    };
    if (!window.Worker || !nodes.length) { fallback(); return; }
    try {
      const source = `"use strict";
        let nodes=[],edges=[],groups=[],width=1,height=1,gesture=null,hovered=null,selected=null,reducedMotion=false,motionTime=0;
        const clamp=${clamp.toString()};
        ${layoutGroups.toString()}
        ${simulate.toString()}
        (${workerReceive.toString()})();`;
      const url = URL.createObjectURL(new Blob([source], { type: "text/javascript" }));
      try { layoutWorker = new Worker(url); } finally { URL.revokeObjectURL(url); }
      const worker = layoutWorker;
      worker.onerror = event => {
        event.preventDefault();
        if (layoutWorker !== worker) return;
        if (!layoutReady) fallback();
        else {
          // Keep the last accepted positions if a running worker fails.
          stopWorker(); requestDraw();
        }
      };
      worker.onmessage = ({ data }) => {
        if (layoutWorker !== worker) return;
        workerBusy = false;
        if (data.type === "init") {
          nodes.forEach((n, i) => {
            [n.x, n.y, n.seedX, n.seedY, n.vx, n.vy] = data.nodes[i];
          });
          groups.forEach((g, i) => { [g.x, g.y, g.radius] = data.groups[i]; });
          edges.forEach((e, i) => { [e.sameGroup, e.length] = data.edges[i]; });
          finishLayout();
        } else {
          for (const node of nodes) {
            if ((gesture && gesture.node === node) || node.path === hovered || node.path === selected) {
              node.vx = node.vy = 0;
              continue;
            }
            const i = node.index * 4;
            node.x = data.positions[i]; node.y = data.positions[i + 1];
            node.vx = data.positions[i + 2]; node.vy = data.positions[i + 3];
          }
          if (settleSteps > 0) settleSteps--;
          if (continuous()) schedule();
          else requestDraw();
        }
      };
      workerBusy = true;
      worker.postMessage({
        type: "init", width, height,
        nodes: nodes.map(n => ({ index: n.index, path: n.path, phase: n.phase, groupIndex: groups.indexOf(n.cluster) })),
        groups: groups.map(g => ({ name: g.name, phase: g.phase, indices: g.nodes.map(n => n.index) })),
        edges: edges.map(e => ({ from: e.from.index, to: e.to.index }))
      });
    } catch (_) { fallback(); }
  }
  function stepWorker(dt) {
    workerDT = Math.min(3, workerDT + dt);
    if (workerBusy) return;
    workerBusy = true;
    const pins = nodes.filter(n => n.path === hovered || n.path === selected || (gesture && gesture.node === n));
    for (const node of pins) node.vx = node.vy = 0;
    layoutWorker.postMessage({
      type: "step", dt: workerDT, motionTime, reducedMotion, hovered, selected,
      drag: gesture && gesture.node ? gesture.node.index : null,
      pins: pins.map(n => [n.index, n.x, n.y]), impulses: workerImpulses
    });
    workerDT = 0; workerImpulses = [];
  }
  function simulate(dt, warmup) {
    const grid = new Map(), cellSize = 74;
    for (const node of nodes) {
      node.fx = node.fy = 0;
      node.cellX = Math.floor(node.x / cellSize); node.cellY = Math.floor(node.y / cellSize);
      const key = node.cellX + "," + node.cellY;
      if (!grid.has(key)) grid.set(key, []);
      grid.get(key).push(node);
    }
    for (const node of nodes) {
      for (let x = node.cellX - 1; x <= node.cellX + 1; x++) {
        for (let y = node.cellY - 1; y <= node.cellY + 1; y++) {
          for (const other of grid.get(x + "," + y) || []) {
            if (other.index <= node.index) continue;
            let dx = node.x - other.x, dy = node.y - other.y, distance = Math.hypot(dx, dy);
            if (distance >= 66) continue;
            if (distance < .01) { dx = Math.cos(node.phase); dy = Math.sin(node.phase); distance = 1; }
            const force = (66 - distance) * .036 / distance;
            node.fx += dx * force; node.fy += dy * force;
            other.fx -= dx * force; other.fy -= dy * force;
          }
        }
      }
    }
    for (const edge of edges) {
      const dx = edge.to.x - edge.from.x, dy = edge.to.y - edge.from.y, distance = Math.max(1, Math.hypot(dx, dy));
      const force = clamp((distance - edge.length) * (edge.sameGroup ? .014 : .0012), -2, 2) / distance;
      edge.from.fx += dx * force; edge.from.fy += dy * force;
      edge.to.fx -= dx * force; edge.to.fy -= dy * force;
    }
    const moving = !warmup && !reducedMotion;
    for (const node of nodes) {
      if ((gesture && gesture.node === node) || node.path === hovered || node.path === selected) {
        node.vx = node.vy = 0;
        continue;
      }
      const driftX = moving ? Math.sin(motionTime * .26 + node.cluster.phase) * 9 + Math.sin(motionTime * .5 + node.phase) * 4 : 0;
      const driftY = moving ? Math.cos(motionTime * .21 + node.cluster.phase) * 9 + Math.cos(motionTime * .44 + node.phase) * 4 : 0;
      node.fx += (node.seedX + driftX - node.x) * .02;
      node.fy += (node.seedY + driftY - node.y) * .02;
      const limit = warmup ? 6 : 2.2, damping = Math.pow(.78, dt);
      node.vx = clamp((node.vx + node.fx * dt) * damping, -limit, limit);
      node.vy = clamp((node.vy + node.fy * dt) * damping, -limit, limit);
      node.x += node.vx * dt; node.y += node.vy * dt;
    }
  }

  /* ── painting ──────────────────────────────────────────── */
  function clusterCenter(group) {
    let x = 0, y = 0;
    for (const node of group.nodes) { x += node.x; y += node.y; }
    return screen({ x: x / group.nodes.length, y: y / group.nodes.length });
  }
  function revealProgress(now) {
    if (reducedMotion) return 1;
    return clamp((now - revealStart) / 900, 0, 1);
  }
  function nodeDim(node) {
    let dim = 1;
    if (groupFilter && node.group !== groupFilter) dim = Math.min(dim, .12);
    if (matches !== null && !matches.has(node.path)) dim = Math.min(dim, .16);
    const active = activeNode();
    if (active && node !== active && !active.neighbors.has(node)) dim = Math.min(dim, .16);
    return dim;
  }
  function edgeDim(edge) {
    let dim = 1;
    if (groupFilter && edge.from.group !== groupFilter && edge.to.group !== groupFilter) dim = Math.min(dim, .1);
    if (matches !== null && !matches.has(edge.from.path) && !matches.has(edge.to.path)) dim = Math.min(dim, .2);
    const active = activeNode();
    if (active && edge.from !== active && edge.to !== active) dim = Math.min(dim, .2);
    return dim;
  }
  function glowProfile() {
    return {
      density: clamp(Math.sqrt(160 / Math.max(1, nodes.length)), .42, 1),
      zoomGlow: clamp(Math.pow(camera.scale, .35), .55, 1.1),
      zoomLOD: clamp((camera.scale - .55) / .8, 0, 1)
    };
  }
  function drawNebulae(reveal) {
    const profile = glowProfile();
    const nebulaDim = clamp(Math.sqrt(240 / Math.max(1, nodes.length)), .55, 1) * (.82 + .18 * profile.zoomLOD);
    ctx.save();
    ctx.globalCompositeOperation = theme === "dark" ? "lighter" : "source-over";
    for (const group of groups) {
      const center = clusterCenter(group);
      const r = group.radius * camera.scale;
      if (center.x + r * 2 < -80 || center.y + r * 2 < -80 || center.x - r * 2 > width + 80 || center.y - r * 2 > height + 80) continue;
      let dim = 1;
      if (groupFilter && group.name !== groupFilter) dim = .18;
      if (matches !== null) dim *= .55;
      const size = Math.max(90, r * 3.6 + 86);
      ctx.globalAlpha = dim * reveal * nebulaDim * (theme === "dark" ? .72 : .72);
      ctx.drawImage(sprites.nebula[group.paletteIndex], center.x - size / 2, center.y - size / 2, size, size);
      const inner = size * .52;
      ctx.globalAlpha = dim * reveal * nebulaDim * (theme === "dark" ? .32 : .3);
      ctx.drawImage(sprites.nebula[group.paletteIndex], center.x - inner / 2, center.y - inner / 2, inner, inner);
    }
    ctx.restore();
  }
  function drawEdges(reveal, positions) {
    const active = activeNode();
    const baseAlpha = theme === "dark" ? .22 : .2;
    const batches = palette.map(() => []);
    const dimPath = [];
    for (const edge of edges) {
      if (active && (edge.from === active || edge.to === active)) continue;
      const a = positions[edge.from.index], b = positions[edge.to.index];
      if (!onScreen(a, b)) continue;
      const dim = edgeDim(edge);
      const target = dim < .5 ? dimPath : batches[edge.from.cluster.paletteIndex];
      target.push({ edge, a, b });
    }
    if (dimPath.length) {
      ctx.beginPath();
      for (const { a, b, edge } of dimPath) curve(edge, a, b);
      ctx.strokeStyle = alpha(colors.edge, baseAlpha * .22 * reveal);
      ctx.lineWidth = .7;
      ctx.stroke();
    }
    for (let i = 0; i < batches.length; i++) {
      const batch = batches[i];
      if (!batch.length) continue;
      ctx.beginPath();
      for (const { a, b, edge } of batch) curve(edge, a, b);
      const lit = matches !== null && batch.some(({ edge }) => matches.has(edge.from.path) || matches.has(edge.to.path));
      ctx.strokeStyle = alpha(palette[i], (lit ? baseAlpha * 2.1 : baseAlpha) * reveal);
      ctx.lineWidth = lit ? 1.15 : .95;
      ctx.stroke();
    }
    if (active) drawActiveEdges(active, positions, reveal);
  }
  function curve(edge, a, b) {
    const dx = b.x - a.x, dy = b.y - a.y;
    const distance = Math.max(1, Math.hypot(dx, dy));
    const bend = Math.min(26, distance * .1) * (edge.phase > .5 ? 1 : -1);
    const mx = (a.x + b.x) / 2 - dy / distance * bend;
    const my = (a.y + b.y) / 2 + dx / distance * bend;
    ctx.moveTo(a.x, a.y);
    ctx.quadraticCurveTo(mx, my, b.x, b.y);
    return { mx, my, bend };
  }
  function drawActiveEdges(active, positions, reveal) {
    const list = edges.filter(edge => edge.from === active || edge.to === active);
    const gradientMode = list.length <= 70 && !reducedMotion ? true : list.length <= 70;
    let flowBudget = 70;
    for (const edge of list) {
      const from = positions[edge.from.index], to = positions[edge.to.index];
      if (!onScreen(from, to)) continue;
      const dx = to.x - from.x, dy = to.y - from.y;
      const distance = Math.max(1, Math.hypot(dx, dy));
      const bend = Math.min(26, distance * .1) * (edge.phase > .5 ? 1 : -1);
      const cx = (from.x + to.x) / 2 - dy / distance * bend;
      const cy = (from.y + to.y) / 2 + dx / distance * bend;
      const other = edge.from === active ? edge.to : edge.from;
      ctx.beginPath(); ctx.moveTo(from.x, from.y); ctx.quadraticCurveTo(cx, cy, to.x, to.y);
      if (gradientMode) {
        const gradient = ctx.createLinearGradient(from.x, from.y, to.x, to.y);
        gradient.addColorStop(0, alpha(active.color, .85));
        gradient.addColorStop(1, alpha(other.color, .5));
        ctx.strokeStyle = gradient;
      } else {
        ctx.strokeStyle = alpha(active.color, .7);
      }
      ctx.lineWidth = 1.5;
      ctx.globalAlpha = reveal;
      ctx.stroke();
      ctx.globalAlpha = 1;
      // direction arrow near the target end
      const angle = Math.atan2(to.y - cy, to.x - cx);
      const tip = radius(edge.to) + 4;
      const tx = to.x - Math.cos(angle) * tip, ty = to.y - Math.sin(angle) * tip;
      ctx.beginPath();
      ctx.moveTo(tx, ty);
      ctx.lineTo(tx - Math.cos(angle - .5) * 7, ty - Math.sin(angle - .5) * 7);
      ctx.lineTo(tx - Math.cos(angle + .5) * 7, ty - Math.sin(angle + .5) * 7);
      ctx.closePath();
      ctx.fillStyle = alpha(active.color, .9);
      ctx.fill();
      if (!reducedMotion && flowBudget > 0) {
        flowBudget--;
        const t = (motionTime * .22 + edge.phase) % 1, q = 1 - t;
        const px = q * q * from.x + 2 * q * t * cx + t * t * to.x;
        const py = q * q * from.y + 2 * q * t * cy + t * t * to.y;
        ctx.beginPath(); ctx.arc(px, py, 1.7, 0, Math.PI * 2);
        ctx.fillStyle = alpha(mix(active.color, "#ffffff", .4), .95); ctx.fill();
      }
    }
  }
  function onScreen(a, b) {
    return Math.max(a.x, b.x) >= -40 && Math.min(a.x, b.x) <= width + 40 && Math.max(a.y, b.y) >= -40 && Math.min(a.y, b.y) <= height + 40;
  }
  function drawNodes(reveal, positions) {
    const active = activeNode();
    const profile = glowProfile();
    const dense = nodes.length > 450 ? 18 : nodes.length > 260 ? 8 : 0;
    const hubThreshold = dense ? Math.max(3, dense - (dense - 3) * profile.zoomLOD) : 0;
    const themeFactor = theme === "dark" ? .72 : 1;
    const baseGlowAlpha = (theme === "dark" ? .8 : .45) * Math.pow(profile.density, 1.4) * profile.zoomGlow * themeFactor * (.6 + .8 * profile.zoomLOD);
    ctx.save();
    for (const node of nodes) {
      const p = positions[node.index], r = radius(node);
      const dim = nodeDim(node);
      if (dim < .03) continue;
      if (p.x + r * 4 < 0 || p.x - r * 4 > width || p.y + r * 4 < 0 || p.y - r * 4 > height) continue;
      const emphasis = node === active ? 1 : active && active.neighbors.has(node) ? .7 : matches !== null && matches.has(node.path) ? .85 : 0;
      const glowAllowed = emphasis > 0 || nodes.length <= 260 || (node.degree || 0) >= hubThreshold;
      if (glowAllowed) {
        const glowSize = r * (theme === "dark" ? 9 : 7.4) * (.65 + .35 * profile.zoomLOD) * (1 + emphasis * .5);
        ctx.globalCompositeOperation = theme === "dark" ? "lighter" : "source-over";
        ctx.globalAlpha = dim * reveal * baseGlowAlpha * (1 + emphasis * 2.2);
        ctx.drawImage(sprites.glow[node.cluster.paletteIndex], p.x - glowSize / 2, p.y - glowSize / 2, glowSize, glowSize);
      }
      ctx.globalCompositeOperation = "source-over";
      const leaf = (node.degree || 0) <= 1;
      const leafAlpha = leaf ? .8 : 1;
      const small = r < 4;
      const frostBase = mix(theme === "dark" ? mix(colors.surface, "#ffffff", .06) : colors.surface, node.color, theme === "dark" ? .14 : .08);
      const colorFill = emphasis > 0 ? mix(node.color, "#ffffff", theme === "light" ? .24 : .3) : node.color;
      ctx.globalAlpha = dim * reveal * leafAlpha;
      ctx.beginPath(); ctx.arc(p.x, p.y, r, 0, Math.PI * 2);
      ctx.fillStyle = small ? colorFill : frostBase;
      ctx.fill();
      if (!small) {
        const colorAlpha = emphasis > 0 ? .9 : theme === "dark" ? .8 : .72;
        ctx.globalAlpha = dim * reveal * leafAlpha * colorAlpha;
        ctx.beginPath(); ctx.arc(p.x, p.y, r, 0, Math.PI * 2);
        ctx.fillStyle = colorFill;
        ctx.fill();
      }
      ctx.globalAlpha = dim * reveal * (leaf ? .8 : .95);
      ctx.beginPath(); ctx.arc(p.x, p.y, r, 0, Math.PI * 2);
      ctx.strokeStyle = emphasis > 0 ? mix(node.color, "#ffffff", .22) : node.color;
      ctx.lineWidth = emphasis > 0 ? 1.4 : 1;
      ctx.stroke();
      ctx.globalAlpha = dim * reveal;
      ctx.beginPath(); ctx.arc(p.x, p.y, r + 1.25, 0, Math.PI * 2);
      ctx.strokeStyle = colors.surface;
      ctx.lineWidth = 1.5;
      ctx.stroke();
      ctx.globalAlpha = dim * reveal;
      if ((node.degree || 0) >= 9) {
        ctx.beginPath(); ctx.arc(p.x, p.y, r + 2.7, 0, Math.PI * 2);
        ctx.strokeStyle = alpha(node.color, (node.degree || 0) >= 20 ? .62 : .48);
        ctx.lineWidth = (node.degree || 0) >= 20 ? 1.3 : 1.1;
        ctx.stroke();
      }
      if (node.path === selected) {
        ctx.beginPath(); ctx.arc(p.x, p.y, r + 5.5, 0, Math.PI * 2);
        ctx.strokeStyle = alpha(node.color, .85 * dim * reveal);
        ctx.lineWidth = 1.8; ctx.stroke();
        const pulse = reducedMotion ? 0 : (Math.sin(motionTime * 2.1) + 1) / 2;
        ctx.beginPath(); ctx.arc(p.x, p.y, r + 10 + pulse * 4, 0, Math.PI * 2);
        ctx.strokeStyle = alpha(node.color, (.58 - pulse * .22) * dim * reveal);
        ctx.lineWidth = 1.3; ctx.stroke();
      } else if (node === active) {
        ctx.beginPath(); ctx.arc(p.x, p.y, r + 3.4, 0, Math.PI * 2);
        ctx.strokeStyle = alpha(node.color, .88 * dim * reveal);
        ctx.lineWidth = 1.5; ctx.stroke();
      }
    }
    ctx.restore();
  }
  function roundRect(x, y, w, h, r) {
    const radius2 = Math.min(r, w / 2, h / 2);
    ctx.beginPath();
    ctx.moveTo(x + radius2, y);
    ctx.arcTo(x + w, y, x + w, y + h, radius2);
    ctx.arcTo(x + w, y + h, x, y + h, radius2);
    ctx.arcTo(x, y + h, x, y, radius2);
    ctx.arcTo(x, y, x + w, y, radius2);
    ctx.closePath();
  }
  function overlaps(box, occupied) {
    return occupied.some(other => box.x < other.x + other.w + 10 && box.x + box.w + 10 > other.x && box.y < other.y + other.h + 5 && box.y + box.h + 5 > other.y);
  }
  function chipMetrics(text, optionsChip) {
    ctx.font = `${optionsChip.weight || 500} ${optionsChip.size || 11}px ${font}`;
    const textWidth = ctx.measureText(text).width;
    const extraWidth = optionsChip.extraText ? ctx.measureText(optionsChip.extraText).width + 7 : 0;
    return {
      textWidth,
      w: textWidth + 16 + (optionsChip.dot ? 12 : 0) + extraWidth,
      h: (optionsChip.size || 11) >= 12 ? 22 : 20
    };
  }
  function drawChip(text, x, y, optionsChip) {
    const metrics = optionsChip.metrics || chipMetrics(text, optionsChip);
    const w = optionsChip.width || metrics.w, h = metrics.h;
    const box = { x, y: y - h / 2, w, h };
    roundRect(box.x, box.y, box.w, box.h, h / 2);
    ctx.fillStyle = optionsChip.fill || (theme === "dark" ? "rgba(12,16,26,.72)" : "rgba(255,255,255,.82)");
    ctx.fill();
    ctx.strokeStyle = optionsChip.border || (theme === "dark" ? "rgba(148,163,184,.22)" : "rgba(148,163,184,.28)");
    ctx.lineWidth = .9; ctx.stroke();
    let cursor = box.x + 8;
    if (optionsChip.dot) {
      ctx.beginPath(); ctx.arc(cursor + 3, y, 3.1, 0, Math.PI * 2);
      ctx.fillStyle = optionsChip.dot; ctx.fill();
      cursor += 12;
    }
    ctx.font = `${optionsChip.weight || 500} ${optionsChip.size || 11}px ${font}`;
    ctx.fillStyle = optionsChip.color || colors.text;
    ctx.textBaseline = "middle";
    ctx.fillText(text, cursor, y + .5);
    if (optionsChip.extraText) {
      ctx.fillStyle = alpha(colors.faint, .95);
      ctx.fillText(optionsChip.extraText, cursor + metrics.textWidth + 7, y + .5);
    }
    return box;
  }
  function drawLabels(reveal, positions) {
    const active = activeNode();
    const narrow = width < 640;
    const occupied = [];
    const usedLabels = new Set();
    if (!active && matches === null) {
      const clusters = [...groups].filter(group => group.nodes.length >= 3).sort((a, b) => b.nodes.length - a.nodes.length);
      let budget = narrow ? 3 : clamp(Math.round(width * height / 120000), 5, 10);
      for (const group of clusters) {
        if (budget <= 0) break;
        if (groupFilter && group.name !== groupFilter) continue;
        const center = clusterCenter(group);
        const r = group.radius * camera.scale;
        if (center.x < -r || center.y < -r || center.x > width + r || center.y > height + r) continue;
        const name = group.label;
        const opts = { weight: 600, size: 11, dot: group.color, extraText: String(group.nodes.length) };
        const metrics = chipMetrics(name, opts);
        const x = center.x - metrics.w / 2, y = center.y - r - 16;
        const box = { x, y: y - metrics.h / 2, w: metrics.w, h: metrics.h };
        if (box.x < 6 || box.x + box.w > width - 6 || box.y < 6 || box.y + box.h > height - 6) continue;
        if (overlaps(box, occupied)) continue;
        occupied.push(box);
        usedLabels.add(name);
        ctx.globalAlpha = reveal;
        drawChip(name, x, y, { ...opts, metrics, width: metrics.w, fill: theme === "dark" ? "rgba(12,16,26,.6)" : "rgba(255,255,255,.75)" });
        ctx.globalAlpha = 1;
        budget--;
      }
    }
    let candidates, budget;
    if (active) {
      candidates = [active, ...ranked.filter(node => active.neighbors.has(node)).slice(0, 28)];
      budget = narrow ? 12 : 26;
    } else if (matches !== null) {
      candidates = ranked.filter(node => matches.has(node.path));
      budget = narrow ? 12 : 28;
    } else {
      candidates = ranked.slice(0, narrow ? 6 : 14);
      budget = narrow ? 6 : 14;
    }
    for (const node of candidates) {
      if (budget <= 0) break;
      if (groupFilter && node.group !== groupFilter && node !== active) continue;
      const p = positions[node.index], r = radius(node);
      const isActive = node === active;
      const label = node.label;
      if (usedLabels.has(label)) continue;
      ctx.font = `${isActive ? 650 : 500} ${isActive ? 12 : 11}px ${font}`;
      const textWidth = ctx.measureText(label).width;
      const w = textWidth + 16, h = isActive ? 22 : 20;
      let x = p.x + r + 9, y = p.y;
      if (x + w > width - 6) x = p.x - r - 9 - w;
      const box = { x, y: y - h / 2, w, h };
      if (box.x < 6 || box.y < 6 || box.x + box.w > width - 6 || box.y + box.h > height - 6) continue;
      if (overlaps(box, occupied)) continue;
      occupied.push(box);
      usedLabels.add(label);
      const related = active && active.neighbors.has(node);
      ctx.globalAlpha = reveal * (isActive ? 1 : related ? .96 : .86);
      drawChip(label, x, y, {
        weight: isActive ? 650 : 500, size: isActive ? 12 : 11,
        color: isActive ? colors.text : related ? colors.text : colors.muted,
        fill: isActive ? (theme === "dark" ? "rgba(30,37,54,.92)" : "rgba(255,255,255,.95)") : (theme === "dark" ? "rgba(12,16,26,.62)" : "rgba(255,255,255,.72)"),
        border: isActive ? alpha(node.color, .55) : (theme === "dark" ? "rgba(148,163,184,.2)" : "rgba(148,163,184,.24)")
      });
      ctx.globalAlpha = 1;
      budget--;
    }
  }
  function draw(now) {
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);
    const reveal = revealProgress(now);
    if (!nodes.length) return;
    const positions = nodes.map(screen);
    const active = activeNode();
    if (!active && matches === null) drawNebulae(reveal);
    ctx.lineCap = "round";
    ctx.lineJoin = "round";
    drawEdges(reveal, positions);
    drawNodes(reveal, positions);
    drawLabels(reveal, positions);
  }

  /* ── hit testing / hover ──────────────────────────────── */
  function hit(point) {
    let closest = null, best = Infinity;
    for (const node of nodes) {
      const p = screen(node), distance = Math.hypot(p.x - point.x, p.y - point.y);
      if (distance <= Math.max(9, radius(node) + 5) && distance < best) { closest = node; best = distance; }
    }
    return closest;
  }
  function clearHover() {
    hovered = null;
    if (options.onHover) options.onHover(null);
    if (!pointers.size) canvas.style.cursor = "grab";
    requestDraw();
  }
  function releasePointer(id) {
    if (canvas.hasPointerCapture(id)) canvas.releasePointerCapture(id);
  }
  function resetInteraction(preserveSelection = false) {
    for (const id of pointers.keys()) releasePointer(id);
    pointers.clear(); gesture = pinch = null;
    hovered = null;
    if (!preserveSelection) selected = null;
    if (options.onHover) options.onHover(null);
    canvas.style.cursor = "grab";
  }
  function setData(data) {
    stopFrame(); stopWorker(); resetInteraction();
    nodes = []; edges = []; byPath = new Map(); matches = null; groupFilter = null;
    cameraTween = null; settleSteps = 0; motionTime = 0; autoFit = true;
    const groupMap = new Map();
    for (const note of data.nodes || []) {
      if (!note.path || byPath.has(note.path)) continue;
      const name = note.group || ".";
      if (!groupMap.has(name)) groupMap.set(name, { name, phase: hash(name) / 4294967296 * Math.PI * 2, nodes: [] });
      const cluster = groupMap.get(name);
      const node = { ...note, group: name, index: nodes.length, cluster,
        neighbors: new Set(), phase: hash(note.path) / 4294967296 * Math.PI * 2,
        label: shorten(note.title || note.path, 20) };
      nodes.push(node); byPath.set(node.path, node); cluster.nodes.push(node);
    }
    const seen = new Set();
    for (const edge of data.edges || []) {
      const from = byPath.get(edge.source), to = byPath.get(edge.target);
      const key = JSON.stringify([edge.source, edge.target]);
      if (!from || !to || from === to || seen.has(key)) continue;
      seen.add(key); from.neighbors.add(to); to.neighbors.add(from);
      edges.push({ from, to, phase: hash(key) / 4294967296 });
    }
    ctx.font = `11px ${font}`;
    for (const node of nodes) {
      node.degree = node.neighbors.size;
      node.cluster.paletteIndex = groupIndex(node.cluster.name);
      node.color = groupColor(node.cluster.name);
      node.labelWidth = ctx.measureText(node.label).width;
    }
    groups = [...groupMap.values()].sort((a, b) => a.name.localeCompare(b.name));
    for (const group of groups) {
      group.paletteIndex = groupIndex(group.name);
      group.color = groupColor(group.name);
      group.radius = 16 + 16 * Math.sqrt(group.nodes.length);
      const label = options.groupLabel ? options.groupLabel(group.name) : group.name === "." ? "未分类" : group.name.split("/").slice(-2).join(" / ");
      group.label = shorten(label, 20);
      group.labelWidth = ctx.measureText(group.label).width;
    }
    ranked = [...nodes].sort((a, b) => b.degree - a.degree || a.path.localeCompare(b.path));
    startLayout();
  }
  function setMatches(paths) {
    matches = paths === null ? null : new Set(paths);
    hovered = selected = null;
    if (options.onHover) options.onHover(null);
    requestDraw();
  }
  function setGroupFilter(name) {
    groupFilter = name || null;
    hovered = null;
    if (options.onHover) options.onHover(null);
    if (groupFilter) {
      const group = groups.find(item => item.name === groupFilter);
      if (group) { fitTo(group.nodes, true); return; }
    }
    fit(true);
  }
  function moveCamera(to, animate) {
    if (animate && !reducedMotion && nodes.length) cameraTween = { from: { ...camera }, to, start: performance.now() };
    else { Object.assign(camera, to); cameraTween = null; }
    requestDraw();
  }
  function focus(path) {
    const node = byPath.get(path);
    if (!node || !layoutReady) return;
    clearHover(); selected = path; autoFit = false;
    const scale = Math.max(1.35, camera.scale);
    moveCamera({ scale, x: width / 2 - node.x * scale, y: height / 2 - node.y * scale }, true);
  }
  function zoomAt(factor, point, animate) {
    const anchor = world(point), scale = clamp(camera.scale * factor, .035, 4);
    clearHover(); autoFit = false;
    moveCamera({ scale, x: point.x - anchor.x * scale, y: point.y - anchor.y * scale }, animate);
  }
  function zoom(factor) { zoomAt(factor, { x: width / 2, y: height / 2 }, true); }
  function fitTo(list, animate = true) {
    if (!layoutReady) return;
    clearHover(); autoFit = true;
    if (!list.length) { moveCamera({ x: width / 2, y: height / 2, scale: 1 }, false); return; }
    let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
    for (const node of list) {
      minX = Math.min(minX, node.x - 30); maxX = Math.max(maxX, node.x + 30);
      minY = Math.min(minY, node.y - 44); maxY = Math.max(maxY, node.y + 30);
    }
    const left = 54 + insetLeft(), right = 36, top = 46, bottom = 38;
    const availableWidth = Math.max(120, width - left - right), availableHeight = Math.max(120, height - top - bottom);
    const scale = clamp(Math.min(availableWidth / Math.max(180, maxX - minX), availableHeight / Math.max(160, maxY - minY)), .035, 1.6);
    const centerX = left + availableWidth / 2, centerY = top + availableHeight / 2;
    moveCamera({ scale, x: centerX - (minX + maxX) / 2 * scale, y: centerY - (minY + maxY) / 2 * scale }, animate);
  }
  function fit(animate = true) {
    autoFit = true;
    fitTo(nodes, animate);
  }
  function reflow() {
    if (autoFit) fit(false);
    requestDraw();
  }

  /* ── input ────────────────────────────────────────────── */
  onCanvas("pointerdown", event => {
    if ((event.button !== undefined && event.button !== 0) || pointers.size >= 2) return;
    event.preventDefault(); canvas.focus({ preventScroll: true });
    const point = localPoint(event);
    pointers.set(event.pointerId, point); canvas.setPointerCapture(event.pointerId);
    cameraTween = null; clearHover();
    if (pointers.size === 2) {
      const [a, b] = [...pointers.values()], middle = { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
      pinch = { anchor: world(middle), distance: Math.max(1, Math.hypot(b.x - a.x, b.y - a.y)), scale: camera.scale };
      gesture = null; canvas.style.cursor = "grabbing";
    } else {
      const node = hit(point), position = world(point);
      gesture = { start: point, x: camera.x, y: camera.y, node, offsetX: node ? node.x - position.x : 0, offsetY: node ? node.y - position.y : 0, moved: false };
    }
  });
  onCanvas("pointermove", event => {
    const point = localPoint(event);
    if (!pointers.has(event.pointerId)) {
      if (pointers.size) return;
      const node = hit(point), path = node ? node.path : null;
      const changed = hovered !== path;
      if (changed) { hovered = path; requestDraw(); }
      canvas.style.cursor = node ? "pointer" : "grab";
      if (options.onHover && (changed || node !== null)) options.onHover(node, point);
      return;
    }
    pointers.set(event.pointerId, point);
    if (pinch && pointers.size === 2) {
      const [a, b] = [...pointers.values()], middle = { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
      camera.scale = clamp(pinch.scale * Math.hypot(b.x - a.x, b.y - a.y) / pinch.distance, .035, 4);
      camera.x = middle.x - pinch.anchor.x * camera.scale; camera.y = middle.y - pinch.anchor.y * camera.scale;
      autoFit = false; requestDraw(); return;
    }
    if (!gesture) return;
    const dx = point.x - gesture.start.x, dy = point.y - gesture.start.y;
    if (Math.hypot(dx, dy) > 4) gesture.moved = true;
    if (!gesture.moved) return;
    autoFit = false; canvas.style.cursor = "grabbing";
    if (gesture.node) {
      const node = gesture.node, position = world(point), x = position.x + gesture.offsetX, y = position.y + gesture.offsetY;
      for (const neighbor of node.neighbors) {
        const vx = clamp((x - node.x) * .14, -3, 3), vy = clamp((y - node.y) * .14, -3, 3);
        neighbor.vx += vx; neighbor.vy += vy;
        if (layoutWorker) workerImpulses.push([neighbor.index, vx, vy]);
      }
      node.x = x; node.y = y; node.vx = node.vy = 0; selected = node.path;
    } else { camera.x = gesture.x + dx; camera.y = gesture.y + dy; }
    requestDraw();
  });
  function endPointer(event) {
    if (!pointers.has(event.pointerId)) return;
    const click = event.type === "pointerup" && !pinch && gesture && !gesture.moved;
    const node = gesture && gesture.node;
    pointers.delete(event.pointerId); releasePointer(event.pointerId);
    if (pointers.size) {
      const point = [...pointers.values()][0];
      pinch = null; gesture = { start: point, x: camera.x, y: camera.y, node: null, moved: true };
    } else {
      if (gesture && gesture.moved && gesture.node && reducedMotion) settleSteps = 35;
      gesture = pinch = null; canvas.style.cursor = "grab";
    }
    if (click) {
      selected = node ? node.path : null;
      if (node && options.onOpen) options.onOpen(node.path);
    }
    requestDraw();
  }
  onCanvas("pointerup", endPointer);
  onCanvas("pointercancel", endPointer);
  onCanvas("lostpointercapture", event => {
    if (pointers.has(event.pointerId)) endPointer(event);
  });
  onCanvas("pointerleave", () => { if (!pointers.size) clearHover(); });
  onCanvas("wheel", event => {
    event.preventDefault();
    if (pointers.size) return;
    const delta = event.deltaY * (event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? height : 1);
    zoomAt(Math.exp(-clamp(delta, -500, 500) * .0015), localPoint(event), false);
  }, { passive: false });
  onCanvas("keydown", event => {
    if (event.key === "+" || event.key === "=") zoom(1.25);
    else if (event.key === "-") zoom(.8);
    else if (event.key === "0") fit();
    else if (event.key === "Escape") { selected = null; clearHover(); }
    else if (event.key === "Enter" && selected) { if (options.onOpen) options.onOpen(selected); }
    else if (["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"].includes(event.key)) {
      cameraTween = null; autoFit = false; clearHover();
      camera.x += event.key === "ArrowLeft" ? 40 : event.key === "ArrowRight" ? -40 : 0;
      camera.y += event.key === "ArrowUp" ? 40 : event.key === "ArrowDown" ? -40 : 0;
      requestDraw();
    } else return;
    event.preventDefault();
  });
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") {
      stopFrame();
      if (cameraTween) { Object.assign(camera, cameraTween.to); cameraTween = null; }
      resetInteraction(true);
    } else requestDraw();
  }, { signal: listeners.signal });
  function updateMotionPreference(event) {
    reducedMotion = event.matches;
    if (cameraTween && reducedMotion) { Object.assign(camera, cameraTween.to); cameraTween = null; }
    settleSteps = reducedMotion && nodes.length > 1 ? 35 : 0;
    requestDraw();
  }
  if (motionPreference) {
    if (motionPreference.addEventListener) motionPreference.addEventListener("change", updateMotionPreference, { signal: listeners.signal });
    else if (motionPreference.addListener) motionPreference.addListener(updateMotionPreference);
  }
  if (window.ResizeObserver) {
    resizeObserver = new ResizeObserver(() => { if (!destroyed) resize(); });
    resizeObserver.observe(canvas);
  }
  if (window.IntersectionObserver) {
    intersectionObserver = new IntersectionObserver(entries => {
    if (destroyed) return;
    inViewport = entries.some(entry => entry.isIntersecting);
    if (inViewport) requestDraw();
    else {
      stopFrame(); workerDT = 0;
      if (cameraTween) { Object.assign(camera, cameraTween.to); cameraTween = null; }
      resetInteraction(true);
    }
    });
    intersectionObserver.observe(canvas);
  }
  window.addEventListener("resize", resize, { signal: listeners.signal });
  function destroy() {
    if (destroyed) return;
    destroyed = true;
    listeners.abort();
    resizeObserver?.disconnect();
    intersectionObserver?.disconnect();
    if (motionPreference?.removeListener) motionPreference.removeListener(updateMotionPreference);
    stopFrame(); stopWorker();
    resetInteraction();
  }
  resize(); refreshTheme();
  return { setData, setMatches, setGroupFilter, focus, zoom, fit, refreshTheme, reflow, groupColor, destroy };
};
