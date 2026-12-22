// Shared, escaped Markdown rendering for both note drawers.
window.KBMarkdown = (() => {
  "use strict";
  const esc = value => String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  const schemes = new Set(["http:", "https:", "mailto:"]);
  function safeUrl(raw) {
    const url = String(raw || "").trim();
    if (!url || /[\u0000-\u001f\u007f]/.test(url)) return "";
    if (url.startsWith("//")) return url;
    const match = url.match(/^([a-z][a-z0-9+.-]*):/i);
    return !match || schemes.has(match[1].toLowerCase() + ":") ? url : "";
  }
  function frontmatterLines(source) {
    const lines = String(source || "").replace(/\r\n?/g, "\n").split("\n");
    if (lines.length && lines[0].trim() === "---") {
      for (let i = 1; i < lines.length; i++) {
        if (lines[i].trim() === "---" || lines[i].trim() === "...") return lines.slice(i + 1);
      }
    }
    return lines;
  }
  function inline(raw) {
    let text = esc(raw);
    const tokens = [];
    const hold = value => { tokens.push(value); return `\u0000${tokens.length - 1}\u0001`; };
    text = text.replace(/`([^`\n]+)`/g, (_, code) => hold(`<code>${code}</code>`));
    text = text.replace(/!\[([^\]]*)\]\(([^)\s]+?)(?:\s+&quot;[^&]*&quot;)?\)/g, (_, alt, url) => {
      const safe = safeUrl(url);
      if (!safe) return hold(`<span class="md-image">${esc(I18n.t("Image: "))}${alt || esc(I18n.t("No description"))}${esc(I18n.t(" (URL unavailable)"))}</span>`);
      return hold(`<span class="md-image">${esc(I18n.t("Image: "))}<a href="${safe}" target="_blank" rel="noopener noreferrer">${alt || safe}</a></span>`);
    });
    text = text.replace(/\[([^\]]+)\]\(([^)\s]+?)(?:\s+&quot;[^&]*&quot;)?\)/g, (_, label, url) => {
      const safe = safeUrl(url);
      if (!safe) return hold(`<span class="md-link-blocked" title="${esc(I18n.t("The link URL has been blocked"))}">${label}</span>`);
      return hold(`<a href="${safe}" target="_blank" rel="noopener noreferrer">${label}</a>`);
    });
    text = text.replace(/\[\[([^\]]+)\]\]/g, (_, body) => {
      const parts = body.split("|"), target = parts[0].trim(), label = (parts[1] || target).trim();
      return hold(`<span class="md-wiki" title="${target}">${label}</span>`);
    });
    text = text.replace(/\*\*\*([^*\n]+)\*\*\*/g, "<strong><em>$1</em></strong>");
    text = text.replace(/\*\*([^*\n]+)\*\*/g, "<strong>$1</strong>");
    text = text.replace(/(^|[^*])\*([^*\n]+)\*/g, "$1<em>$2</em>");
    text = text.replace(/~~([^~\n]+)~~/g, "<del>$1</del>");
    text = text.replace(/(^|[^_])__([^_\n]+)__/g, "$1<strong>$2</strong>");
    text = text.replace(/(^|[^_])_([^_\n]+)_/g, "$1<em>$2</em>");
    return text.replace(/\u0000(\d+)\u0001/g, (_, index) => tokens[Number(index)] || "");
  }
  function tableSeparator(line) {
    const cells = String(line || "").trim().replace(/^\||\|$/g, "").split("|");
    return cells.length > 0 && cells.every(cell => /^:?-{3,}:?$/.test(cell.trim()));
  }
  function splitRow(line) {
    return String(line || "").trim().replace(/^\||\|$/g, "").split("|").map(cell => cell.trim());
  }
  function listMatch(line) {
    const match = String(line || "").match(/^(\s*)([-*+]|\d+[.)])\s+(.*)$/);
    return match ? {indent:match[1].length, ordered:/\d/.test(match[2]), text:match[3]} : null;
  }
  function parseList(lines, start) {
    const first = listMatch(lines[start]), baseIndent = first.indent, ordered = first.ordered, items = [];
    let i = start;
    while (i < lines.length) {
      const item = listMatch(lines[i]);
      if (!item) break;
      if (item.indent > baseIndent) {
        const nested = parseList(lines, i);
        if (items.length) items[items.length - 1] = items[items.length - 1].replace(/<\/li>$/, nested.html + "</li>");
        i = nested.next;
        continue;
      }
      if (item.indent < baseIndent || item.ordered !== ordered) break;
      let content = inline(item.text);
      i++;
      while (i < lines.length && lines[i].trim() && !listMatch(lines[i]) && lines[i].match(new RegExp("^\\s{" + (baseIndent + 2) + ",}"))) {
        content += " " + inline(lines[i].trim());
        i++;
      }
      items.push(`<li>${content}</li>`);
    }
    const tag = ordered ? "ol" : "ul";
    return {html:`<${tag}>${items.join("")}</${tag}>`, next:i};
  }
  function blockStart(lines, index) {
    const line = lines[index];
    return /^\s*```/.test(line) || /^#{1,6}\s+/.test(line) || /^\s*>/.test(line) ||
      /^\s*([-*+]|\d+[.)])\s+/.test(line) || /^\s{0,3}((\*\s*){3,}|(-\s*){3,}|(_\s*){3,})$/.test(line) ||
      line.includes("|") && index + 1 < lines.length && tableSeparator(lines[index + 1]);
  }
  function blocks(lines) {
    const out = [];
    let i = 0;
    while (i < lines.length) {
      const line = lines[i];
      if (!line.trim()) { i++; continue; }
      const fence = line.match(/^\s*```([^\n]*)$/);
      if (fence) {
        const code = [];
        i++;
        while (i < lines.length && !/^\s*```\s*$/.test(lines[i])) { code.push(lines[i]); i++; }
        if (i < lines.length) i++;
        const lang = (fence[1] || "").trim().split(/\s+/)[0] || "";
        out.push(`<div class="md-code">${lang ? `<div class="md-code-lang">${esc(lang)}</div>` : ""}<pre><code>${esc(code.join("\n"))}</code></pre></div>`);
        continue;
      }
      const heading = line.match(/^(#{1,6})\s+(.*)$/);
      if (heading) {
        const level = heading[1].length;
        out.push(`<h${level}>${inline(heading[2].replace(/\s+#+\s*$/, ""))}</h${level}>`);
        i++;
        continue;
      }
      if (/^\s{0,3}((\*\s*){3,}|(-\s*){3,}|(_\s*){3,})$/.test(line)) { out.push("<hr>"); i++; continue; }
      if (/^\s*>/.test(line)) {
        const quoted = [];
        while (i < lines.length && /^\s*>/.test(lines[i])) { quoted.push(lines[i].replace(/^\s*>\s?/, "")); i++; }
        out.push(`<blockquote>${blocks(quoted)}</blockquote>`);
        continue;
      }
      if (line.includes("|") && i + 1 < lines.length && tableSeparator(lines[i + 1])) {
        const head = splitRow(line);
        const align = splitRow(lines[i + 1]).map(cell => {
          const left = cell.startsWith(":"), right = cell.endsWith(":");
          return left && right ? "center" : right ? "right" : "left";
        });
        i += 2;
        const rows = [];
        while (i < lines.length && lines[i].trim() && lines[i].includes("|")) { rows.push(splitRow(lines[i])); i++; }
        const cell = (tag, value, index) => `<${tag}${align[index] ? ` style="text-align:${align[index]}"` : ""}>${inline(value || "")}</${tag}>`;
        out.push(`<div class="md-table-wrap"><table><thead><tr>${head.map((value, index) => cell("th", value, index)).join("")}</tr></thead><tbody>${rows.map(row => `<tr>${head.map((_, index) => cell("td", row[index], index)).join("")}</tr>`).join("")}</tbody></table></div>`);
        continue;
      }
      if (listMatch(line)) {
        const list = parseList(lines, i);
        out.push(list.html);
        i = list.next;
        continue;
      }
      const paragraph = [];
      while (i < lines.length && lines[i].trim() && (!paragraph.length || !blockStart(lines, i))) { paragraph.push(lines[i]); i++; }
      out.push(`<p>${paragraph.map(item => inline(item)).join("<br>")}</p>`);
    }
    return out.join("");
  }
  return Object.freeze({render:source => blocks(frontmatterLines(source))});
})();
