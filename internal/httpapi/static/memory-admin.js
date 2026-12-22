/* The shell supplies authenticated fetch and shared themed controls. */
"use strict";
window.KBMemoryAdmin = function ({api, $, esc, toast, openModal, closeModal, fmtTime, fmtBytes, openNote, refresh}) {
  const t = text => I18n.t(text);
  const labels = {
    verified:"Verified","needs-verification":"Needs verification",fresh:"Fresh",stale:"Stale",unknown:"Unknown",missing:"Source missing",forbidden:"Access denied",deleted:"Deleted",
    current:"Current",moved:"Moved",quarantined:"Quarantined","identity-conflict":"Identity conflict",ready:"Fresh",
    active:"Enable",disabled:"Close",draft:"Draft",constraint:"Constraints",rule:"Standards",preference:"Preferences","retrieval-policy":"Retrieval policy",
    fact:"Fact",decision:"Decision",experience:"Experience",procedure:"Procedure",reference:"Reference",verification:"Verification",wording:"Wording","agent-rule":"Agent rules",
    complete:"Complete",partial:"Partial",conflicted:"Conflicted",insufficient:"Insufficient evidence",route:"Domain routing",overview:"Topic overview",rationale:"Rationale and tradeoffs",verify:"Original evidence",history:"History",
    deny:"Deny",allow:"Allow",replace:"Replace",append:"Append",
    "user-confirmation":"Human verification"
  };
  let registry, registryPromise = null;
  let selectedNoteFolder = null;
  const openNoteFolders = new Set(["NOTES"]);
  const renders = new WeakMap();
  const label = v => t(labels[v] || v || "—");
  const parse = raw => { try { return typeof raw === "string" ? JSON.parse(raw) : raw; } catch { return null; } };
  const options = (rows, value = "", empty = false) => (empty ? '<option value="">—</option>' : "") + rows.map(([id,name]) => `<option value="${esc(id)}"${String(id) === String(value) ? " selected" : ""}>${esc(name)}</option>`).join("");
  const select = (id, name, opts) => `<div class="field"><label for="${id}">${esc(t(name))}</label><select class="select" id="${id}">${opts}</select></div>`;
  const area = (id,name,value="") => `<div class="field"><label for="${id}">${esc(t(name))}</label><textarea class="textarea" id="${id}" style="min-height:140px">${esc(value)}</textarea></div>`;
  const button = (id,name) => `<button class="btn" type="button" id="${id}">${esc(t(name))}</button>`;
  const enumOptions = (values,value) => options(values.map(v => [v,label(v)]),value);
  const localScope = () => registry.scopes.find(s => s.scope_id === registry.local_scope);
  const detailHTML = data => `<pre style="white-space:pre-wrap;overflow-wrap:anywhere;font:12px var(--mono);margin:0">${esc(typeof data === "string" ? data : JSON.stringify(data,null,2))}</pre>`;
  function showDetail(name,data) { openModal(`<div class="modal-head"><h3>${esc(t(name))}</h3><button class="btn" data-close>${esc(t("Close"))}</button></div><div class="modal-body">${detailHTML(data)}</div>`); }
  function form(name,html,submit,afterSave=refresh) {
    openModal(`<div class="modal-head"><h3>${esc(t(name))}</h3><button class="btn" data-close>${esc(t("Close"))}</button></div><form id="memForm"><div class="modal-body">${html}</div><div class="modal-foot"><button class="btn btn--primary" type="submit">${esc(t("Save"))}</button></div></form>`);
    $("#memForm").onsubmit = async event => {
      event.preventDefault();
      const b = event.submitter; b.disabled = true;
      try { if (await submit() === false) return; closeModal(); toast(t("Saved"),"ok"); await afterSave(); }
      catch (e) { toast(e.message || t("Operation failed"),"err"); if (document.contains(b)) b.disabled = false; }
    };
  }
  const value = id => $("#"+id)?.value || "";
  const post = (url,body) => api(url,{method:"POST",body});
  const register = async (section,v) => {
    try {
      const reg = await loadRegistry();
      return await api("/api/memory/admin/register/"+section,{method:"PUT",body:{if_match:reg.auth_revision,value:v}});
    } finally {
      registry = null;
    }
  };
  const list = (section,after="") => api("/api/memory/admin/list/"+section+"?after="+encodeURIComponent(after));
  async function all(section) {
    const rows = [];
    let after = "";
    do {
      const page = await list(section,after);
      rows.push(...page.items);
      after = page.next || "";
    } while (after);
    return rows;
  }
  const readSource = row => post("/api/memory/admin/sources/read",{provider_id:row.provider_id || registry.local_provider,record_id:row.record_id || row.id});
  function table(rows,columns,actions) {
    const contentKey=["path","title","name","url"].find(key=>columns.some(([k])=>k===key));
    const numeric=new Set(["files","bytes","scope_count","client_count"]);
    const cellClass=key=>(key===contentKey?"table-content-cell":"table-meta-cell")+(numeric.has(key)?" table-number-cell":"");
    function cell(row,key) {
      const raw=row[key];
      const text=["created_at","updated_at","built_at"].includes(key)?raw?fmtTime(raw):"—":
        ["state","kind","type","status","fresh_state","lifecycle","mode"].includes(key)?label(raw):
        key==="bytes"?fmtBytes(raw):key==="version"&&typeof raw==="string"&&raw.length>16?raw.slice(0,12)+"…":raw??"—";
      const title=["path","url","version"].includes(key)?` title="${esc(raw??"")}"`:"";
      return `<td class="${cellClass(key)}"${title}>${esc(text)}</td>`;
    }
    return `<div class="table-wrap"><table${contentKey?' class="table-wide"':""}><thead><tr>${columns.map(([key,name])=>`<th class="${cellClass(key)}">${esc(t(name))}</th>`).join("")}<th class="table-actions-cell">${esc(t("Actions"))}</th></tr></thead><tbody>${rows.map((r,i)=>`<tr>${columns.map(([key])=>cell(r,key)).join("")}<td class="table-actions-cell"><div class="table-actions">${actions(r).map(([name,action])=>`<button class="btn btn--sm" data-row="${i}" data-action="${action}">${esc(t(name))}</button>`).join("")}</div></td></tr>`).join("") || `<tr><td colspan="${columns.length+1}">${esc(t("No data"))}</td></tr>`}</tbody></table></div>`;
  }
  async function loadRegistry() {
    if (registry) return registry;
    if (!registryPromise) {
      registryPromise = api("/api/memory/admin/registry").then(reg => {
        reg.scopes.sort((a,b)=>a.name.localeCompare(b.name));
        registry = reg;
        return reg;
      }).finally(() => { registryPromise = null; });
    }
    return registryPromise;
  }
  async function render(el,section="protocol") {
    const content = document.createElement("div");
    const ticket = {};
    renders.set(el,ticket);
    el.replaceChildren(content);
    content.innerHTML = `<div class="card-body">${esc(t("Loading…"))}</div>`;
    try {
      await loadRegistry();
      if (renders.get(el) !== ticket || !content.isConnected) return;
      const target = content;
      if (section === "notes") await notes(target);
      else if (section === "protocol") await fixedRules(target);
      else if (section === "diagnostics") showDiagnostics(target,await api("/api/memory/admin/diagnostics"));
      else if (section === "backups") await backups(target);
    } catch(e) { if(renders.get(el)===ticket && content.isConnected) content.innerHTML=`<div class="card-body">${esc(e.message||t("Operation failed"))}</div>`; }
  }
  const sourcePath = path => {
    const parts = (path || "").toLowerCase().split("/");
    return !!path && parts[0]!=="agents" && !["readme.md","home.md","connect.md"].includes(parts.join("/")) &&
      parts[0]!=="_memory" && !parts.some(p=>["central","exports"].includes(p));
  };
  const eligiblePath = sourcePath;
  async function sourceRecords() {
    const sources=await all("sources");
    return sources.map(s=>({...s,verification_method:s.status==="verified"?parse(s.verification_control)?.method:null,writable:s.provider_id===registry.local_provider && ["current","moved"].includes(s.lifecycle) && sourcePath(s.path)}));
  }
  async function notes(el) {
    const [notes,sources] = await Promise.all([api("/api/notes"),sourceRecords()]);
    if(!el.isConnected)return;
    const now = new Date();
    const todayYear = now.getFullYear(), todayMonth = now.getMonth(), todayDate = now.getDate();
    const isUpdatedToday = value => {
      if (!value) return false;
      const date = new Date(value);
      return !isNaN(date) && date.getFullYear() === todayYear && date.getMonth() === todayMonth && date.getDate() === todayDate;
    };
    const rows=sources.filter(s=>sourcePath(s.path));
    const registered = new Map(rows.map(s=>[s.id,s]));
    const byPath=new Map(rows.filter(s=>s.provider_id===registry.local_provider).map(s=>[s.path,s]));
    const notePaths=new Set(notes.map(n=>n.path));
    const items=notes.map(n=>({...n,source:byPath.get(n.path),updatedToday:isUpdatedToday(n.mtime)}));
    items.push(...rows.filter(s=>s.provider_id!==registry.local_provider||!notePaths.has(s.path)).map(s=>({path:s.path,title:s.path,mtime:s.updated_at,status:s.status,source:s,sourceOnly:true,updatedToday:isUpdatedToday(s.updated_at)})));
    const rootFolder = new Map(), folderPaths = new Set(), folderTodayCount = new Map();
    for (const item of items) {
      const parts = item.path.split("/");
      parts.pop();
      let children = rootFolder, path = "";
      for (const part of parts) {
        path = path ? path + "/" + part : part;
        folderPaths.add(path);
        if (item.updatedToday) folderTodayCount.set(path, (folderTodayCount.get(path) || 0) + 1);
        if (!children.has(part)) children.set(part, new Map());
        children = children.get(part);
      }
    }
    if (selectedNoteFolder !== null && !folderPaths.has(selectedNoteFolder)) selectedNoteFolder = null;
    function folderButton(name, path, all = false) {
      const todayCount = all ? 0 : (folderTodayCount.get(path) || 0);
      const todayTip = todayCount ? I18n.text`${todayCount} updated today` : "";
      return `<button type="button" class="note-folder" data-folder="${esc(path)}"${all?' data-all-folders':""}${todayTip ? ` title="${esc(todayTip)}"` : ""} aria-pressed="${selectedNoteFolder === (all ? null : path)}">${all ? "" : '<span class="note-folder-icon" aria-hidden="true"></span>'}<span class="note-folder-name">${esc(name)}</span>${todayCount ? `<span class="note-folder-dot" role="img" aria-label="${esc(todayTip)}"></span>` : ""}</button>`;
    }
    function folderTree(children, parent = "") {
      return [...children].sort(([a], [b]) => a.localeCompare(b)).map(([name, nested]) => {
        const path = parent ? parent + "/" + name : name;
        if (!nested.size) return `<div class="note-folder-node"><div class="note-folder-row note-folder-leaf">${folderButton(name, path)}</div></div>`;
        const open = openNoteFolders.has(path);
        return `<div class="note-folder-node"><div class="note-folder-row"><button type="button" class="note-folder-toggle" data-branch="${esc(path)}" aria-label="${esc(name)}" aria-expanded="${open}"></button>${folderButton(name, path)}</div><div class="note-folder-children"${open ? "" : " hidden"}>${folderTree(nested, path)}</div></div>`;
      }).join("");
    }
    el.innerHTML=`<div class="toolbar"><div class="note-filter"><input class="input" id="noteFilter" aria-label="${esc(t("Filter notes"))}" autocomplete="off"></div><span class="muted" id="noteCount"></span><div class="spacer"></div>${button("memRegister","Register source")}</div><div class="notes-layout"><nav class="card note-folders" id="noteFolders" aria-label="${esc(t("Folders"))}"><div class="note-folder-shortcuts">${folderButton(t("All notes"), "", true)}${notePaths.has("HOME.md") ? '<button type="button" class="note-folder" data-note-home>HOME</button>' : ""}</div>${folderTree(rootFolder)}</nav><div id="notesList"></div></div>`;
    function draw(term="") {
      const query = term.toLocaleLowerCase();
      const shown = items.filter(n => (selectedNoteFolder === null || n.path.startsWith(selectedNoteFolder + "/")) &&
        (!query || `${n.title} ${n.path}`.toLocaleLowerCase().includes(query)));
      $("#noteCount",el).textContent=I18n.text`${shown.length} / ${items.length} notes`;
      $("#notesList",el).innerHTML=shown.length?`<div class="item-grid">${shown.map(n=>{
        const source=n.source,editable=source?.writable;
        const actions=source?(editable?[["Edit","edit"],["History","history"]]:[["History","history"]]):[];
        return `<div class="card item-card"><button class="note-card note-open" ${n.sourceOnly?`data-source="${esc(source.id)}" data-action="read"`:`data-path="${esc(n.path)}"`}><span class="note-card-head"><span class="t">${esc(n.title||n.path)}</span>${n.updatedToday ? `<span class="note-today-badge">${esc(t("Updated today"))}</span>` : ""}</span><span class="p mono">${esc(n.path)}</span><span class="note-meta"><span>${esc(label(source?.verification_method||source?.status||n.status))}</span>${source?`<span>${esc(label(source.kind))}</span><span>${esc(label(source.fresh_state))}</span><span>${esc(label(source.lifecycle))}</span><span class="mono" title="${esc(source.version)}">${esc(String(source.version||"").slice(0,12))}</span>`:""}<time datetime="${esc(n.mtime||"")}">${esc(n.mtime?fmtTime(n.mtime):"—")}</time></span></button>${actions.length?`<div class="note-actions">${actions.map(([name,action])=>`<button class="btn btn--sm" data-source="${esc(source.id)}" data-action="${action}">${esc(t(name))}</button>`).join("")}</div>`:""}</div>`;
      }).join("")}</div>`:`<div class="empty"><div class="t">${esc(t("No matching notes"))}</div></div>`;
    }
    draw();
    const folders = $("#noteFolders", el);
    folders.onclick = event => {
      if (event.target.closest("[data-note-home]")) {
        void openNote("HOME.md");
        return;
      }
      const branch = event.target.closest("[data-branch]");
      if (branch) {
        const open = branch.getAttribute("aria-expanded") !== "true";
        branch.setAttribute("aria-expanded", String(open));
        branch.parentElement.nextElementSibling.hidden = !open;
        if (open) openNoteFolders.add(branch.dataset.branch);
        else openNoteFolders.delete(branch.dataset.branch);
        return;
      }
      const folder = event.target.closest("[data-folder]");
      if (!folder) return;
      selectedNoteFolder = folder.hasAttribute("data-all-folders") ? null : folder.dataset.folder;
      folders.querySelectorAll("[data-folder]").forEach(button => button.setAttribute("aria-pressed", String(button === folder)));
      draw($("#noteFilter", el).value);
    };
    $("#noteFilter",el).oninput=e=>draw(e.target.value);
    $("#memRegister",el).onclick=()=>registerSource().catch(e=>toast(e.message,"err"));
    $("#notesList",el).onclick=async event=>{
      const link=event.target.closest("[data-path]");
      if(link){await openNote(link.dataset.path);return;}
      const b=event.target.closest("[data-source]");if(!b)return;
      const row=registered.get(b.dataset.source);b.disabled=true;
      try {
        if(b.dataset.action==="read")await openNote(row.path,async()=>({...row,...await readSource(row)}));
        else if(b.dataset.action==="edit")await editSource(row);
        else showDetail("History",await post("/api/memory/admin/sources/history",{provider_id:row.provider_id,record_id:row.record_id}));
      } catch(e){toast(e.message||t("Operation failed"),"err");}
      finally{if(b.isConnected)b.disabled=false;}
    };
  }
  async function fixedRules(el) {
    let bundle = await api("/api/memory/admin/rules"), selected = "CONSTRAINTS";
    if(!el.isConnected)return;
    const drafts = new Map(bundle.files.map(f => [f.type,f.content]));
    const versions = new Map(bundle.files.map(f => [f.type,f.version]));
    const names = {CONSTRAINTS:"Constraints",STANDARDS:"Standards",PREFERENCES:"Preferences","MEMORY-RETRIEVAL":"Retrieval rules",AGENT:"Agent rules"};
    function editor() {
      if(!el.isConnected)return;
      const file = bundle.files.find(f => f.type === selected);
      el.innerHTML = `<div class="card"><div class="card-head"><h2>${esc(t("MCP rules"))}</h2><div style="margin-left:auto;display:flex;gap:8px">${button("memRulePreview","View rule packet")}${button("memRuleReload","Reload")}</div></div><div class="card-body"><div class="toolbar" style="gap:8px">${bundle.files.map(f => `<button type="button" class="btn ${f.type===selected?"btn--primary":""}" data-rule-type="${f.type}">${esc(t(names[f.type]))}</button>`).join("")}</div><form id="memFixedRuleForm"><div class="field"><label for="memFixedRuleText">${esc(file.path)}</label><textarea class="textarea" id="memFixedRuleText" spellcheck="false" style="min-height:45vh;font-family:var(--mono);tab-size:4">${esc(drafts.get(selected))}</textarea></div><div class="form-actions"><button class="btn" type="button" id="memRuleReset">${esc(t("Reset rule"))}</button><button class="btn btn--primary" type="submit">${esc(t("Save"))}</button></div></form></div></div>`;
      $("#memFixedRuleText",el).oninput = event => drafts.set(selected,event.target.value);
      $("#memRuleReset",el).onclick = async event => {
        if(!confirm(t("Restore the built-in template for this rule?")))return;
        const b=event.currentTarget,kind=selected;b.disabled=true;
        try {
          bundle=await api("/api/memory/admin/rules/"+kind+"/reset",{method:"POST",body:{if_match:versions.get(kind)}});
          const saved=bundle.files.find(f=>f.type===kind);
          drafts.set(kind,saved.content);versions.set(kind,saved.version);
          toast(t("Reset"),"ok");editor();
        } catch(e){toast(e.message||t("Operation failed"),"err");if(b.isConnected)b.disabled=false;}
      };
      el.querySelectorAll("[data-rule-type]").forEach(b => b.onclick = () => {selected=b.dataset.ruleType;editor();});
      $("#memRulePreview",el).onclick = () => showDetail("Current rule packet",bundle.payload);
      $("#memRuleReload",el).onclick = async event => {
        event.target.disabled = true;
        try {bundle=await api("/api/memory/admin/rules");bundle.files.forEach(f=>{drafts.set(f.type,f.content);versions.set(f.type,f.version);});editor();}
        catch(e){toast(e.message||t("Operation failed"),"err");if(document.contains(event.target))event.target.disabled=false;}
      };
      $("#memFixedRuleForm",el).onsubmit = async event => {
        event.preventDefault();const b=event.submitter;b.disabled=true;
        const kind=selected, submitted=drafts.get(selected);
        try {
          bundle=await api("/api/memory/admin/rules/"+kind,{method:"PUT",body:{content:submitted,if_match:versions.get(kind)}});
          const saved=bundle.files.find(f=>f.type===kind);
          if(drafts.get(kind)===submitted)drafts.set(kind,saved.content);
          versions.set(kind,saved.version);
          toast(t("Saved"),"ok");editor();
        } catch(e) {toast(e.message||t("Operation failed"),"err");if(document.contains(b))b.disabled=false;}
      };
    }
    editor();
  }
  async function editSource(row) {
    const source=await readSource(row);
    form("Edit source",area("memText","Content",source.content),()=>post("/api/memory/admin/sources/write",{path:source.path,content:value("memText"),if_match:source.ref.version}));
  }
  async function registerSource() {
    const notes=await api("/api/notes");
    const eligible=notes.filter(n=>eligiblePath(n.path));
    form("Register source",select("memNote","Record",options(eligible.map(n=>[n.path,n.title||n.path])))+select("memKind","Type",enumOptions(["fact","decision","experience","procedure","reference"])),async()=>{
      const plan=await post("/api/memory/admin/sources/plan",{path:value("memNote"),scope_id:registry.local_scope,kind:value("memKind")});
      closeModal();
      form("Confirm registration",detailHTML({path:plan.path,duplicate_titles:plan.duplicate_titles})+area("memPlan","Registration content",plan.content),async()=>{
        if(value("memPlan")!==plan.content) throw new Error(t("The registration preview cannot be changed"));
        await post("/api/memory/admin/sources/register",plan);
      });
      return false;
    });
  }
  let providerPromise;
  const modelProviders = () => providerPromise ||= api("/api/settings/model-providers").then(v=>v.providers).catch(e=>{providerPromise=null;throw e;});
  async function bindModels({purpose,provider,model,key,optionBadge=()=>"",onProviderChange=()=>{},onModelChange=()=>{}}) {
    const providers=await modelProviders();
    if(!provider.isConnected)return;
    let ticket=0;
    const builtin=p=>p.embedding_models;
    function replace(models,selected) {
      const rows=[...new Set([...(selected?[selected]:[]),...models])];
      model.replaceChildren(...rows.map(id=>{
        const option=new Option(id,id,false,id===selected);
        const badge=optionBadge(provider.value,id);
        if(badge)option.dataset.optionBadge=badge;
        return option;
      }));
      model.disabled=provider.value==="none";
    }
    async function load(reset=false) {
      const token=++ticket,p=providers.find(p=>p.id===provider.value);
      if(!p){replace([],"");return;}
      const initial=reset?builtin(p)[0]:model.value||builtin(p)[0];
      if(reset||!model.options.length)replace(builtin(p),initial);
      const dynamic=p.dynamic_embedding;
      if(!dynamic)return;
      try {
        const result=await post("/api/settings/models",{provider:p.id,purpose,...(key.value?{api_key:key.value}:{})});
        if(token!==ticket||!model.isConnected||provider.value!==p.id)return;
        replace(result.models,model.value);
      } catch {
        if(token===ticket&&model.isConnected)replace(builtin(p),model.value);
      }
    }
    provider.addEventListener("change",()=>{
      key.value="";
      onProviderChange(providers.find(p=>p.id===provider.value));
      load(true);
      onModelChange(model.value);
    });
    key.addEventListener("change",()=>load());
    model.addEventListener("change",()=>onModelChange(model.value));
    await load();
  }
  function showDiagnostics(el,data) {
    if(!el.isConnected)return;
    el.innerHTML=`<div class="grid grid-2">${[["Authorization p95",data.requests.latency.authorization?.p95_ms],["Write p95",data.requests.latency.write?.p95_ms]].map(([name,v])=>`<div class="card"><div class="card-body"><div>${esc(t(name))}</div><strong style="font-size:24px">${esc(v==null?"—":Number(v).toFixed(1))}</strong> ms</div></div>`).join("")}</div><div class="card" style="margin-top:12px"><div class="card-body"><details><summary>${esc(t("Diagnostic details"))}</summary>${detailHTML(data)}</details></div></div>`;
  }
  async function backups(el) {
    const page=await api("/api/memory/admin/backups");
    if(!el.isConnected)return;
    el.innerHTML=`<div class="card"><div class="card-head"><h2>${esc(t("Backup and restore"))}</h2><div style="margin-left:auto">${button("memBackup","Create backup")}</div></div><div class="card-body">${table(page.items,[["created_at","Created at"],["files","Files"],["bytes","Size"]],()=>[["Validate","validate"],["Restore to a new directory","restore"]])}</div></div>`;
    $("#memBackup",el).onclick=async e=>{e.target.disabled=true;try{await post("/api/memory/admin/backups",{});await backups(el);}catch(err){toast(err.message,"err");if(document.contains(e.target))e.target.disabled=false;}};
    el.querySelectorAll("[data-row]").forEach(b=>b.onclick=async()=>{b.disabled=true;try{showDetail(b.dataset.action==="restore"?"Restore result":"Backup validation",await post("/api/memory/admin/backups/"+page.items[Number(b.dataset.row)].id+"/"+b.dataset.action,{}));}catch(e){toast(e.message,"err");}finally{if(document.contains(b))b.disabled=false;}});
  }
  return {render,modelProviders,bindModels,preload:()=>loadRegistry().catch(()=>{})};
};
