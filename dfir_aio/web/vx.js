/* VESTIGEX-style navigation, Data Options (Process Evidence), File Types, Deleted & Carved, the shared file viewer
   (preview / metadata / document / registry / paged hex / HxD), Media Analysis (Scan Photos, local AI check),
   the embedded GLEAPP GUI, Text & Speech and the VESTIGEX import. */
"use strict";

// ---------------------------------------------------------------- navigation (VESTIGEX layout + our tools)
NAV.splice(0, NAV.length,
  ["sep", "Overview"], ["dashboard", "Dashboard"], ["artifacts", "Refined Results"], ["jobs", "Jobs"],
  ["sep", "Evidence"], ["case", "Case"], ["evidence", "Data Sources"], ["process", "Data Options"], ["acquire", "Acquire"],
  ["files", "File System"], ["types", "File Types"], ["deleted", "Deleted & Carved"],
  ["sep", "Search"], ["search", "Keyword Search"],
  ["sep", "Analysis"], ["timeline", "Timeline"], ["mediaan", "Media Analysis"], ["gleapp", "Media triage (GLEAPP)"],
  ["textspeech", "Text & Speech"], ["media", "AI media search"],
  ["sep", "Artifacts"], ["sql", "SQL Databases"], ["results", "Tool reports"],
  ["sep", "Reporting"], ["report", "Bookmarks & Report"], ["custody", "Audit log & custody"],
  ["sep", "System"], ["tools", "Tools"], ["settings", "Settings"]);
Object.assign(ICONS, {
  process: '<path d="M4 6h16M4 12h10M4 18h6"/><circle cx="18" cy="15" r="3"/><path d="M18 11v1M18 18v1M21.5 15h-1M15.5 15h-1"/>',
  types: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><path d="M3 17h7M3 20h5"/><circle cx="17.5" cy="17.5" r="3.5"/>',
  deleted: '<path d="M4 7h16M10 11v6M14 11v6"/><path d="M6 7l1 13h10l1-13M9 7V4h6v3"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/>',
  timeline: '<path d="M3 12h18"/><circle cx="7" cy="12" r="2"/><circle cx="13" cy="12" r="2"/><circle cx="19" cy="12" r="2"/><path d="M7 6v4M13 14v4M19 6v4"/>',
  mediaan: '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="10" r="2"/><path d="m21 17-5-5-9 8"/><path d="M15 3l2 2-2 2"/>',
  gleapp: '<rect x="3" y="3" width="8" height="8" rx="1"/><rect x="13" y="3" width="8" height="8" rx="1"/><rect x="3" y="13" width="8" height="8" rx="1"/><path d="M14 17h6M17 14v6"/>',
  textspeech: '<path d="M4 6h10M4 10h7M4 14h9"/><path d="M18 8v6a2 2 0 0 1-4 0V8a2 2 0 0 1 4 0zM20 13a4 4 0 0 1-8 0M16 17v3"/>',
});
VIEWS.timeline = async () => { S.artTab = "timeline"; return VIEWS.artifacts(); };
const CAT_ICON = { Pictures: "🖼", Videos: "🎞", Audio: "🎙", Documents: "📄", "Plists, JSON & XML": "🧾", Databases: "🗃", Archives: "🗜", Executables: "⚙", "E-mail": "✉", Configuration: "🧩", "Text & logs": "📝", Encrypted: "🔒", "System artifacts": "🪟", Other: "❔" };

// ---------------------------------------------------------------- Keyword Search page (input when no query yet)
const _searchView = VIEWS.search;
VIEWS.search = async () => {
  if (!needCase()) return;
  if (S.gsq) return _searchView();
  $("#view").innerHTML = `<h1>Keyword Search <span class="tag">// EVERYTHING IN THE CASE</span></h1>
    <p class="lead">Searches every imported artifact (messages, web, locations, logs, memory, OCR text, transcripts, VESTIGEX import …), and every file name, path and hash in the file catalog.</p>
    <form class="row" onsubmit="event.preventDefault();globalSearch($('#ksq').value.trim())"><input id="ksq" placeholder='Words, "an exact phrase", an MD5/SHA-1/SHA-256…' style="max-width:640px"><button class="primary">Search</button></form>`;
  $("#ksq").focus();
};

// ================================================================ shared file viewer
// src: {ev, node, name, cat?:catalog row} or {rel, name} (a media-set copy)
const srcQS = s => s.rel ? `rel=${encodeURIComponent(s.rel)}` : `ev=${encodeURIComponent(s.ev)}&node=${encodeURIComponent(s.node)}`;
async function fileDetail(el, src) {
  S.fd = { src, tab: S.fd?.tab || "preview", el };
  el.classList.remove("hidden"); el.classList.add("fdpane");
  el.innerHTML = '<div class="scan"></div>';
  let d = {};
  const raw = src.rel ? `/api/media/file?rel=${encodeURIComponent(src.rel)}` : `/api/fs/raw?ev=${src.ev}&node=${encodeURIComponent(src.node)}&name=${encodeURIComponent(src.name)}`;
  if (src.ev) { try { d = await api(`/api/fs/info?ev=${src.ev}&node=${encodeURIComponent(src.node)}&name=${encodeURIComponent(src.name)}`); } catch (e) { d = { error: e.message }; } }
  const c = src.cat || {};
  const isReg = c.type === "Registry hive" || d.kind === "registry" || /^(ntuser\.dat|usrclass\.dat|sam|system|software|security|amcache\.hve|default)$/i.test(src.name || "");
  const kind = d.kind || (c.category === "Pictures" ? "image" : c.category === "Videos" ? "video" : c.category === "Audio" ? "audio" : c.type === "PDF" ? "pdf" : "");
  const tabs = [["preview", "Preview"], ["meta", "Metadata"]];
  if (d.parsed || /plist|json|xml|segb|sqlite|leveldb|protobuf/i.test((c.type || "") + " " + (src.name || ""))) tabs.push(["doc", "Document"]);
  if (isReg) tabs.push(["reg", "Registry"]);
  if (d.text) tabs.push(["text", "Text"]);
  tabs.push(["hex", "Hex"]);
  if (!tabs.find(t => t[0] === S.fd.tab)) S.fd.tab = "preview";
  let prev = "";
  if (kind === "image") prev = `<img src="${raw}" class="detail-img" style="max-height:60vh">`;
  else if (kind === "video") prev = `<video src="${raw}" controls class="detail-img"></video>`;
  else if (kind === "audio") prev = `<audio src="${raw}" controls style="width:100%"></audio>`;
  else if (kind === "pdf") prev = `<iframe src="${raw}" class="report" style="height:55vh"></iframe>`;
  else if (kind === "sqlite") prev = `<div class="notice info">SQLite database · ${(d.tables || []).length} tables</div><div class="chips">${(d.tables || []).slice(0, 40).map(t => `<span class="chip">${esc(t)}</span>`).join("")}</div><button class="primary sm" style="margin-top:8px" onclick='S.sqlPending={ev:${JSON.stringify(src.ev)},node:${JSON.stringify(src.node)},label:${JSON.stringify(src.ev + ": " + src.name)}};go("sql")'>${icon("sql")} Open in SQL Databases</button>`;
  else if (d.text) prev = `<pre class="logbox" style="max-height:50vh">${esc(d.text.slice(0, 20000))}</pre>`;
  else prev = `<div class="small dim">No preview for this type. See Hex${tabs.find(t => t[0] === "doc") ? ", Document" : ""}${isReg ? ", Registry" : ""}.</div>`;
  const metaRows = { "Name": src.name, "Path": c.path || src.node, "Evidence": src.ev || c.ev, "Size": c.size != null ? `${human(c.size)} (${num(c.size)} bytes)` : d.size != null ? `${human(d.size)} (${num(d.size)} bytes)` : "",
    "Signature": c.type ? `${c.type}${c.by_sig ? " (content signature)" : " (extension only)"}` : d.kind || "", "Category": c.category, "MIME": c.mime || d.mime,
    "Extension mismatch": c.mismatch ? "YES — the extension does not match the content" : "", "Deleted": c.deleted ? "yes" : "", "Carved": c.carved ? "yes" : "", "Volume": c.volume,
    "Modified (UTC)": c.mtime_s, "Accessed (UTC)": c.atime_s, "Changed (UTC)": c.ctime_s, "Created (UTC)": c.crtime_s, "MD5": c.md5, "SHA-1": c.sha1, "SHA-256": c.sha256, "Note": c.note };
  const same = (c.same_hash || []).length ? `<h3 style="margin-top:12px">Same MD5 elsewhere (${c.same_hash.length})</h3>${c.same_hash.map(x => `<div class="evrow" onclick="openCatalogItem(${x.id})"><span class="mono green">${esc(x.ev)}</span><span class="ell small">${esc(x.path)}</span>${x.deleted ? '<span class="pill bad">deleted</span>' : ""}${x.carved ? '<span class="pill warn">carved</span>' : ""}</div>`).join("")}` : "";
  const body = {
    preview: prev,
    meta: `<div class="fields">${Object.entries(metaRows).filter(([k, v]) => v !== undefined && v !== null && v !== "").map(([k, v]) => `<div class="fk ${/UTC/.test(k) ? "cyan" : /mismatch|Deleted/.test(k) ? "red" : ""}">${esc(k)}</div><div class="fv ${/MD5|SHA/.test(k) ? "mono" : ""}">${esc(v)}</div>`).join("")}</div>${d.meta ? `<h3 style="margin-top:12px">Embedded metadata</h3>${metaTable(d.meta)}` : ""}${same}`,
    doc: d.parsed ? `<pre class="logbox" style="max-height:60vh">${esc(d.parsed)}</pre><button class="sm" onclick="fdCrush()">Open in Crush app ↗</button>` : `<p class="small dim">Open this file in the external Crush Forensics app for deep format decoding (plists incl. NSKeyedArchiver, JSON, XML, SEGB, protobuf, LevelDB, SQLite with deleted records …). The built-in Preview, Metadata, Registry and Hex tabs cover most files without it.</p><button class="primary sm" onclick="fdCrush()">Open in Crush app ↗</button>`,
    reg: `<div id="fdreg"></div>`, text: `<pre class="logbox" style="max-height:60vh">${esc(d.text || "")}</pre>`, hex: `<div id="fdhex"></div>`,
  };
  el.innerHTML = `<div class="row" style="flex-wrap:nowrap"><b class="ell" style="flex:1" title="${esc(src.name)}">${CAT_ICON[c.category] || ""} ${esc(src.name)}</b><button class="ghost sm" onclick="this.closest('.fdpane').classList.add('hidden')">✕</button></div>
    <div class="small dim mono wrap" style="margin:4px 0 8px">${esc(src.ev || "")} ${esc(c.path || src.node || src.rel || "")}</div>
    ${d.error ? `<div class="notice">${esc(d.error)}</div>` : ""}
    <div class="row" style="margin-bottom:8px;gap:6px">${c.deleted ? '<span class="pill bad">deleted</span>' : ""}${c.carved ? '<span class="pill warn">carved</span>' : ""}${c.mismatch ? '<span class="pill bad">ext mismatch</span>' : ""}<span class="spacer"></span>
      ${src.ev ? `<button class="sm primary" onclick="fdBookmark()" title="B">☆ Bookmark</button>` : ""}<button class="sm" onclick="fdCrush()">Open in Crush ↗</button>${kind === "video" || kind === "audio" ? `<button class="sm" onclick="fdVlc()">▶ Play in VLC</button>` : ""}<button class="sm" onclick="fdHxd()">Open in HxD</button>${src.ev ? `<button class="sm" onclick="fdExport()">Export</button><button class="sm ghost" onclick="openInTree(S.fd.src.ev, S.fd.src.node)" title="Show in File System">📁</button>` : ""}</div>
    <div class="tabs" style="margin-bottom:10px">${tabs.map(([k, l]) => `<button class="${S.fd.tab === k ? "on" : ""}" onclick="S.fd.tab='${k}';fileDetail(S.fd.el,S.fd.src)">${l}</button>`).join("")}</div>
    <div>${body[S.fd.tab]}</div>`;
  if (S.fd.tab === "hex") hexView($("#fdhex"), src);
  if (S.fd.tab === "reg") regView($("#fdreg"), src);
}
function fdBookmark() { const s = S.fd.src; tagDialog({ kind: "file", ev: s.ev, node: s.node, name: s.name, display: (s.cat?.path || s.node) + (s.cat?.deleted ? "  (deleted)" : "") + (s.cat?.carved ? "  (carved)" : "") }, `${s.ev}: ${s.cat?.path || s.node}`); }
function fdCrush() { const s = S.fd.src; guard(async () => { await api("/api/crush/open", s.ev ? { ev: s.ev, node: s.node, name: s.name } : { path: s.abs, name: s.name }); toast("Opening " + s.name + " in Crush…"); }); }
async function fdVlc() { const s = S.fd.src; await guard(async () => { await api("/api/vlc/open", s.ev ? { ev: s.ev, node: s.node, name: s.name } : { rel: s.rel }); toast("Opened in VLC"); }); }
async function fdHxd() { const s = S.fd.src; await guard(async () => { await api("/api/hxd/open", s.ev ? { ev: s.ev, node: s.node, name: s.name } : { rel: s.rel, name: s.name }); toast("Opened a read-only copy in HxD"); }); }
async function fdExport() { const s = S.fd.src; await guard(async () => { const r = await api("/api/fs/export", { ev: s.ev, node: s.node, name: s.name }); toast("Exported to the case exports folder (logged with hashes)"); api("/api/reveal", { path: r.path }); }); }

// ---------------------------------------------------------------- paged hex viewer
async function hexView(el, src, offset = 0) {
  const r = await api(`/api/hex?${srcQS(src)}&offset=${offset}&len=4096`);
  const b = r.hex.match(/../g) || [];
  let lines = "";
  for (let i = 0; i < b.length; i += 16) {
    const row = b.slice(i, i + 16);
    lines += `<span class="ho">${(r.offset + i).toString(16).padStart(10, "0")}</span>  ${row.join(" ").padEnd(47)}  ${row.map(h => { const n = parseInt(h, 16); return n >= 32 && n < 127 ? esc(String.fromCharCode(n)) : "."; }).join("")}\n`;
  }
  const pages = Math.max(1, Math.ceil(r.size / 4096)), page = Math.floor(r.offset / 4096) + 1;
  el.innerHTML = `<div class="row" style="margin-bottom:6px;gap:6px"><button class="sm" ${r.offset ? "" : "disabled"} onclick='hexView(this.closest("#fdhex,.hexhost"),${JSON.stringify(src)},0)'>⏮</button><button class="sm" ${r.offset ? "" : "disabled"} onclick='hexView(this.closest("#fdhex,.hexhost"),${JSON.stringify(src)},${Math.max(0, r.offset - 4096)})'>◀</button>
      <span class="mono small">page ${num(page)} / ${num(pages)} · ${num(r.size)} bytes</span><button class="sm" ${r.offset + 4096 < r.size ? "" : "disabled"} onclick='hexView(this.closest("#fdhex,.hexhost"),${JSON.stringify(src)},${r.offset + 4096})'>▶</button><button class="sm" onclick='hexView(this.closest("#fdhex,.hexhost"),${JSON.stringify(src)},${Math.max(0, (pages - 1) * 4096)})'>⏭</button></div>
    <div class="row" style="margin-bottom:6px;gap:6px;flex-wrap:nowrap"><input id="hxo" placeholder="Go to offset (dec or 0x…)" style="max-width:170px" onkeyup='if(event.key==="Enter"){const v=this.value.trim();const o=v.startsWith("0x")?parseInt(v,16):parseInt(v,10);if(!isNaN(o))hexView(this.closest("#fdhex,.hexhost"),${JSON.stringify(src)},Math.floor(o/16)*16)}'>
      <select id="hxm" style="width:auto"><option value="text">Text (UTF-8 + UTF-16)</option><option value="hex">Hex bytes</option></select><input id="hxq" placeholder="Find…" onkeyup='if(event.key==="Enter")hexFind(${JSON.stringify(src)},${r.offset + 1})'><button class="sm" onclick='hexFind(${JSON.stringify(src)},${r.offset + 1})'>Find next</button></div>
    <pre class="logbox hex" style="max-height:58vh">${lines}</pre>`;
  el.classList.add("hexhost");
}
async function hexFind(src, from) {
  const q = $("#hxq").value; if (!q) return;
  const r = await api(`/api/hex/find?${srcQS(src)}&q=${encodeURIComponent(q)}&mode=${$("#hxm").value}&from=${from}`);
  if (r.offset < 0) return toast("Not found after this point");
  const host = $("#hxq").closest(".hexhost"); const keepQ = q, keepM = $("#hxm").value;
  await hexView(host, src, Math.floor(r.offset / 16) * 16);
  $("#hxq").value = keepQ; $("#hxm").value = keepM;
  toast(`Found at offset ${r.offset} (0x${r.offset.toString(16)})`);
}

// ---------------------------------------------------------------- registry viewer
async function regView(el, src, key = "") {
  let r;
  try { r = await api(`/api/reg/key?${srcQS(src)}&key=${encodeURIComponent(key)}`); } catch (e) { el.innerHTML = `<div class="notice">${esc(e.message)}</div>`; return; }
  const crumbs = key ? key.split("\\") : [];
  el.innerHTML = `<div class="row" style="margin-bottom:6px"><input id="regq" placeholder="Search keys and values…" style="max-width:260px" onkeyup='if(event.key==="Enter")regSearch(${JSON.stringify(src)})'><span class="small dim">Key last written ${esc(r.ts)} UTC</span></div>
    <div class="crumbs small"><a href="javascript:void(0)" onclick='regView(this.closest("#fdreg,.reghost"),${JSON.stringify(src)},"")'>${esc(r.root || "ROOT")}</a>${crumbs.map((c, i) => ` \\ <a href="javascript:void(0)" onclick='regView(this.closest("#fdreg,.reghost"),${JSON.stringify(src)},${JSON.stringify(crumbs.slice(0, i + 1).join("\\"))})'>${esc(c)}</a>`).join("")}</div>
    <div class="regx"><div class="reglist">${r.subkeys.map(k => `<div class="evrow" onclick='regView(this.closest("#fdreg,.reghost"),${JSON.stringify(src)},${JSON.stringify(k.path)})'>📁 <span class="ell" style="flex:1">${esc(k.name)}</span><span class="small dim mono">${esc(k.ts.slice(0, 10))}</span></div>`).join("") || '<div class="small dim">No subkeys</div>'}</div>
    <div><table class="t"><tr><th>Name</th><th>Type</th><th>Data</th></tr>${r.values.map(v => `<tr><td>${esc(v.name)}</td><td class="small dim">${esc(v.type)}</td><td class="mono small" style="white-space:pre-wrap;word-break:break-all">${esc(v.data.slice(0, 1500))}${v.extra ? `<div class="cyan">${esc(v.extra)}</div>` : ""}</td></tr>`).join("") || '<tr><td colspan="3" class="small dim">No values</td></tr>'}</table></div></div>`;
  el.classList.add("reghost");
}
async function regSearch(src) {
  const q = $("#regq").value.trim(); if (!q) return;
  const r = await api(`/api/reg/search?${srcQS(src)}&q=${encodeURIComponent(q)}`);
  modal(`<div class="row"><h2 style="margin:0">“${esc(q)}” — ${r.results.length} hit(s)</h2><span class="spacer"></span><button class="ghost" onclick="closeModal()">✕</button></div>
    <div style="max-height:60vh;overflow:auto">${r.results.map(x => `<div class="evrow" onclick='closeModal();regView($(".reghost"),${JSON.stringify(src)},${JSON.stringify(x.path)})'><span class="pill">${x.match}</span><div style="min-width:0"><div class="ell small mono">${esc(x.path || "ROOT")}</div><div class="small">${esc(x.name)}${x.data ? " = " + esc(x.data) : ""}</div></div></div>`).join("")}</div>`);
}

// ================================================================ Data Options (Process Evidence)
VIEWS.process = async () => {
  if (!needCase()) return;
  const d = await api("/api/process/options");
  S.proc = S.proc || { opts: Object.keys(d.last).length ? d.last : { ...d.presets.suggested }, ev: new Set(d.evidence.filter(e => !e.processed).map(e => e.id)), checks: new Set() };
  const P = S.proc;
  const groups = {}; d.options.forEach(o => (groups[o.group] = groups[o.group] || []).push(o));
  $("#view").innerHTML = `<div class="row"><h1>Data Options <span class="tag">// PROCESS EVIDENCE</span></h1></div>
    <p class="lead">Choose what runs on the selected data sources. Each source is read once; File Types, Deleted & Carved, Media Analysis, Refined Results, Keyword Search and the report all use the results.</p>
    <div class="grid" style="grid-template-columns:minmax(0,1fr) minmax(320px,420px);gap:16px;align-items:start">
    <div><div class="card"><h3>Data sources</h3>${d.evidence.length ? d.evidence.map(e => `<label class="chk evsel"><input type="checkbox" ${P.ev.has(e.id) ? "checked" : ""} onchange="this.checked?S.proc.ev.add('${e.id}'):S.proc.ev.delete('${e.id}')"><span class="mono green">${e.id}</span> ${esc(e.name)} <span class="small dim">${esc(e.label)}</span><span class="spacer"></span>${e.processed ? `<span class="pill ok">processed ${esc(e.processed.ts.slice(0, 16).replace("T", " "))} · ${num(e.processed.files)} files</span>` : '<span class="pill warn">waiting</span>'}</label>`).join("") : '<div class="small dim">Add evidence on Data Sources first.</div>'}</div>
      <div class="card" style="margin-top:12px"><div class="row"><h3 style="margin:0">What to run</h3><span class="spacer"></span>${[["everything", "Everything"], ["suggested", "Suggested"], ["quick", "Quick triage"]].map(([k, l]) => `<button class="sm" onclick='S.proc.opts={...S.proc.opts,...${JSON.stringify(d.presets[k])}};route()'>${l}</button>`).join("")}</div>
      ${Object.entries(groups).map(([g, os]) => `<div class="sec">${esc(g)}</div>${os.map(o => (o.key === "catalog" || o.key === "hash") ? `<label class="chk"><input type="checkbox" checked disabled> ${esc(o.label)}</label>` : `<label class="chk ${o.available ? "" : "dim"}"><input type="checkbox" ${P.opts[o.key] && o.available ? "checked" : ""} ${o.available ? "" : "disabled"} onchange="S.proc.opts['${o.key}']=this.checked"> ${esc(o.label)}${o.available ? "" : ` <span class="small amber">(${o.needs === "ai" ? "install the AI models" : o.needs === "gleapp" ? "install GLEAPP" : o.needs === "image" ? "no disk image in the case" : "install The Sleuth Kit"})</span>`}</label>`).join("")}`).join("")}
      <div class="row" style="margin-top:8px"><label class="small dim" style="margin:0">Carve scope</label><select id="cscope" style="width:auto" onchange="S.proc.opts.carve_scope=this.value"><option value="all" ${P.opts.carve_scope !== "free" ? "selected" : ""}>All unallocated space</option><option value="free" ${P.opts.carve_scope === "free" ? "selected" : ""}>Free space in file systems only</option></select></div></div></div>
    <div><div class="card"><h3>Scan Photos — checks</h3>${d.checks.map(c => `<label class="chk"><input type="checkbox" ${P.checks.has(c.key) ? "checked" : ""} onchange="this.checked?S.proc.checks.add('${c.key}'):S.proc.checks.delete('${c.key}')"> ${esc(c.label)}</label>`).join("")}
      <label>Video frames sampled</label><input id="pframes" type="number" value="${P.frames || 5}" onchange="S.proc.frames=+this.value">
      <label>OCR</label><select id="pocr" onchange="S.proc.ocr_scope=this.value"><option value="all">All pictures + every PDF</option><option value="textlike" ${P.ocr_scope === "textlike" ? "selected" : ""}>Only pictures Scan Photos calls screenshots / documents / IDs / maps / cash, + PDFs</option></select>
      <label>Local AI check: minimum score</label><input id="pmin" type="number" value="${P.min_score || 50}" onchange="S.proc.min_score=+this.value"></div>
      <div class="row" style="margin-top:14px"><span class="spacer"></span><button class="primary" onclick="procRun()">Process Evidence</button></div></div></div>`;
};
function procMediaOpts() {
  const P = S.proc;
  return { checks: [...P.checks], frames: +$("#pframes").value || 5, ocr_scope: $("#pocr").value, min_score: +$("#pmin").value || 50 };
}
async function procRun() {
  const P = S.proc;
  if (!P.ev.size) return toast("Tick at least one data source", true);
  await guard(async () => {
    const r = await api("/api/process", { evidence: [...P.ev], options: { ...P.opts, carve_scope: $("#cscope").value }, media: procMediaOpts() });
    r.errors.forEach(e => toast(e, true));
    toast(`${r.jobs.length} job(s) started`); go("jobs");
  });
}

// ================================================================ File Types / Deleted & Carved (shared table + gallery)
function ftState(key) { return S[key] || (S[key] = { f: {}, sort: "", desc: false, offset: 0, view: "list", size: "M", sel: -1 }); }
VIEWS.types = async () => {
  if (!needCase()) return;
  const T = ftState("ft");
  const sm = await api("/api/catalog/summary" + (T.f.ev ? "?ev=" + T.f.ev : ""));
  await refreshEvidence();
  if (!sm.built) { $("#view").innerHTML = `<h1>File Types</h1><div class="notice">No file catalog yet. Go to <a href="#process">Data Options</a> and press Process Evidence (the "File system listing, file types by signature" step).</div>`; return; }
  if (!T.f.category && sm.categories.length) T.f.category = sm.categories[0].category;
  $("#view").innerHTML = `<div class="row"><h1>File Types <span class="tag">// BY CONTENT SIGNATURE</span></h1><span class="spacer"></span>${evFilterSel("ft")}</div>
    <p class="lead small">${num(sm.total)} files · ${human(sm.size)} · ${num(sm.mismatch)} extension mismatch${sm.mismatch === 1 ? "" : "es"} · ${num(sm.deleted)} deleted · ${num(sm.carved)} carved · ${num(sm.hashed)} hashed</p>
    <div class="ftx"><div class="card tree" style="padding:8px">${sm.categories.map(c => `<div class="ti ${T.f.category === c.category && !T.f.type ? "on" : ""}" onclick='S.ft.f={ev:S.ft.f.ev,category:${JSON.stringify(c.category)}};S.ft.offset=0;route()'><span>${CAT_ICON[c.category] || ""}</span><span class="ell" style="flex:1">${esc(c.category)}</span><span class="count">${num(c.count)}</span></div>
      ${T.f.category === c.category ? c.types.slice(0, 40).map(t => `<div class="ti sub ${T.f.type === t.type ? "on" : ""}" onclick='S.ft.f={ev:S.ft.f.ev,category:${JSON.stringify(c.category)},type:${JSON.stringify(t.type)}};S.ft.offset=0;route()'><span class="ell" style="flex:1">${esc(t.type)}</span><span class="count">${num(t.count)}</span></div>`).join("") : ""}`).join("")}
      <div class="ti ${T.f.mismatch === "yes" && !T.f.category ? "on" : ""}" style="margin-top:8px" onclick='S.ft.f={ev:S.ft.f.ev,mismatch:"yes"};S.ft.offset=0;route()'><span>⚠</span><span style="flex:1">Extension mismatches</span><span class="count">${num(sm.mismatch)}</span></div></div>
    <div style="min-width:0" id="ftmain"></div><div class="card detail fdpane hidden" id="ftdetail"></div></div>`;
  ftLoad("ft", "#ftmain", "#ftdetail");
};
function evFilterSel(key) { const T = ftState(key); return `<select style="width:auto;max-width:300px" onchange="S.${key}.f.ev=this.value;S.${key}.offset=0;route()"><option value="">All data sources</option>${S.evidence.map(e => `<option value="${e.id}" ${T.f.ev === e.id ? "selected" : ""}>${e.id} ${esc(e.name)}</option>`).join("")}</select>`; }
const FT_COLS = [["name", "Name", "text"], ["path", "Path", "text"], ["type", "Type", "type_text"], ["size", "Size", "size"], ["mtime", "Modified (UTC)", "mtime"], ["crtime", "Created (UTC)", "crtime"], ["deleted", "Deleted", "yn"], ["ev", "Source", ""]];
async function ftLoad(key, mainSel, detSel) {
  const T = ftState(key);
  const r = await api("/api/catalog/rows", { filters: T.f, sort: T.sort, desc: T.desc, offset: T.offset, limit: T.view === "gallery" ? 300 : 200 });
  T.rows = r.rows; T.total = r.total; T.det = detSel; T.main = mainSel;
  const media = ["Pictures", "Videos"].includes(T.f.category) || key === "dc";
  const pager = `<span class="mono dim small" style="white-space:nowrap">${r.total ? T.offset + 1 : 0}–${Math.min(T.offset + r.rows.length, r.total)} of ${num(r.total)}</span><button class="sm" ${T.offset ? "" : "disabled"} onclick="S.${key}.offset=Math.max(0,S.${key}.offset-${T.view === "gallery" ? 300 : 200});ftLoad('${key}','${mainSel}','${detSel}')">◀</button><button class="sm" ${T.offset + r.rows.length < r.total ? "" : "disabled"} onclick="S.${key}.offset+=${T.view === "gallery" ? 300 : 200};ftLoad('${key}','${mainSel}','${detSel}')">▶</button>`;
  const head = `<div class="row" style="margin-bottom:8px;flex-wrap:nowrap">${media ? `<div class="tabs" style="margin:0">${["list", "gallery"].map(v => `<button class="${T.view === v ? "on" : ""}" onclick="S.${key}.view='${v}';S.${key}.offset=0;ftLoad('${key}','${mainSel}','${detSel}')">${v === "list" ? "List" : "Gallery"}</button>`).join("")}</div>${T.view === "gallery" ? ["S", "M", "L"].map(z => `<button class="sm ${T.size === z ? "primary" : ""}" onclick="S.${key}.size='${z}';ftLoad('${key}','${mainSel}','${detSel}')">${z}</button>`).join("") : ""}` : ""}<input placeholder="Filter all columns…" value="${esc(T.f.q || "")}" style="max-width:260px;min-width:170px" onkeyup="if(event.key==='Enter'){S.${key}.f.q=this.value;S.${key}.offset=0;ftLoad('${key}','${mainSel}','${detSel}')}"><span class="spacer"></span>${pager}</div>`;
  if (T.view === "gallery" && media) {
    $(mainSel).innerHTML = head + `<div class="fgal fgal-${T.size}" tabindex="0" id="${key}gal">${r.rows.map((x, i) => `<div class="ftile ${T.sel === i ? "sel" : ""}" data-i="${i}" onclick="ftPick('${key}',${i})">${x.category === "Pictures" ? `<img loading="lazy" src="/api/catalog/thumb?id=${x.id}" onerror="this.replaceWith(Object.assign(document.createElement('div'),{className:'nothumb',textContent:'🖼'}))">` : `<div class="nothumb">${CAT_ICON[x.category] || "📄"}</div>`}<div class="cap ell" title="${esc(x.path)}">${x.deleted ? "🗑 " : ""}${x.carved ? "⛏ " : ""}${esc(x.name)}</div><div class="cap2 ell" title="${esc(x.path)}">${esc((x.path || "").replace(/\/[^/]*$/, "/") || "/")}</div></div>`).join("")}</div>${r.rows.length ? "" : '<div class="empty">Nothing here.</div>'}<div class="small dim" style="margin-top:6px">Arrow keys move · B bookmarks the selected item · Enter opens it</div>`;
    $("#" + key + "gal").onkeydown = e => ftKey(key, e);
  } else {
    const sortTh = (c, l) => `<th class="click" onclick="ftSort('${key}','${c}')">${l}${T.sort === c ? (T.desc ? " ▼" : " ▲") : ""}</th>`;
    const filt = (c, kind) => kind === "" ? "<td></td>" : kind === "yn" ? `<td><select class="sm" onchange="S.${key}.f.${c}=this.value;S.${key}.offset=0;ftLoad('${key}','${mainSel}','${detSel}')"><option value="">—</option><option ${T.f[c] === "yes" ? "selected" : ""}>yes</option><option ${T.f[c] === "no" ? "selected" : ""}>no</option></select></td>`
      : `<td><input class="fcell" placeholder="${kind === "size" ? "> 1 MB" : /time/.test(kind) ? "2024-05" : "contains"}" value="${esc(T.f[kind === "text" ? c : kind] || "")}" onkeyup="if(event.key==='Enter'){S.${key}.f['${kind === "text" ? c : kind}']=this.value;S.${key}.offset=0;ftLoad('${key}','${mainSel}','${detSel}')}"></td>`;
    $(mainSel).innerHTML = head + `<div class="tbl-wrap" style="max-height:calc(100vh - 300px)"><table class="t" id="${key}tbl"><tr>${FT_COLS.map(([c, l]) => sortTh(c, l)).join("")}</tr><tr class="frow">${FT_COLS.map(([c, , k]) => filt(c, k)).join("")}</tr>
      ${r.rows.map((x, i) => `<tr class="click ${x.deleted ? "del" : ""} ${T.sel === i ? "sel" : ""}" onclick="ftPick('${key}',${i})"><td>${CAT_ICON[x.category] || ""} ${esc(x.name)}${x.mismatch ? ' <span class="pill bad" title="Extension does not match the content">mismatch</span>' : ""}${x.carved ? ' <span class="pill warn">carved</span>' : ""}</td><td class="pathcell" title="${esc(x.path)}">${esc(x.path)}</td><td class="small">${esc(x.type)}</td><td class="mono small">${human(x.size)}</td><td class="mono small">${esc(x.mtime_s)}</td><td class="mono small">${esc(x.crtime_s)}</td><td>${x.deleted ? '<span class="pill bad">yes</span>' : ""}</td><td class="mono small">${esc(x.ev)}</td></tr>`).join("")}</table>${r.rows.length ? "" : '<div class="empty">No files match.</div>'}</div>
      <div class="small dim" style="margin-top:6px">Filters apply to the whole case. Size: <span class="mono">&gt; 1 MB</span>, <span class="mono">1MB-5MB</span> · Date: <span class="mono">2024-05</span>, <span class="mono">&gt; 2023</span>, <span class="mono">2024-01..2024-03</span> · Click a header to sort, again to reverse, a third time to clear.</div>`;
    $("#" + key + "tbl").setAttribute("tabindex", "0"); $("#" + key + "tbl").onkeydown = e => ftKey(key, e);
  }
}
function ftSort(key, c) { const T = S[key]; if (T.sort !== c) { T.sort = c; T.desc = false; } else if (!T.desc) T.desc = true; else { T.sort = ""; T.desc = false; } ftLoad(key, T.main, T.det); }
async function ftPick(key, i) {
  const T = S[key]; T.sel = i;
  document.querySelectorAll(`${T.main} .sel`).forEach(x => x.classList.remove("sel"));
  const row = document.querySelector(`${T.main} [data-i="${i}"]`) || document.querySelectorAll(`#${key}tbl tr.click`)[i]; row?.classList.add("sel"); row?.scrollIntoView({ block: "nearest" });
  const x = T.rows[i]; if (!x) return;
  const det = $(T.det); det.classList.remove("hidden");
  const full = await api(`/api/catalog/item?id=${x.id}`);
  fileDetail(det, { ev: x.ev, node: x.node, name: x.name, cat: full });
}
function ftKey(key, e) {
  const T = S[key]; if (!T.rows?.length) return;
  const cols = T.view === "gallery" ? Math.max(1, Math.floor(($("#" + key + "gal")?.clientWidth || 600) / ({ S: 110, M: 170, L: 250 }[T.size] + 8))) : 1;
  let i = T.sel < 0 ? 0 : T.sel;
  if (e.key === "ArrowRight" || (e.key === "ArrowDown" && T.view !== "gallery")) i = Math.min(T.rows.length - 1, i + (e.key === "ArrowDown" ? 1 : 1));
  else if (e.key === "ArrowLeft" || (e.key === "ArrowUp" && T.view !== "gallery")) i = Math.max(0, i - 1);
  else if (e.key === "ArrowDown") i = Math.min(T.rows.length - 1, i + cols);
  else if (e.key === "ArrowUp") i = Math.max(0, i - cols);
  else if (e.key.toLowerCase() === "b") { e.preventDefault(); const x = T.rows[T.sel]; if (x) tagDialog({ kind: "file", ev: x.ev, node: x.node, name: x.name, display: x.path + (x.deleted ? "  (deleted)" : "") + (x.carved ? "  (carved)" : "") }, `${x.ev}: ${x.path}`); return; }
  else if (e.key === "Enter") { ftPick(key, i); return; }
  else return;
  e.preventDefault(); ftPick(key, i);
}
async function openCatalogItem(id) {
  const it = await api(`/api/catalog/item?id=${id}`);
  S.ft = { f: { category: it.category, q: it.name }, sort: "", desc: false, offset: 0, view: "list", size: "M", sel: 0 };
  if (location.hash !== "#types") go("types"); else await route();
  setTimeout(() => ftPick("ft", Math.max(0, (S.ft.rows || []).findIndex(r => r.id === id))), 700);
}

VIEWS.deleted = async () => {
  if (!needCase()) return;
  const T = ftState("dc");
  T.tab = T.tab || "deleted";
  await refreshEvidence();
  const sm = await api("/api/catalog/summary" + (T.f.ev ? "?ev=" + T.f.ev : ""));
  T.f = { ev: T.f.ev, q: T.f.q, size: T.f.size, mtime: T.f.mtime, name: T.f.name, path: T.f.path, type_text: T.f.type_text, [T.tab]: "yes" };
  $("#view").innerHTML = `<div class="row"><h1>Deleted & Carved</h1><span class="spacer"></span>${evFilterSel("dc")}<button class="primary" onclick="carveDlg()">Carve…</button></div>
    <div class="tabs">${[["deleted", `Deleted (${num(sm.deleted || 0)})`], ["carved", `Carved (${num(sm.carved || 0)})`]].map(([k, l]) => `<button class="${T.tab === k ? "on" : ""}" onclick="S.dc.tab='${k}';S.dc.offset=0;route()">${l}</button>`).join("")}</div>
    <p class="small dim">${T.tab === "deleted" ? "Files whose MFT records (NTFS) or directory entries (FAT/exFAT/ext/HFS+/APFS) are marked deleted, from every disk image in the case." : "Files recovered from unallocated space: JPEG, PNG, GIF, PDF and ZIP / Office. Each carving run becomes a “(carved)” data source and is hashed and typed like any other file."}</p>
    <div class="ftx" style="grid-template-columns:minmax(0,1fr) auto"><div style="min-width:0" id="dcmain"></div><div class="card detail fdpane hidden" id="dcdetail"></div></div>`;
  ftLoad("dc", "#dcmain", "#dcdetail");
};
function carveDlg() {
  const imgs = S.evidence.filter(e => e.kind === "image");
  if (!imgs.length) return toast("Carving works on disk images (E01 / raw / VHD). Add one on Data Sources.", true);
  modal(`<h2>Carve unallocated space</h2><p class="small dim">Recovers files by their structure (JPEG segments, PNG chunks, GIF blocks, ZIP central directory, PDF %%EOF) and test-decodes pictures, so broken fragments are dropped.</p>
    <label>Disk image</label><select id="cvev">${imgs.map(e => `<option value="${e.id}">${e.id} ${esc(e.name)}</option>`).join("")}</select>
    <label>Scope</label><select id="cvscope"><option value="all">All unallocated space (free space in file systems + outside partitions)</option><option value="free">Free space in file systems only</option></select>
    <label>File types</label><div class="chips" id="cvt">${[["jpg", "JPEG"], ["png", "PNG"], ["gif", "GIF"], ["pdf", "PDF"], ["zip", "ZIP / Office"]].map(([k, l]) => `<span class="chip on" data-k="${k}" onclick="this.classList.toggle('on')">${l}</span>`).join("")}</div>
    <div class="row" style="margin-top:14px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" onclick="carveGo()">Carve</button></div>`);
}
async function carveGo() { await guard(async () => { const r = await api("/api/carve", { ev: $("#cvev").value, scope: $("#cvscope").value, types: [...document.querySelectorAll("#cvt .chip.on")].map(c => c.dataset.k) }); closeModal(); toast(`Carving started (job #${r.job})`); go("jobs"); }); }

// ================================================================ Media Analysis (VESTIGEX layout)
VIEWS.mediaan = async () => {
  if (!needCase()) return;
  const st = await api("/api/media/status");
  const M = S.ma || (S.ma = { cat: "all", min: 50, view: "list", blur: true, ai: "hide_rejected", offset: 0, f: {}, q: "", sort: "time", desc: true });
  $("#view").innerHTML = `<div class="small dim" style="letter-spacing:.12em;font:600 11px var(--mono)">ANALYSIS</div><h1 style="margin-top:2px">Media Analysis</h1>
    <div class="maact"><button class="primary" id="maScanBtn" data-ai="${st.ai ? 1 : 0}" onclick="maScanSelected()" disabled title="Scan the ticked categories from the FULL image / extraction (E01, disk image, iOS/Android full file system) — media is pulled from the File Types catalog. Thorough; slower on an E01 because it extracts from the image.">🗄 Scan media — full image (E01/disk/FFS)</button><button class="sm ghost" onclick="maFolderScan()" title="Fast shortcut for mobile: scan media iLEAPP/ALEAPP already extracted to disk — no image extraction, keeps original device paths">⚡ Scan media — iLEAPP/ALEAPP extracted (fast)</button><button class="sm" onclick="maScanDocuments()" title="Read text from recovered PDFs, Word, Excel, PowerPoint, CSV and text files (File Types catalog)">📄 Scan documents</button><span class="dim" id="maSelInfo"></span><span id="maLive" class="small"></span><span class="spacer"></span><button class="sm ghost" onclick="maScanOptions()" title="Video frames, OCR scope, local AI second check">Scan options…</button></div>
    <div class="row small dim" style="margin:-6px 0 8px">Tick the categories below first, then choose a source: &nbsp;<b style="color:var(--fg)">🗄 Full image (E01/disk/FFS)</b> — thorough, extracts from the image (use this for E01 / computer images). &nbsp;<b style="color:var(--fg)">⚡ iLEAPP/ALEAPP extracted</b> — fast mobile shortcut. &nbsp;<b style="color:var(--fg)">📄 Scan documents</b> — PDF/Word/Excel/CSV/text from the catalog, with original device paths.</div>
    ${st.ai ? "" : `<div class="notice">Scanning needs the AI models: <a href="#tools">Tools → AI models</a>.</div>`}
    <div class="row small dim" style="margin:-4px 0 10px">Refined media: ${num(st.set.pictures || 0)} pictures, ${num(st.set.videos || 0)} videos${st.set.audio ? `, ${num(st.set.audio)} audio` : ""} from every data source (${num(st.set.deleted || 0)} deleted, ${num(st.set.carved || 0)} carved)<span class="spacer"></span>
      <button class="sm ghost" onclick="aiCheckDlg()" ${st.scan ? "" : "disabled"}>Check with local AI…</button><button class="sm ghost" onclick="go('gleapp')">Open in GLEAPP</button></div>
    ${!st.set.files ? `<div class="notice info">No media yet — process the evidence on <a href="#process">Data Options</a>; the media list fills in when parsing finishes.</div>` : ""}
    <div class="mx2"><div class="card macats"><div class="row small dim" style="padding:2px 6px 6px;gap:6px">☑ = scan for it<span class="spacer"></span><a href="javascript:maSelAll(true)">All</a><a href="javascript:maSelAll(false)">None</a></div><div id="macats"></div></div>
      <div style="min-width:0"><input id="maq" placeholder="Filter records (path, camera, text, model…)" value="${esc(M.q)}" onkeyup="if(event.key==='Enter'){S.ma.q=this.value;S.ma.offset=0;maLoad()}">
        <div class="row" id="matools" style="margin:8px 0;gap:10px;flex-wrap:wrap"></div>
        <div id="malist"><div class="scan"></div></div>
        <div class="card" id="madetail" style="margin-top:10px;min-height:160px"><div class="empty small">Select a record to see all of its fields.</div></div></div></div>`;
  maLoad();
};
// what the user ticks in the list is what "Scan selected" runs: Scan Photos checks, OCR and/or speech-to-text.
// Every media category is scannable except the "All" view and the metadata-only "Photo EXIF".
const MA_NOT_SCANNABLE = new Set(["all", "exif"]);
function maScannable(k) { return !MA_NOT_SCANNABLE.has(k); }
function maSel() { if (!S.maSel) { try { S.maSel = new Set(JSON.parse(localStorage.getItem("maSel") || "[]")); } catch (e) { S.maSel = new Set(); } } return S.maSel; }
function maSave() { try { localStorage.setItem("maSel", JSON.stringify([...maSel()])); } catch (e) {} }
function maToggle(k, on) { on ? maSel().add(k) : maSel().delete(k); maSave(); maSelInfo(); }
function maSelAll(on) { const s = maSel(); document.querySelectorAll("#macats .masel").forEach(c => { on ? s.add(c.dataset.k) : s.delete(c.dataset.k); c.checked = on; }); maSave(); maSelInfo(); }
function maSelInfo() {
  const sel = [...maSel()], lab = Object.fromEntries(S.maCats || []), b = $("#maScanBtn"), i = $("#maSelInfo");
  if (b) { b.textContent = sel.length ? `🗄 Scan media — full image (${sel.length})` : "🗄 Scan media — full image (E01/disk/FFS)"; b.disabled = !sel.length || b.dataset.ai === "0"; }
  if (i) i.textContent = sel.length ? "Will scan for: " + sel.map(k => lab[k] || k).join(", ") : "Tick the categories in the list below, then choose a source (🗄 full image / ⚡ iLEAPP-ALEAPP).";
}
function maOpts() { if (!S.maOpt) { try { S.maOpt = JSON.parse(localStorage.getItem("maOpt") || "{}"); } catch (e) { S.maOpt = {}; } } return Object.assign({ frames: 5, ocr_scope: "all", aicheck: false }, S.maOpt); }
function maScanOptions() {
  const o = maOpts();
  modal(`<h2>Scan options</h2><p class="small dim">Used by Scan selected. Pictures and videos come from the refined media set (all data sources, deleted and carved included). Files scanned before are not decoded again; checks you add later are scored for them from what was already computed.</p>
    <label>Video frames per video</label><input id="moF" type="number" min="1" max="30" value="${o.frames}">
    <label>Text in images (OCR) — which files</label><select id="moO"><option value="all">All pictures + every PDF</option><option value="textlike" ${o.ocr_scope === "textlike" ? "selected" : ""}>Only pictures Scan Photos calls screenshots / documents / IDs / maps / cash, + PDFs</option></select>
    <label class="chk"><input type="checkbox" id="moA" ${o.aicheck ? "checked" : ""}> Then check the picture hits with the local AI model (Ollama — Settings → Local AI)</label>
    <div class="row" style="margin-top:14px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" onclick="maSaveOptions()">Save</button></div>`);
}
function maSaveOptions() { S.maOpt = { frames: +$("#moF").value || 5, ocr_scope: $("#moO").value, aicheck: $("#moA").checked }; try { localStorage.setItem("maOpt", JSON.stringify(S.maOpt)); } catch (e) {} closeModal(); toast("Scan options saved"); }
async function maScanSelected() {
  const sel = [...maSel()];
  if (!sel.length) return toast("Tick at least one item in the list first.", true);
  const o = maOpts(), checks = sel.filter(k => k !== "ocr" && k !== "speech");
  const options = { scan: checks.length > 0, ocr: sel.includes("ocr"), speech: sel.includes("speech"), aicheck: checks.length > 0 && o.aicheck };
  const media = { checks, frames: o.frames, ocr_scope: o.ocr_scope, min_score: S.ma?.min || 50 };
  await guard(async () => { const r = await api("/api/media/run", { options, media }); toast(`Scan started (job #${r.job}): ${sel.length} item(s)`); go("jobs"); });
}
// Fast source: media iLEAPP/ALEAPP already extracted to disk. Builds the set in seconds (hard-links, no image
// extraction), keeps each file's ORIGINAL device recovery path from the parser's LAVA database, skips system media,
// then runs whatever is ticked in the list (Scan Photos checks / OCR / speech).
async function maFolderScan() {
  let fs = [];
  try { fs = (await api("/api/media/extracted-folders")).folders || []; } catch (e) {}
  if (!fs.length) return toast("No extracted-media folders found yet. Process the evidence with iLEAPP or ALEAPP first — their media folder is the fast scan source.", true);
  const sel = [...maSel()];
  const rows = fs.map((f, i) => `<label class="chk"><input type="radio" name="mfsrc" value="${esc(f.path)}" ${i === 0 ? "checked" : ""}> <b>${esc(f.label)}</b> &nbsp;<span class="pill ok">${num(f.count)} media</span><br><span class="small dim mono">${esc(f.path)}</span></label>`).join("");
  modal(`<h2>⚡ Scan extracted media (iLEAPP/ALEAPP)</h2>
    <p class="small dim">Builds the media set from media a parser already pulled out to disk — fast, no per-file image extraction. Every file keeps its <b>original device recovery path</b> (from the parser's LAVA database), and system/OS media is skipped. It then runs whatever you've ticked in the list below.</p>
    ${rows}
    <p class="small ${sel.length ? "dim" : "amber"}" style="margin-top:10px">${sel.length ? "Will run: " + sel.join(", ") : "Nothing ticked in the list — this will just build the media set (then you can tick checks and press Scan selected)."}</p>
    <div class="row" style="margin-top:14px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" onclick="maFolderScanGo()">Scan this folder</button></div>`);
}
// Documents action: PDFs (OCR) + Word/Excel/PowerPoint/CSV/text/RTF (stdlib) read from the file catalog
// (AIO's File Types index), each with its original device path. Independent of the media set and the ticked checks.
async function maScanDocuments() {
  modal(`<h2>📄 Scan documents</h2>
    <p class="small dim">Reads text from documents recovered in the extraction — <b>PDF, Word (.docx), Excel (.xlsx), PowerPoint (.pptx), CSV/TSV, plain text and RTF</b> — straight from the file catalog (File Types). Each result keeps its <b>original device path</b>; the OS's own files are skipped. PDFs use the AI OCR engine for scanned pages; Office/text files need no AI. Results appear under <b>Text &amp; Speech → Documents</b> and in Keyword Search.</p>
    <div class="row" style="margin-top:14px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" onclick="maScanDocumentsGo()">Scan documents</button></div>`);
}
async function maScanDocumentsGo() {
  await guard(async () => {
    const r = await api("/api/media/run", { options: { documents: true }, media: {} });
    closeModal(); toast(`Document scan started (job #${r.job})`); go("jobs");
  });
}
async function maFolderScanGo() {
  const path = document.querySelector("input[name=mfsrc]:checked")?.value;
  if (!path) return toast("Pick a folder first.", true);
  const sel = [...maSel()], o = maOpts(), checks = sel.filter(k => k !== "ocr" && k !== "speech");
  const options = { scan: checks.length > 0, ocr: sel.includes("ocr"), speech: sel.includes("speech"), aicheck: checks.length > 0 && o.aicheck };
  const media = { checks, frames: o.frames, ocr_scope: o.ocr_scope, min_score: S.ma?.min || 50, media_folders: [path] };
  await guard(async () => { const r = await api("/api/media/run", { options, media }); closeModal(); toast(`Fast scan started (job #${r.job})`); go("jobs"); });
}
// categories that produce a 0–100 score (the CLIP checks) show the minimum-score slider; these do not
const MA_UNSCORED = new Set(["exif", "speech", "ocr", "duplicates"]);
// While a media scan / OCR / speech / CLIP job is running, refresh this view every few seconds so matches
// appear as they're found (the scan writes results batch-by-batch), with a live status badge.
async function maLiveRefresh() {
  clearTimeout(S._maTimer);
  const el = $("#maLive");
  if (!el || S.view !== "mediaan") return;
  let jobs = [];
  try { jobs = (await api("/api/jobs")).jobs || []; } catch (e) { return; }
  const run = jobs.find(j => (j.module === "media" || j.module === "clip") && (j.status === "running" || j.status === "queued"));
  if (run) {
    el.innerHTML = `<span class="pill green">● scanning — results appear here as they're found (job #${run.id}, ${esc(run.status)})</span>`;
    S._maTimer = setTimeout(() => { if (S.view === "mediaan") maLoad(); }, 5000);
  } else {
    el.textContent = "";
  }
}
async function maLoad() {
  const M = S.ma;
  const r = await api("/api/media/records", { cat: M.cat, min: M.min, ai: M.ai, q: M.q, filters: M.f, sort: M.sort, desc: M.desc, offset: M.offset, limit: M.view === "gallery" ? 300 : 200 });
  maLiveRefresh();
  M.rows = r.rows;
  S.maCats = r.cats;
  S.maCounts = r.counts;
  const sel = maSel();
  $("#macats").innerHTML = r.cats.map(([k, l]) => { const n = r.counts[k]; const can = maScannable(k);
    return `<div class="ti ${M.cat === k ? "on" : ""} ${n === null || n === undefined ? "dim" : ""}" onclick="S.ma.cat='${k}';S.ma.offset=0;maLoad()">${can ? `<input type="checkbox" class="masel" data-k="${k}" ${sel.has(k) ? "checked" : ""} onclick="event.stopPropagation()" onchange="maToggle('${k}',this.checked)" title="Include in the next scan">` : `<span class="masel-sp"></span>`}<span class="ell" style="flex:1">${esc(l)}</span><span class="count">${n === null || n === undefined ? "—" : num(n)}</span></div>`; }).join("");
  maSelInfo();
  const scored = !MA_UNSCORED.has(M.cat);
  $("#matools").innerHTML = `${scored ? `<label class="small dim" style="margin:0">Minimum score</label><input type="range" min="0" max="100" step="5" value="${M.min}" style="width:140px" oninput="this.nextElementSibling.textContent=this.value" onchange="S.ma.min=+this.value;S.ma.offset=0;maLoad()"><span class="mono">${M.min}</span>
      <select style="width:auto" onchange="S.ma.ai=this.value;S.ma.offset=0;maLoad()">${[["hide_rejected", "AI check: hide rejected"], ["all", "AI check: show all"], ["confirmed", "AI ✓ confirmed only"], ["unsure", "AI ? unsure only"], ["rejected", "AI ✗ rejected only"], ["unchecked", "Not checked by AI"]].map(([k, l]) => `<option value="${k}" ${M.ai === k ? "selected" : ""}>${l}</option>`).join("")}</select>` : ""}
    <div class="tabs" style="margin:0">${["list", "gallery"].map(v => `<button class="${M.view === v ? "on" : ""}" onclick="S.ma.view='${v}';S.ma.offset=0;maLoad()">${v === "list" ? "List" : "Gallery"}</button>`).join("")}</div>
    <label class="chk" style="margin:0"><input type="checkbox" ${M.blur ? "checked" : ""} onchange="S.ma.blur=this.checked;maLoad()"> Blur</label><span class="spacer"></span>
    <span class="mono dim small">${r.total ? M.offset + 1 : 0}–${Math.min(M.offset + r.rows.length, r.total)} of ${num(r.total)}</span><button class="sm" ${M.offset ? "" : "disabled"} onclick="S.ma.offset=Math.max(0,S.ma.offset-200);maLoad()">◀</button><button class="sm" ${M.offset + r.rows.length < r.total ? "" : "disabled"} onclick="S.ma.offset+=200;maLoad()">▶</button>`;
  const th = (k, l) => `<th class="click" onclick="if(S.ma.sort==='${k}'){S.ma.desc=!S.ma.desc}else{S.ma.sort='${k}';S.ma.desc=${k === "time" ? "true" : "false"}};maLoad()">${l}${M.sort === k ? (M.desc ? " ▼" : " ▲") : ""}</th>`;
  const fi = (k, ph) => `<td><input class="fcell" placeholder="${ph}" value="${esc(M.f[k] || "")}" onkeyup="if(event.key==='Enter'){S.ma.f['${k}']=this.value;S.ma.offset=0;maLoad()}"></td>`;
  const thumbOf = x => x.rel && x.category !== "Audio" && x.kind !== "speech" ? `/api/media/thumb?rel=${encodeURIComponent(x.rel)}` : "";
  if (M.view === "gallery") {
    let lastG = null;
    $("#malist").innerHTML = r.rows.length ? `<div class="fgal fgal-M ${M.blur ? "blurred" : ""}">${r.rows.map((x, i) => { const g = x.kind === "dupe" && x.grp !== lastG ? `<div class="gsep">Group ${x.grp}</div>` : ""; lastG = x.grp; const t = thumbOf(x); return `${g}<div class="ftile" data-i="${i}" onclick="maPick(${i})">${t ? `<img loading="lazy" src="${t}">` : `<div class="nothumb">${x.kind === "speech" ? "🎙" : x.kind === "ocr" ? "📄" : "🖼"}</div>`}<div class="cap" title="${esc(x.path || "")}">${x.score != null ? `<b>${(+x.score).toFixed(0)}</b>` : ""} ${maBadge(x)} <span class="ell">${esc(x.artifact)}</span></div><div class="cap2 ell" title="${esc(x.path || "")}">${esc(x.path || "")}</div></div>`; }).join("")}</div>` : maEmpty();
  } else {
    $("#malist").innerHTML = `<div class="tbl-wrap" style="max-height:44vh"><table class="t ${M.blur ? "blurred" : ""}"><tr>${th("time", "Time (UTC)")}${th("source", "Source")}${th("artifact", "Artifact")}<th>Path</th>${th("summary", "Summary")}</tr>
      <tr class="frow">${fi("time", "2024-05")}${fi("source", "Contains…")}${fi("artifact", "Contains…")}<td></td>${fi("summary", "Contains…")}</tr>
      ${r.rows.map((x, i) => `<tr class="click" data-i="${i}" onclick="maPick(${i})"><td class="mono small" style="white-space:nowrap">${esc((x.time || "").replace(" (camera local)", "*"))}</td><td class="small ell" style="max-width:180px" title="${esc(x.source)}">${esc(x.source)}</td><td class="small" style="white-space:nowrap">${esc(x.artifact)} ${maBadge(x)}</td><td class="pathcell" style="min-width:200px">${esc(x.path || "")}</td><td class="small" title="${esc(x.summary)}">${x.deleted ? "🗑 " : ""}${x.carved ? "⛏ " : ""}${esc(x.summary)}</td></tr>`).join("")}</table>${r.rows.length ? "" : maEmpty()}</div>
      <div class="small dim" style="margin-top:4px">* camera local time (the photo didn't record its UTC offset). Time filter: 2024-05, &gt; 2023, 2024-01..2024-03.</div>`;
  }
}
function maEmpty() {
  const M = S.ma, cats = Object.fromEntries(S.maCats || []), lab = cats[M.cat] || "this category";
  const n = (S.ma.counts || {})[M.cat];
  const cnt = (S.maCounts || {});
  const c = cnt[M.cat];
  if (M.cat === "exif" && !c) return `<div class="empty"><b>No findings.</b><br>No photo EXIF yet — process the evidence (Data Options) so the media set and EXIF are built.</div>`;
  if (maScannable(M.cat) && (c === null || c === undefined)) {
    const aiNeeded = !MA_UNSCORED.has(M.cat);
    return `<div class="empty"><b>No findings — this check hasn't been run.</b><br>Tick <b>${esc(lab)}</b> in the list on the left and press <b>Scan selected</b>${aiNeeded ? " (needs the AI models — Tools → AI models)" : ""}. Results show here when it finishes.</div>`;
  }
  if (maScannable(M.cat) && !MA_UNSCORED.has(M.cat)) return `<div class="empty"><b>No findings in ${esc(lab)}.</b><br>The scan ran but nothing scored at or above the minimum (${M.min}). Lower the <b>Minimum score</b> above, or widen the AI-check filter.</div>`;
  if (M.cat === "ocr" || M.cat === "speech") return `<div class="empty"><b>No findings.</b><br>No ${M.cat === "ocr" ? "text was read from pictures/PDFs" : "speech was transcribed"} yet. Tick it in the list and press Scan selected.</div>`;
  return `<div class="empty"><b>No findings.</b><br>Nothing matches here${M.q ? " for your filter" : ""}.</div>`;
}
const maBadge = x => x.verdict ? `<span class="aib ${x.verdict}" title="${esc(x.model || "")}: ${esc(x.answer || "")}">${x.verdict === "confirmed" ? "AI ✓" : x.verdict === "rejected" ? "AI ✗" : "AI ?"}</span>` : "";
function maPick(i) {
  const M = S.ma, x = M.rows[i];
  document.querySelectorAll("#malist .sel").forEach(e => e.classList.remove("sel", "unblur")); document.querySelector(`#malist [data-i="${i}"]`)?.classList.add("sel", "unblur");
  const raw = x.rel ? `/api/media/file?rel=${encodeURIComponent(x.rel)}` : "";
  const isVid = x.media_kind === "video" || x.category === "Videos", isAud = x.category === "Audio" || x.kind === "speech" && !isVid;
  const fields = { "Time": x.time + (x.time_src ? ` (${x.time_src})` : ""), "Source": x.source, "Artifact": x.artifact, "Path": x.path, "State": x.deleted ? "deleted" : x.carved ? "carved" : "allocated", "MD5": x.md5,
    "Score": x.score != null ? (+x.score).toFixed(1) : "", "Frame": x.frame != null ? `${x.frame} s` : "", "Local AI": x.verdict ? `${x.verdict === "confirmed" ? "✓ confirmed" : x.verdict === "rejected" ? "✗ rejected" : "? unsure"} — ${x.answer || ""} (${x.model || ""})` : "",
    "AI-generator labels": (x.markers || []).join("; "), "UnivFD score": x.univfd != null ? (x.univfd * 100).toFixed(1) : "", "Skin-tone ratio": x.skin != null ? `${(x.skin * 100).toFixed(0)}%` : "",
    "Dimensions": x.w ? `${x.w} × ${x.h}` : "", "Language": x.language || "", "Duration": x.duration ? secs(x.duration) : "", "Near-duplicate group": x.grp || "", "Copy in media set": x.rel };
  Object.entries(x.fields || {}).forEach(([k, v]) => { if (!(k in fields)) fields[k] = v; });
  $("#madetail").innerHTML = `<div class="madet"><div class="maprev ${M.blur ? "blurred" : ""}" onclick="this.classList.toggle('blurred')">${raw ? (isVid ? `<video src="${raw}" controls class="detail-img"></video>` : isAud ? `<audio src="${raw}" controls style="width:100%"></audio>` : `<img src="${raw}" class="detail-img" style="max-height:44vh">`) : '<div class="small dim">No preview</div>'}</div>
    <div style="min-width:0"><div class="row" style="gap:6px;margin-bottom:8px">${x.ev && x.node ? `<button class="sm primary" onclick='tagDialog({kind:"file",ev:${JSON.stringify(x.ev)},node:${JSON.stringify(x.node)},name:${JSON.stringify((x.path || "").split("/").pop())},display:${JSON.stringify((x.path || "") + (x.deleted ? "  (deleted)" : "") + (x.carved ? "  (carved)" : ""))}},${JSON.stringify((x.ev || "") + ": " + (x.path || ""))})'>☆ Bookmark</button>` : ""}${x.rel && (isVid || isAud) ? `<button class="sm" onclick='api("/api/vlc/open",{rel:${JSON.stringify(x.rel)}}).then(()=>toast("Opened in VLC")).catch(e=>toast(e.message,true))'>▶ Play in VLC</button>` : ""}${x.rel ? `<button class="sm" onclick='api("/api/hxd/open",{rel:${JSON.stringify(x.rel)}}).then(()=>toast("Opened a read-only copy in HxD")).catch(e=>toast(e.message,true))'>Open in HxD</button>` : ""}${x.ev && x.node ? `<button class="sm ghost" onclick='openInTree(${JSON.stringify(x.ev)},${JSON.stringify(x.node)})'>📁 File System</button>` : ""}</div>
      <div class="fields">${Object.entries(fields).filter(([k, v]) => v !== "" && v != null).map(([k, v]) => `<div class="fk ${/GPS|lat|lon/i.test(k) ? "amber" : /Time|Date/i.test(k) ? "cyan" : ""}">${esc(k)}</div><div class="fv">${esc(v)}</div>`).join("")}</div>
      ${x.text ? `<div class="sec">${x.kind === "speech" ? "Transcript" : "Text"}</div>${x.segments ? x.segments.map(sg => `<div class="small"><span class="mono cyan">${secs(sg.start)}</span> ${esc(sg.text)}</div>`).join("") : `<pre class="logbox" style="max-height:30vh;white-space:pre-wrap">${esc(x.text)}</pre>`}` : ""}</div></div>`;
}
async function scanPhotosDlg() {
  const st = await api("/api/media/status"); const L = st.last || {};
  modal(`<h2>Scan Photos</h2><p class="small dim">Runs offline over every photo and five frames of every video in the refined media set (all data sources, deleted and carved included). Only new files are scanned on later runs. Scores are leads for review.</p>
    <label>Look for</label><div class="chips" id="mpc">${st.checks.map(c => `<span class="chip ${(L.checks || st.checks.map(x => x.key)).includes(c.key) ? "on" : ""}" data-k="${c.key}" onclick="this.classList.toggle('on')">${esc(c.label)}</span>`).join("")}</div>
    <label>Video frames per video</label><input id="mpf" type="number" value="${L.frames || 5}">
    <label class="chk"><input type="checkbox" id="mpai"> Then check the hits with the local AI model (Ollama — Settings → Local AI)</label>
    <div class="row" style="margin-top:14px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" onclick="scanPhotosGo()">Scan Photos</button></div>`);
}
async function scanPhotosGo() {
  const media = { checks: [...document.querySelectorAll("#mpc .chip.on")].map(c => c.dataset.k), frames: +$("#mpf").value || 5, min_score: S.ma?.min || 50 };
  await guard(async () => { const r = await api("/api/media/run", { options: { scan: true, aicheck: $("#mpai").checked }, media }); closeModal(); toast(`Scan Photos started (job #${r.job})`); go("jobs"); });
}
async function readTextSpeech() {
  modal(`<h2>Read text &amp; speech</h2><p class="small dim">Whisper transcribes audio and video in the original language with timestamps; OCR reads the text in pictures and scanned PDFs (PDF text layers are used directly). Results go to Keyword Search and Refined Results.</p>
    <label class="chk"><input type="checkbox" id="rts" checked> Speech-to-text for audio and video</label>
    <label class="chk"><input type="checkbox" id="rto" checked> Text in pictures and PDFs (OCR)</label>
    <label>OCR scope</label><select id="rtscope"><option value="all">All pictures + every PDF</option><option value="textlike">Only pictures Scan Photos calls screenshots / documents / IDs / maps / cash, + PDFs</option></select>
    <div class="row" style="margin-top:14px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" onclick="readTextSpeechGo()">Start</button></div>`);
}
async function readTextSpeechGo() { await guard(async () => { const r = await api("/api/media/run", { options: { speech: $("#rts").checked, ocr: $("#rto").checked }, media: { ocr_scope: $("#rtscope").value } }); closeModal(); toast(`Read text & speech started (job #${r.job})`); go("jobs"); }); }
async function mediaProcessDlg() {
  const st = await api("/api/media/status"); const L = st.last || {};
  modal(`<h2>Process media</h2><p class="small dim">Works on the refined media set built from the file catalog (all data sources, deleted and carved files included). Runs only what's ticked; earlier results are kept and only new files are scanned.</p>
    ${[["scan", "Scan Photos", st.ai], ["ocr", "Read text in pictures and PDFs (OCR)", st.ai], ["speech", "Speech-to-text (Whisper)", st.ai]].map(([k, l, ok]) => `<label class="chk ${ok ? "" : "dim"}"><input type="checkbox" class="mpo" data-k="${k}" ${ok ? "checked" : "disabled"}> ${l}${ok ? "" : ' <span class="small amber">(install from Tools)</span>'}</label>`).join("")}
    <label>Checks</label><div class="chips" id="mpc">${st.checks.map(c => `<span class="chip ${(L.checks || st.checks.map(x => x.key)).includes(c.key) ? "on" : ""}" data-k="${c.key}" onclick="this.classList.toggle('on')">${esc(c.label)}</span>`).join("")}</div>
    <div class="row" style="margin-top:14px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" onclick="mediaProcessGo()">Start</button></div>`);
}
async function mediaProcessGo() {
  const options = {}; document.querySelectorAll(".mpo").forEach(c => options[c.dataset.k] = c.checked && !c.disabled);
  const media = { ...(S.proc ? {} : {}), checks: [...document.querySelectorAll("#mpc .chip.on")].map(c => c.dataset.k) };
  await guard(async () => { const r = await api("/api/media/run", { options, media }); closeModal(); toast(`Media analysis started (job #${r.job})`); go("jobs"); });
}
async function aiCheckDlg() {
  const t = await api("/api/aicheck/test");
  modal(`<h2>Check with local AI</h2><p class="small dim">Shows each hit at or above the minimum score to your local vision model with one narrow question and records confirmed (AI ✓), rejected (AI ✗) or unsure (AI ?) with a one-line description. Nothing leaves this computer, nothing is deleted, and the detector score is kept.</p>
    <div class="notice ${t.ok ? "info" : ""}">${t.ok ? `Ollama at ${esc(t.url)} · model <b>${esc(t.model)}</b> ready` : esc(t.error || `Model ${t.model} not found in Ollama`)}${t.models?.length ? `<div class="small">Installed: ${t.models.map(esc).join(", ")}</div>` : ""}</div>
    <label>Checks</label><div class="chips" id="acc">${(await api("/api/media/status")).checks.filter(c => c.key !== "duplicates").map(c => `<span class="chip ${c.key === S.ma?.chk ? "on" : ""}" data-k="${c.key}" onclick="this.classList.toggle('on')">${esc(c.label)}</span>`).join("")}</div>
    <label>Minimum score</label><input id="acmin" type="number" value="${S.ma?.min || 50}">
    <label class="chk"><input type="checkbox" id="acredo"> Ask again for hits already checked</label>
    <p class="small dim">Model and address: Settings → Local AI. Picture checks need a vision model, e.g. <span class="mono">ollama pull gemma3:12b</span> (or qwen2.5vl, llava).</p>
    <div class="row" style="margin-top:12px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" ${t.ok ? "" : "disabled"} onclick="aiCheckGo()">Start</button></div>`);
}
async function aiCheckGo() { await guard(async () => { const r = await api("/api/aicheck/run", { checks: [...document.querySelectorAll("#acc .chip.on")].map(c => c.dataset.k), min: +$("#acmin").value, redo: $("#acredo").checked }); closeModal(); toast(`Local AI check started (job #${r.job})`); go("jobs"); }); }

// ================================================================ GLEAPP: its own window, pre-pointed at a data source
VIEWS.gleapp = async () => {
  if (!needCase()) return;
  const r = await api("/api/gleapp/gui");
  $("#view").innerHTML = `<div class="row"><h1>Media triage <span class="tag">// GLEAPP</span></h1></div>
    <p class="lead small">Opens <b>GLEAPP's own window</b> with its New case form already filled in: the case folder is DFIR-AIO's output folder for that data source (next to iLEAPP, ALEAPP and SpecTacular), the data source is the evidence, and <b>every ingest option is ticked</b>. Review it and press GLEAPP's <b>Create case &amp; ingest</b> — nothing runs until you do. When you close GLEAPP, its results are read into Refined Results and Tool reports.</p>
    <div class="notice warn"><b>Using an E01?</b> Mount the E01 as a drive first (for example with FTK Imager → Image Mounting, or Arsenal Image Mounter), then give GLEAPP the mounted drive letter as its data source. GLEAPP must see the image as a mounted drive before it can examine it.</div>
    ${r.installed ? "" : `<div class="notice">Install GLEAPP from the <a href="#tools">Tools</a> page.</div>`}
    <div class="card"><h3>Open GLEAPP for a data source</h3>${r.evidence.map(e => `<div class="evrow" style="cursor:default"><span class="mono green">${e.id}</span><div style="flex:1;min-width:0"><div class="ell">${esc(e.name)} <span class="small dim">${esc(e.label)}</span></div><div class="small dim mono ell">${esc(e.path)}</div>${/\.(e01|ex01|l01|s01)$/i.test(e.path) ? '<div class="small amber">E01 image — mount it as a drive before GLEAPP can examine it</div>' : ""}</div>${r.running.includes(e.id) ? '<span class="pill info">GLEAPP open</span>' : ""}<button class="primary sm" ${r.installed ? "" : "disabled"} onclick="gleappOpen('${e.id}')">Open in GLEAPP ↗</button></div>`).join("") || '<div class="small dim">Add evidence on Data Sources first.</div>'}</div>
    <div class="card" style="margin-top:12px"><h3>GLEAPP cases in this case</h3>${r.cases.map(g => `<div class="evrow" style="cursor:default"><span class="mono green">${esc(g.evidence)}</span><div style="flex:1;min-width:0"><div class="ell">${esc(g.title)}</div><div class="small dim mono ell">${esc(g.path)}</div></div><button class="sm" onclick='gleappReopen(${JSON.stringify(g.path)})'>Reopen in GLEAPP ↗</button></div>`).join("") || '<div class="small dim">None yet.</div>'}</div>`;
};
async function gleappOpen(ev) { await guard(async () => { const r = await api("/api/gleapp/gui", { ev }); toast(`GLEAPP is opening for ${ev} — its form is filled in; press Create case & ingest there`); setTimeout(route, 1500); }); }
async function gleappReopen(g) { await guard(async () => { await api("/api/gleapp/gui", { g }); toast("GLEAPP is opening the case"); }); }

// ================================================================ Text & Speech
VIEWS.textspeech = async () => {
  if (!needCase()) return;
  const T = S.ts || (S.ts = { kind: "ocr", q: "" });
  $("#view").innerHTML = `<div class="row"><h1>Text & Speech <span class="tag">// OCR · TRANSCRIPTS</span></h1><span class="spacer"></span><button onclick="mediaProcessDlg()">Process media…</button></div>
    <p class="small dim">Text read from pictures and scanned PDFs (OCR) and speech transcribed from audio and video (Whisper, original language with timestamps). Both are in Keyword Search and Refined Results.</p>
    <div class="row"><div class="tabs" style="margin:0">${[["ocr", "Text in pictures & PDFs"], ["docs", "Documents (Word/Excel/CSV)"], ["speech", "Speech"]].map(([k, l]) => `<button class="${T.kind === k ? "on" : ""}" onclick="S.ts.kind='${k}';route()">${l}</button>`).join("")}</div><input id="tsq" placeholder="Filter text…" value="${esc(T.q)}" style="max-width:300px" onkeyup="if(event.key==='Enter'){S.ts.q=this.value;route()}"></div>
    <div class="ftx" style="grid-template-columns:minmax(0,1fr) auto;margin-top:10px"><div id="tslist" style="min-width:0"><div class="scan"></div></div><div class="card detail fdpane hidden" id="tsdetail"></div></div>`;
  const r = await api(`/api/textspeech?kind=${T.kind}&q=${encodeURIComponent(T.q)}`);
  S.tsRows = r.rows;
  const hl = s => { s = esc((s || "").slice(0, 400)); if (T.q) s = s.replace(new RegExp(T.q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi"), m => `<span class="hl">${m}</span>`); return s; };
  $("#tslist").innerHTML = r.rows.length ? `<div class="small dim" style="margin-bottom:6px">${num(r.total)} item(s)</div>` + r.rows.map((x, i) => `<div class="card tsrow" onclick="tsPick(${i})">${x.rel && T.kind === "ocr" ? `<img src="/api/media/file?rel=${encodeURIComponent(x.rel)}" loading="lazy">` : `<div class="nothumb">${T.kind === "speech" ? "🎙" : "📄"}</div>`}<div style="min-width:0;flex:1"><div class="small mono dim ell">${x.type ? `[${esc(x.type)}] ` : ""}${esc(x.ev || "")} ${esc(x.display || x.file || "")}${x.deleted ? " 🗑" : ""}${x.carved ? " ⛏" : ""}</div><div class="small" style="white-space:pre-wrap">${hl(x.text)}</div></div></div>`).join("")
    : `<div class="empty">${T.kind === "ocr" ? "No OCR results yet." : T.kind === "docs" ? "No document text yet." : "No transcripts yet."} Run <b>Process media…</b> with ${T.kind === "speech" ? "speech-to-text" : "OCR"} ticked.</div>`;
};
function tsPick(i) {
  const x = S.tsRows[i], det = $("#tsdetail"); det.classList.remove("hidden");
  const media = x.rel ? `/api/media/file?rel=${encodeURIComponent(x.rel)}` : "";
  det.innerHTML = `<div class="row"><b class="ell" style="flex:1">${esc((x.display || x.file || "").split("/").pop())}</b><button class="ghost sm" onclick="$('#tsdetail').classList.add('hidden')">✕</button></div>
    <div class="small dim mono wrap">${esc(x.ev || "")} ${esc(x.display || x.file || "")}</div>
    ${media ? (S.ts.kind === "speech" ? `<audio src="${media}" controls style="width:100%;margin:8px 0"></audio>` : `<img src="${media}" class="detail-img">`) : ""}
    ${S.ts.kind === "speech" && x.segments ? x.segments.map(s => `<div class="small"><span class="mono cyan">${secs(s.start)}</span> ${esc(s.text)}</div>`).join("") : (x.pages || [{ page: 1, text: x.text }]).map(p => `${(x.pages || []).length > 1 ? `<div class="sec">Page ${p.page} · ${esc(p.method || "")}</div>` : ""}<pre class="logbox" style="max-height:40vh;white-space:pre-wrap">${esc(p.text)}</pre>`).join("")}
    ${x.ev && x.node ? `<button class="sm primary" style="margin-top:8px" onclick='tagDialog({kind:"file",ev:${JSON.stringify(x.ev)},node:${JSON.stringify(x.node)},name:${JSON.stringify((x.display || "").split("/").pop())},display:${JSON.stringify(x.display || "")}},${JSON.stringify((x.ev || "") + ": " + (x.display || ""))})'>☆ Bookmark</button>` : ""}`;
}

// ================================================================ VESTIGEX case import (Data Sources page button)
function vestigexDlg() {
  modal(`<h2>Import a VESTIGEX case</h2><p class="small dim">Reads the case database (<span class="mono">vestigex.db</span>) of a VESTIGEX case folder into Refined Results, so its results are searchable and taggable next to everything else here. The VESTIGEX case itself is opened read-only and not changed.</p>
    <label>VESTIGEX case folder (holds case.vestigex and vestigex.db)</label>${pathInput("vxp", "folder", "")}
    <div class="row" style="margin-top:12px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" onclick="vestigexGo()">Import</button></div>`);
}
async function vestigexGo() { await guard(async () => { const r = await api("/api/import/vestigex", { path: $("#vxp").value }); closeModal(); toast(`Importing (job #${r.job})`); go("jobs"); }); }

// File System view: same viewer (Metadata / Document / Registry / paged Hex / HxD / Bookmark) for the selected file
window.fsSelect = async function (node, name, tr) {
  document.querySelectorAll("#fslist tr.sel").forEach(x => x.classList.remove("sel")); if (tr) tr.classList.add("sel");
  S.fsSel = { node, name };
  let cat = null;
  try { cat = (await api(`/api/catalog/lookup?ev=${S.fsEv}&node=${encodeURIComponent(node)}`)).item; } catch (e) { }
  fileDetail($("#fsprev"), { ev: S.fsEv, node, name, cat: cat || {} });
};
