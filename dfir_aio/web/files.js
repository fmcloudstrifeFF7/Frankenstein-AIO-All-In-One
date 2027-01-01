"use strict";
/* File system tree for any extraction, and the SQL workbench */

// ================================================================ FILE SYSTEM
VIEWS.files = async () => {
  if (!needCase()) return;
  await refreshEvidence();
  if (!S.evidence.length) { $("#view").innerHTML = '<h1>File system</h1><div class="empty">Add evidence first.</div>'; return; }
  if (!S.fsEv || !S.evidence.find(e => e.id === S.fsEv)) S.fsEv = S.evidence[0].id;
  const ev = S.evidence.find(e => e.id === S.fsEv);
  S.fsTree = S.fsTree || {};
  $("#view").innerHTML = `<div class="row"><h1>File system <span class="tag">// ${esc(ev.details?.label || ev.type)}</span></h1><span class="spacer"></span>
      <select style="width:auto;max-width:360px" onchange="S.fsEv=this.value;S.fsNode='';S.fsSel=null;route()">${S.evidence.map(e => `<option value="${e.id}" ${e.id === S.fsEv ? "selected" : ""}>${e.id} ${esc(e.name)}</option>`).join("")}</select>
      <form class="row" style="flex-wrap:nowrap" onsubmit="event.preventDefault();fsFind($('#fsq').value)"><input id="fsq" placeholder="Find file by name…" style="width:220px"><button class="sm">Find</button></form></div>
    ${ev.kind === "image" ? '<div class="notice info">Disk images are read through The Sleuth Kit: volumes, then folders. Deleted entries are shown in red. Nothing is mounted or written.</div>' : ""}
    <div class="fsx"><div class="card tree" id="fstree"></div>
      <div class="card" style="min-width:0;padding:12px"><div id="fscrumbs" class="crumbs"></div><div class="tbl-wrap" style="max-height:calc(100vh - 290px)" id="fslist"></div></div>
      <div class="card detail" id="fsprev"><div class="empty small">Select a file to preview it.</div></div></div>`;
  await fsTreeRender();
  await fsOpenDir(S.fsNode || "");
  if (S.fsSel) fsSelect(S.fsSel.node, S.fsSel.name);
};
function fsKey(node) { return S.fsEv + "|" + node; }
async function fsChildren(node) {
  const k = fsKey(node);
  if (!S.fsTree[k]) S.fsTree[k] = (await api(`/api/fs/list?ev=${S.fsEv}&node=${encodeURIComponent(node)}`)).entries;
  return S.fsTree[k];
}
async function fsTreeRender() {
  const open = S.fsOpen || (S.fsOpen = new Set());
  const build = async (node, depth) => {
    let kids;
    try { kids = (await fsChildren(node)).filter(e => e.dir); } catch (e) { return `<div class="small red" style="padding-left:${depth * 14 + 8}px">${esc(e.message)}</div>`; }
    let html = "";
    for (const d of kids.slice(0, 400)) {
      const isOpen = open.has(fsKey(d.node));
      html += `<div class="fsn ${S.fsNode === d.node ? "on" : ""} ${d.deleted ? "del" : ""}" style="padding-left:${depth * 14 + 6}px" onclick='fsTreeClick(${JSON.stringify(d.node)})'><span class="tw">${isOpen ? "▾" : "▸"}</span>📁 <span class="ell">${esc(d.name)}</span></div>`;
      if (isOpen) html += await build(d.node, depth + 1);
    }
    return html;
  };
  const ev = S.evidence.find(e => e.id === S.fsEv);
  $("#fstree").innerHTML = `<div class="fsn ${!S.fsNode ? "on" : ""}" onclick="fsTreeClick('')"><span class="tw">▾</span>🗄 <b class="ell">${esc(ev.id)} ${esc(ev.name)}</b></div>` + await build("", 1);
}
async function fsTreeClick(node) {
  const k = fsKey(node);
  if (node) { if (S.fsOpen.has(k) && S.fsNode === node) S.fsOpen.delete(k); else S.fsOpen.add(k); }
  await fsOpenDir(node); await fsTreeRender();
}
async function fsOpenDir(node) {
  S.fsNode = node;
  const parts = node ? node.split("/") : [];
  const nameOf = n => { const p = n.split("/"); return p[p.length - 1]; };
  $("#fscrumbs").innerHTML = `<a href="javascript:void(0)" onclick="fsTreeClick('')">root</a>` + parts.map((p, i) => ` / <a href="javascript:void(0)" onclick='fsTreeClick(${JSON.stringify(parts.slice(0, i + 1).join("/"))})'>${esc(p.startsWith("v") && /^v\d+(:|$)/.test(p) ? p : p)}</a>`).join("");
  let ents;
  try { ents = await fsChildren(node); } catch (e) { $("#fslist").innerHTML = `<div class="notice">${esc(e.message)}</div>`; return; }
  if (S.evidence.find(e => e.id === S.fsEv)?.kind === "image") {           // TSK nodes aren't path-like: crumbs by visit
    S.fsCrumb = S.fsCrumb || [];
    const i = S.fsCrumb.findIndex(c => c.node === node);
    if (!node) S.fsCrumb = []; else if (i >= 0) S.fsCrumb = S.fsCrumb.slice(0, i + 1); else S.fsCrumb.push({ node, name: (Object.values(S.fsTree).flat().find(e => e.node === node) || {}).name || node });
    $("#fscrumbs").innerHTML = `<a href="javascript:void(0)" onclick="fsTreeClick('')">volumes</a>` + S.fsCrumb.map(c => ` / <a href="javascript:void(0)" onclick='fsTreeClick(${JSON.stringify(c.node)})'>${esc(c.name)}</a>`).join("");
  }
  $("#fslist").innerHTML = `<table class="t"><tr><th>Name</th><th style="width:90px">Size</th><th style="width:150px">Modified</th></tr>
    ${ents.map(e => `<tr class="click ${e.deleted ? "del" : ""} ${e.missing ? "dim" : ""}" ondblclick='${e.dir ? `fsTreeClick(${JSON.stringify(e.node)})` : ""}' onclick='${e.dir ? `fsTreeClick(${JSON.stringify(e.node)})` : `fsSelect(${JSON.stringify(e.node)},${JSON.stringify(e.name)},this)`}'><td>${e.dir ? "📁" : fileIcon(e.name)} ${esc(e.name)}${e.deleted ? ' <span class="pill bad">deleted</span>' : ""}</td><td class="mono small">${e.dir ? "" : human(e.size)}</td><td class="mono small">${e.mtime ? iso(e.mtime) : esc(e.mtime_text || "")}</td></tr>`).join("")}</table>${ents.length ? "" : '<div class="empty small">Empty folder.</div>'}`;
}
function fileIcon(n) { n = n.toLowerCase(); if (/\.(jpe?g|png|gif|heic|webp|bmp|tiff?)$/.test(n)) return "🖼"; if (/\.(mp4|mov|m4v|3gp|avi|mkv)$/.test(n)) return "🎞"; if (/\.(m4a|mp3|amr|opus|wav|caf|aac|ogg)$/.test(n)) return "🎙"; if (/\.(db|sqlite\d?|sqlitedb|storedata)$/.test(n)) return "🗃"; if (/\.(plist|json|xml)$/.test(n)) return "⚙"; return "📄"; }
async function fsSelect(node, name, tr) {
  document.querySelectorAll("#fslist tr.sel").forEach(x => x.classList.remove("sel")); if (tr) tr.classList.add("sel");
  S.fsSel = { node, name };
  const el = $("#fsprev"); el.innerHTML = '<div class="scan"></div>';
  let d;
  try { d = await api(`/api/fs/info?ev=${S.fsEv}&node=${encodeURIComponent(node)}&name=${encodeURIComponent(name)}`); } catch (e) { el.innerHTML = `<div class="notice">${esc(e.message)}</div>`; return; }
  const raw = `/api/fs/raw?ev=${S.fsEv}&node=${encodeURIComponent(node)}&name=${encodeURIComponent(name)}`;
  const tabs = [["preview", "Preview"]];
  if (d.meta) tabs.push(["meta", "Metadata"]);
  if (d.parsed) tabs.push(["parsed", d.parsed_kind === "plist" ? "Plist" : "JSON"]);
  if (d.text) tabs.push(["text", "Text"]);
  tabs.push(["hex", "Hex"]);
  S.fsTab = tabs.find(t => t[0] === S.fsTab) ? S.fsTab : (d.meta ? "preview" : d.parsed ? "parsed" : d.text ? "text" : "preview");
  let prev = "";
  if (d.kind === "image") prev = `<img src="${raw}" class="detail-img">`;
  else if (d.kind === "video") prev = `<video src="${raw}" controls class="detail-img"></video>`;
  else if (d.kind === "audio") prev = `<audio src="${raw}" controls style="width:100%"></audio>`;
  else if (d.kind === "sqlite") prev = `<div class="notice info">SQLite database · ${(d.tables || []).length} tables</div><div class="chips">${(d.tables || []).slice(0, 40).map(t => `<span class="chip">${esc(t)}</span>`).join("")}</div><button class="primary" style="margin-top:10px" onclick='openSqlFromTree(${JSON.stringify(node)},${JSON.stringify(name)})'>${icon("sql")} Open in SQL workbench</button>`;
  else if (d.kind === "pdf") prev = `<iframe src="${raw}" class="report" style="height:50vh"></iframe>`;
  else prev = d.text ? `<pre class="logbox" style="max-height:50vh">${esc(d.text.slice(0, 20000))}</pre>` : `<div class="small dim">No preview for this type${d.kind ? ` (${esc(d.kind)})` : ""}. See Hex.</div>`;
  const metaTab = d.meta ? metaTable(d.meta) : "";
  const body = { preview: prev, meta: metaTab, parsed: `<pre class="logbox" style="max-height:60vh">${esc(d.parsed || "")}</pre>`, text: `<pre class="logbox" style="max-height:60vh">${esc(d.text || "")}</pre>`, hex: `<pre class="logbox hex" style="max-height:60vh">${esc(d.hex)}</pre>` };
  el.innerHTML = `<div class="row"><b class="ell" style="flex:1" title="${esc(name)}">${esc(name)}</b><button class="ghost sm" onclick="$('#fsprev').innerHTML='<div class=&quot;empty small&quot;>Select a file to preview it.</div>'">✕</button></div>
    <div class="small dim mono wrap" style="margin:4px 0 8px">${esc(node)}</div>
    <div class="row" style="margin-bottom:8px"><span class="pill">${human(d.size)}</span>${d.kind ? `<span class="pill info">${esc(d.kind)}</span>` : ""}<span class="spacer"></span><button class="sm primary" onclick='crushAnalyze(S.fsEv,S.fsSel.node,S.fsSel.name)'>Analyze with Crush</button><button class="sm" onclick="tagFile()">🏷 Tag…</button><button class="sm" onclick="fsHash()">Hash</button><button class="sm" onclick="fsExport()">Export</button></div>
    <div id="fstags" class="chips" style="margin-bottom:6px"></div><div id="fshash"></div>
    <div class="tabs" style="margin-bottom:10px">${tabs.map(([k, l]) => `<button class="${S.fsTab === k ? "on" : ""}" onclick="S.fsTab='${k}';fsSelect(S.fsSel.node,S.fsSel.name)">${l}</button>`).join("")}</div>
    ${body[S.fsTab]}`;
  fsTagState();
}
function metaTable(m) {
  if (!m || !m.media) return "";
  const rows = Object.entries(m.media).filter(([k, v]) => v !== "" && v != null);
  return `<div class="fields">${rows.map(([k, v]) => `<div class="fk ${/GPS|Location/.test(k) ? "amber" : /date|time|Created|Modified/i.test(k) ? "cyan" : ""}">${esc(k)}</div><div class="fv">${esc(v)}</div>`).join("") || '<div class="small dim">No embedded metadata.</div>'}</div>
    ${m.gps ? `<div class="notice info" style="margin-top:10px">Location ${m.gps.lat.toFixed(6)}, ${m.gps.lon.toFixed(6)} <button class="sm" onclick="navigator.clipboard.writeText('${m.gps.lat},${m.gps.lon}');toast('Copied')">Copy</button></div>` : ""}`;
}
async function fsHash() { $("#fshash").innerHTML = '<div class="scan"></div>'; await guard(async () => { const h = await api(`/api/fs/hash?ev=${S.fsEv}&node=${encodeURIComponent(S.fsSel.node)}`); $("#fshash").innerHTML = `<div class="hash" style="margin-bottom:8px">MD5 ${h.md5}<br>SHA1 ${h.sha1}<br>SHA256 ${h.sha256}</div>`; }); }
async function fsExport() { await guard(async () => { const r = await api("/api/fs/export", { ev: S.fsEv, node: S.fsSel.node, name: S.fsSel.name }); toast("Exported to the case exports folder (logged with hashes)"); api("/api/reveal", { path: r.path }); }); }
async function fsFind(q) {
  if (!q.trim()) return;
  const r = await api(`/api/fs/find?ev=${S.fsEv}&q=${encodeURIComponent(q)}`);
  $("#fslist").innerHTML = `<div class="small dim" style="margin-bottom:6px">${r.results.length} match${r.results.length === 1 ? "" : "es"} for “${esc(q)}”</div><table class="t">${r.results.map(f => `<tr class="click" onclick='openInTree(S.fsEv,${JSON.stringify(f.node)})'><td>${f.dir ? "📁" : fileIcon(f.name)} ${esc(f.name)}</td><td class="small dim mono">${esc(f.node)}</td></tr>`).join("")}</table>`;
}
async function openInTree(ev, node) {
  S.fsEv = ev; const parts = node.split("/"); const name = parts.pop();
  S.fsNode = parts.join("/"); S.fsOpen = S.fsOpen || new Set();
  for (let i = 1; i <= parts.length; i++) S.fsOpen.add(ev + "|" + parts.slice(0, i).join("/"));
  S.fsSel = { node, name };
  if (location.hash === "#files") route(); else go("files");
}
function openSqlFromTree(node, name) { S.sqlPending = { ev: S.fsEv, node, label: `${S.fsEv}: ${name}` }; go("sql"); }

// ================================================================ SQL WORKBENCH
VIEWS.sql = async () => {
  if (!needCase()) return;
  const src = await api("/api/sql/sources");
  $("#view").innerHTML = `<div class="row"><h1>SQL workbench <span class="tag">// READ-ONLY · JOIN ACROSS DATABASES</span></h1><span class="spacer"></span>
      <select id="sqlsrc" style="width:auto;max-width:420px"><option value="">Open a database…</option>${src.sources.map((s, i) => `<option value="${i}">${esc(s.label)}</option>`).join("")}</select>
      <button class="sm" onclick="sqlOpenSel()">Open</button><button class="sm" onclick="sqlOpenPath()">Open file…</button></div>
    <p class="lead small">Databases from evidence are copied (with their -wal/-shm files) and queried from the copy, so the original is never touched and uncommitted WAL rows are included. <b>Attach</b> a second database to JOIN across them — e.g. sms.db with AddressBook, or the case artifact database with anything.</p>
    <div class="sqlx"><div class="card tree" id="sqlschema"><div class="empty small">Open a database: from this list, from a .db file in the File system view, or the case artifact database (every tool's results, already joinable).</div></div>
      <div style="min-width:0"><div class="card" style="padding:12px">
        <div class="row" style="margin-bottom:8px"><button class="primary sm" onclick="sqlRun()">▶ Run <span class="dim" style="font-weight:400">Ctrl+Enter</span></button>
          <select id="sqllimit" style="width:auto"><option>200</option><option selected>1000</option><option>5000</option><option>10000</option></select>
          <button class="sm" onclick="joinBuilder()">Join builder</button><select id="sqlrec" style="width:auto;max-width:260px" onchange="sqlRecipe(this.value)"><option value="">Recipes…</option></select>
          <select id="sqlts" style="width:auto" onchange="sqlTs(this.value)"><option value="">Timestamp helper…</option></select>
          <button class="sm" onclick="if(S.sqlLast)decodeColumnDlg(S.sqlLast.columns,S.sqlLast.rows,(S.sqlSchema?.label||'')+' '+$('#sqled').value);else toast('Run a query first',true)">Decode timestamps…</button>
          <span class="spacer"></span><button class="sm" onclick="sqlAttachDlg()">Attach database</button><button class="sm" onclick="sqlExport()">Export CSV</button></div>
        <textarea id="sqled" spellcheck="false" class="sqled" placeholder="SELECT * FROM ..."></textarea></div>
        <div class="card" style="margin-top:12px;padding:12px"><div class="row"><span id="sqlinfo" class="mono dim small"></span></div><div class="tbl-wrap" id="sqlres" style="max-height:calc(100vh - 470px);margin-top:8px"></div></div></div></div>`;
  S.sqlSources = src.sources;
  $("#sqled").addEventListener("keydown", e => { if ((e.ctrlKey || e.metaKey) && e.key === "Enter") { e.preventDefault(); sqlRun(); } if (e.key === "Tab") { e.preventDefault(); const t = e.target, s = t.selectionStart; t.value = t.value.slice(0, s) + "  " + t.value.slice(t.selectionEnd); t.selectionStart = t.selectionEnd = s + 2; } });
  const p = S.sqlPending; S.sqlPending = null;
  if (p) { await sqlOpen(p.ev ? { ev: p.ev, node: p.node, label: p.label } : { kind: p.kind || undefined, path: p.path }); if (p.sql) { $("#sqled").value = p.sql; sqlRun(); } }
  else if (S.sqlSchema) { sqlRenderSchema(S.sqlSchema); $("#sqled").value = S.sqlText || ""; }
};
async function sqlOpenSel() { const i = $("#sqlsrc").value; if (i === "") return; const s = S.sqlSources[+i]; await sqlOpen(s.kind === "artifacts" ? { kind: "artifacts" } : { path: s.path, label: s.label }); }
function sqlOpenPath() { modal(`<h2>Open a database file</h2><p class="small dim">Any SQLite file inside the case folder or an evidence folder.</p>${pathInput("sqlp", "file", "")}<div class="row" style="margin-top:12px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" onclick="closeModal();sqlOpen({path:$('#sqlp')?.value||S._sqlp})" onmousedown="S._sqlp=$('#sqlp').value">Open</button></div>`); }
async function sqlOpen(body) {
  S.sqlOpenBody = body;
  await guard(async () => { const s = await api("/api/sql/open", body); S.sqlSchema = s; sqlRenderSchema(s); toast(`Opened ${s.label}`); });
}
function sqlRenderSchema(s) {
  S.sqlSid = s.id; S.lensHint = s.label;
  const tables = s.objects;
  $("#sqlschema").innerHTML = `<div class="small"><b>${esc(s.label)}</b></div><div class="small dim mono wrap" style="margin-bottom:8px">${esc(s.path)}</div>
    ${Object.keys(s.attached).length ? `<div class="small" style="margin-bottom:8px">Attached: ${Object.entries(s.attached).map(([a, p]) => `<span class="pill info" title="${esc(p)}">${esc(a)}</span>`).join(" ")}</div>` : ""}
    <input placeholder="Filter tables…" oninput="document.querySelectorAll('#sqlschema .st').forEach(e=>e.style.display=e.dataset.n.includes(this.value.toLowerCase())?'':'none')" style="margin-bottom:6px">
    ${tables.map(t => `<div class="st" data-n="${esc(t.qualified.toLowerCase())}"><div class="sth" onclick='sqlTableClick(${JSON.stringify(t.qualified)}, this)'><span class="tw">▸</span>${t.type === "view" ? "👁" : "▦"} <span class="ell" style="flex:1">${esc(t.db === "main" ? t.name : t.db + "." + t.name)}</span><span class="count">${t.rows == null ? "" : num(t.rows)}</span></div>
      <div class="stc">${t.columns.map(c => `<div class="scol" onclick='sqlInsert(${JSON.stringify(c.name.match(/^[A-Za-z_][\w]*$/) ? c.name : '"' + c.name + '"')})'><span>${c.pk ? "🔑 " : ""}${esc(c.name)}</span><span class="dim">${esc(c.type || "")}</span></div>`).join("")}</div></div>`).join("")}`;
  $("#sqlrec").innerHTML = `<option value="">Recipes${s.recipes.length ? ` (${s.recipes.length} match this database)` : " (none match)"}…</option>` + s.recipes.map((r, i) => `<option value="${i}">${esc(r.name)}</option>`).join("");
  $("#sqlts").innerHTML = '<option value="">Timestamp helper…</option>' + s.time_snippets.map((t, i) => `<option value="${i}">${esc(t.label)}</option>`).join("");
}
function sqlTableClick(q, el) { el.parentElement.classList.toggle("open"); el.querySelector(".tw").textContent = el.parentElement.classList.contains("open") ? "▾" : "▸"; if (!$("#sqled").value.trim() || /^SELECT \* FROM \S+ LIMIT 200$/.test($("#sqled").value.trim())) { $("#sqled").value = `SELECT * FROM ${q} LIMIT 200`; sqlRun(); } }
function sqlInsert(t) { const ed = $("#sqled"), s = ed.selectionStart; ed.value = ed.value.slice(0, s) + t + ed.value.slice(ed.selectionEnd); ed.focus(); ed.selectionStart = ed.selectionEnd = s + t.length; }
function sqlRecipe(i) { if (i === "") return; $("#sqled").value = S.sqlSchema.recipes[+i].sql; $("#sqlrec").value = ""; sqlRun(); }
function sqlTs(i) { if (i === "") return; const ed = $("#sqled"); const sel = ed.value.slice(ed.selectionStart, ed.selectionEnd) || "column_name"; sqlInsert(S.sqlSchema.time_snippets[+i].sql.replace("{col}", sel) + ` AS ${sel.replace(/\W/g, "") || "ts"}_utc`); $("#sqlts").value = ""; }
async function sqlRun() {
  if (!S.sqlSid) return toast("Open a database first", true);
  const sql = $("#sqled").value; S.sqlText = sql;
  $("#sqlinfo").textContent = "Running…";
  try {
    const r = await api("/api/sql/query", { s: S.sqlSid, sql, limit: +$("#sqllimit").value });
    $("#sqlinfo").textContent = `${num(r.count)} row${r.count === 1 ? "" : "s"}${r.truncated ? " (limit reached)" : ""} · ${r.elapsed_ms} ms`;
    S.sqlLast = r;
    $("#sqlres").innerHTML = r.columns.length ? `<table class="t"><tr><th title="Tag a row as evidence">🏷</th>${r.columns.map(c => `<th>${esc(c)}</th>`).join("")}</tr>${r.rows.map((row, ri) => `<tr><td><button class="sm ghost tagbtn" title="Tag this row as evidence" onclick="tagSqlRow(${ri})">🏷</button></td>${row.map(v => `<td class="small" title="${esc(v ?? "")}">${v === null ? '<span class="dim">NULL</span>' : esc(String(v).slice(0, 400))}</td>`).join("")}</tr>`).join("")}</table>` : '<div class="small dim">No result set.</div>';
  } catch (e) { $("#sqlinfo").innerHTML = `<span class="red">${esc(e.message)}</span>`; if (/expired/.test(e.message)) S.sqlSid = null; }
}
async function sqlExport() { if (!S.sqlSid) return; await guard(async () => { const r = await api("/api/sql/export", { s: S.sqlSid, sql: $("#sqled").value }); toast(`${num(r.rows)} rows exported (query saved beside it)`); api("/api/reveal", { path: r.path }); }); }
function sqlAttachDlg() {
  if (!S.sqlSid) return toast("Open a database first", true);
  modal(`<h2>Attach another database</h2><p class="small dim">Its tables become available as <span class="mono">alias.table</span> for JOINs.</p>
    <label>Database</label><select id="attsrc"><option value="">Choose…</option>${S.sqlSources.map((s, i) => `<option value="${i}">${esc(s.label)}</option>`).join("")}<option value="path">A file path…</option></select>
    <div id="attpath" style="display:none">${pathInput("attp", "file", "")}</div>
    <label>Alias</label><input id="attalias" value="db2">
    <div class="row" style="margin-top:12px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" onclick="sqlAttach()">Attach</button></div>`);
  $("#attsrc").onchange = e => $("#attpath").style.display = e.target.value === "path" ? "" : "none";
}
async function sqlAttach() {
  const v = $("#attsrc").value; let body = { s: S.sqlSid, alias: $("#attalias").value };
  if (v === "path") body.path = $("#attp").value; else if (v !== "") { const s = S.sqlSources[+v]; if (s.kind === "artifacts") body.kind = "artifacts"; else body.path = s.path; } else return;
  await guard(async () => { const s = await api("/api/sql/attach", body); closeModal(); S.sqlSchema = s; sqlRenderSchema(s); toast(`Attached as ${body.alias}`); });
}
function joinBuilder() {
  if (!S.sqlSchema) return toast("Open a database first", true);
  const T = S.sqlSchema.objects;
  const opt = T.map((t, i) => `<option value="${i}">${esc(t.qualified)}</option>`).join("");
  modal(`<div class="row"><h2 style="margin:0">Join builder</h2><span class="spacer"></span><button class="ghost" onclick="closeModal()">✕</button></div>
    <p class="small dim">Pick two tables and the columns that link them. Suggested pairs come from foreign keys and matching column names (e.g. <span class="mono">handle_id → ROWID</span>).</p>
    <div class="grid g2"><div><label>Left table (a)</label><select id="jl">${opt}</select><label>Left column</label><select id="jlc"></select></div>
    <div><label>Right table (b)</label><select id="jr">${opt}</select><label>Right column</label><select id="jrc"></select></div></div>
    <div class="grid g2"><div><label>Join type</label><select id="jt"><option>LEFT JOIN</option><option>INNER JOIN</option></select></div><div><label>Rows</label><input id="jlim" value="1000"></div></div>
    <div id="jsug" style="margin-top:10px"></div>
    <label>Generated SQL</label><textarea id="jsql" class="sqled" style="min-height:120px"></textarea>
    <div class="row" style="margin-top:12px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" onclick="$('#sqled').value=$('#jsql').value;closeModal();sqlRun()">Use and run</button></div>`);
  const cols = i => T[i].columns.map(c => `<option>${esc(c.name)}</option>`).join("");
  const regen = () => {
    const L = T[$("#jl").value], R = T[$("#jr").value];
    $("#jsql").value = `SELECT a.*, b.*\nFROM ${L.qualified} AS a\n${$("#jt").value} ${R.qualified} AS b\n  ON b."${$("#jrc").value}" = a."${$("#jlc").value}"\nLIMIT ${parseInt($("#jlim").value) || 1000}`;
    const sug = [];
    for (const fk of S.sqlSchema.foreign_keys) { if ([L.qualified, `"${L.name}"`].includes(fk.table) && fk.ref_table === R.name) sug.push([fk.column, fk.ref_column || "rowid"]); if ([R.qualified, `"${R.name}"`].includes(fk.table) && fk.ref_table === L.name) sug.push([fk.ref_column || "rowid", fk.column]); }
    for (const a of L.columns) for (const b of R.columns) {
      const an = a.name.toLowerCase(), bn = b.name.toLowerCase(), ln = L.name.toLowerCase().replace(/s$/, ""), rn = R.name.toLowerCase().replace(/s$/, "");
      if ((an === bn && an !== "rowid" && !/^(id|_id|_rid|z_pk|z_ent|z_opt)$/.test(an)) || (an === `${rn}_id` && /^(rowid|id|_id|z_pk)$/.test(bn)) || (bn === `${ln}_id` && /^(rowid|id|_id|z_pk)$/.test(an))) sug.push([a.name, b.name]);
    }
    $("#jsug").innerHTML = sug.length ? `<span class="small dim">Suggested: </span>${[...new Set(sug.map(s => s.join("|")))].slice(0, 8).map(s => { const [x, y] = s.split("|"); return `<span class="chip" onclick='$("#jlc").value=${JSON.stringify(x)};$("#jrc").value=${JSON.stringify(y)};$("#jsql").dispatchEvent(new Event("regen"))'>a.${esc(x)} = b.${esc(y)}</span>`; }).join(" ")}` : '<span class="small dim">No obvious link found — choose the columns yourself.</span>';
  };
  const resetCols = () => { $("#jlc").innerHTML = cols($("#jl").value); $("#jrc").innerHTML = cols($("#jr").value); regen(); };
  if (T.length > 1) $("#jr").value = 1;
  ["jl", "jr"].forEach(id => $("#" + id).onchange = resetCols);
  ["jlc", "jrc", "jt", "jlim"].forEach(id => $("#" + id).onchange = regen);
  $("#jsql").addEventListener("regen", regen);
  resetCols();
}
