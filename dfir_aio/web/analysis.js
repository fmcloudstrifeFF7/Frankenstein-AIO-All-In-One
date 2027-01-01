"use strict";
/* Artifact analysis window (Crush's parsers inside DFIR-AIO) + TimeGlyph timestamp lens + column decoding */

// ================================================================ ARTIFACT ANALYSIS (CRUSH)
VIEWS.crush = async () => {
  // The in-app Crush engine was removed (it required a heavy, unreliable source install). Files now open in the
  // external Crush Forensics app, which installs cleanly from the Tools page. This page just offers that.
  if (!needCase()) return;
  const st = await api("/api/crush/status");
  $("#view").innerHTML = `<div class="row"><h1>Artifact analysis <span class="tag">// CRUSH</span></h1></div>
    <p class="lead small">Open any artifact in <b>Crush Forensics</b> for deep format decoding — SQLite (with WAL, rollback journal and deleted-record recovery), plist / NSKeyedArchiver, Android Binary XML, SEGB, LevelDB, Realm, MMKV, schema-less Protobuf, XML, JSON, logs, images, media and PDF. In DFIR-AIO, use <b>Open in Crush app</b> on a file in the File System or SQLite Databases view. The built-in Preview, Metadata, Registry, Hex and SQL workbench cover most files without it.</p>
    ${st.app && st.app.installed ? `<button class="sm" onclick="crushPick()">Choose a file to open in Crush…</button>` : `<div class="notice">Install Crush from the <a href="#tools">Tools</a> page (or Locate crush.exe), then use <b>Open in Crush app</b> on any file.</div>`}`;
};
async function crushAnalyze(ev, node, name) {
  // in-app Crush engine was removed; open the external Crush Forensics app on the file instead
  await guard(async () => { await api("/api/crush/open", { ev, node, name }); toast("Opening " + name + " in Crush…"); });
}
function crushPick() {
  modal(`<h2>Choose a file to analyze</h2><p class="small dim">Pick it in the File system view (any evidence, including files inside zips, backups and disk images), or give a path inside the case or an evidence folder.</p>
    <div class="row"><button class="primary" onclick="closeModal();go('files')">Go to File system</button></div>
    <label style="margin-top:14px">Or a file path</label>${pathInput("crpath", "file", "")}
    <div class="row" style="margin-top:12px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" onclick="S.crushTarget={path:$('#crpath').value,name:$('#crpath').value.split(/[\\\\/]/).pop()};closeModal();route()">Analyze</button></div>`);
}
const crBody = () => { const t = S.crushTarget; return t.ev ? { ev: t.ev, node: t.node, name: t.name } : { path: t.path }; };
async function crushRun(parser) {
  $("#crview").innerHTML = '<div class="scan"></div><div class="small dim" style="margin-top:8px">Crush is parsing…</div>';
  let r;
  try { r = await api("/api/crush/parse", { ...crBody(), parser, password: $("#crpw")?.value || "" }); }
  catch (e) { $("#crview").innerHTML = `<div class="notice">${esc(e.message)}</div>`; $("#crprops").innerHTML = ""; return; }
  S.crushRes = r;
  if (r.error) { $("#crview").innerHTML = `<div class="notice">${esc(r.error)}</div>${r.trace ? `<details><summary class="small dim">details</summary><pre class="logbox">${esc(r.trace)}</pre></details>` : ""}`; }
  const all = r.all_parsers || [], cand = r.candidates || [];
  $("#crparser").innerHTML = `<option value="">Auto-detect parser</option>` + (cand.length ? `<optgroup label="Accepts this file">${cand.map(p => `<option ${p === r.parser && parser ? "selected" : ""}>${esc(p)}</option>`).join("")}</optgroup>` : "") +
    `<optgroup label="Force a parser">${all.filter(p => !cand.includes(p)).map(p => `<option ${p === r.parser && parser ? "selected" : ""}>${esc(p)}</option>`).join("")}</optgroup>`;
  const isDb = /SQLite database|SQLite WAL|rollback/.test(r.parser || "");
  $("#crrecover").style.display = isDb ? "" : "none"; $("#crsql").style.display = /SQLite database/.test(r.parser || "") ? "" : "none";
  S.lensHint = `${S.crushTarget.name} ${r.parser || ""}`;
  $("#crprops").innerHTML = `<h3>Properties</h3><div class="kv small">${r.parser ? `<div class="k">Parser</div><div><b>${esc(r.parser)}</b></div><div class="k">Viewer</div><div>${esc(r.viewer)}</div>` : ""}${r.size != null ? `<div class="k">Size</div><div>${human(r.size)}</div>` : ""}
      ${Object.entries(r.metadata || {}).map(([k, v]) => `<div class="k">${esc(k)}</div><div class="wrap">${esc(v)}</div>`).join("")}</div>
    ${(r.sub_nodes || []).length ? `<h3 style="margin-top:14px">Contains · ${r.sub_nodes.length}</h3><div class="small mono wrap">${r.sub_nodes.slice(0, 80).map(esc).join("<br>")}</div>` : ""}
    <p class="small dim" style="margin-top:14px">Decoded by Crush (kalink0/crush-forensics, Apache-2.0). Hover numbers for timestamp readings.</p>`;
  if (!r.error) crushRender(r);
}
function crushRender(r) {
  const el = $("#crview");
  const raw = S.crushTarget.ev ? `/api/fs/raw?ev=${S.crushTarget.ev}&node=${encodeURIComponent(S.crushTarget.node)}&name=${encodeURIComponent(S.crushTarget.name)}` : "";
  if (r.tables && r.tables.length) return crushTables(r.tables, el);
  if (r.viewer === "hex") { const b = r.data?.hex_b64 ? atob(r.data.hex_b64) : ""; el.innerHTML = `<div class="small dim" style="margin-bottom:6px">${num(r.data?.__bytes__ || 0)} bytes${(r.data?.__bytes__ || 0) > 65536 ? " (first 64 KiB shown)" : ""}</div><pre class="logbox hex" style="max-height:72vh">${esc(hexdumpStr(b))}</pre>`; return; }
  if ((r.viewer === "image" || r.viewer === "media" || r.viewer === "pdf") && raw) {
    el.innerHTML = (r.viewer === "image" ? `<img src="${raw}" class="detail-img" style="max-height:60vh">` : r.viewer === "pdf" ? `<iframe src="${raw}" class="report"></iframe>` : `<video src="${raw}" controls class="detail-img"></video>`) + `<h3 style="margin-top:12px">Decoded structure</h3>` + jsonTree(r.data);
    return;
  }
  const extra = r.viewer === "abx" && r.data?.xml_str ? `<div class="tabs"><button class="on" onclick="this.parentElement.nextElementSibling.style.display='';this.parentElement.nextElementSibling.nextElementSibling.style.display='none'">Tree</button><button onclick="this.parentElement.nextElementSibling.style.display='none';this.parentElement.nextElementSibling.nextElementSibling.style.display=''">XML</button></div>` : "";
  el.innerHTML = `<div class="row" style="margin-bottom:8px"><input placeholder="Find in tree…" oninput="jtFind(this.value)" style="max-width:300px"><button class="sm ghost" onclick="document.querySelectorAll('#crview details').forEach(d=>d.open=true)">Expand all</button><button class="sm ghost" onclick="document.querySelectorAll('#crview details').forEach((d,i)=>d.open=i<1)">Collapse</button></div>${extra}
    <div class="jtree">${jsonTree(r.viewer === "abx" && r.data?.tree ? r.data.tree : r.data)}</div>${r.viewer === "abx" && r.data?.xml_str ? `<pre class="logbox" style="display:none;max-height:70vh">${esc(r.data.xml_str)}</pre>` : ""}`;
}
function hexdumpStr(b) { let o = ""; for (let i = 0; i < b.length; i += 16) { const c = b.slice(i, i + 16); o += i.toString(16).padStart(8, "0") + "  " + [...c].map(x => x.charCodeAt(0).toString(16).padStart(2, "0")).join(" ").padEnd(47) + "  " + [...c].map(x => { const n = x.charCodeAt(0); return n >= 32 && n < 127 ? x : "."; }).join("") + "\n"; } return o; }
function jsonTree(v, key, depth = 0) {
  const k = key !== undefined ? `<span class="jk">${esc(key)}</span>: ` : "";
  if (v === null || v === undefined) return `<div class="jl">${k}<span class="dim">null</span></div>`;
  if (typeof v === "number") return `<div class="jl">${k}<span class="jn">${v}</span></div>`;
  if (typeof v === "boolean") return `<div class="jl">${k}<span class="jb">${v}</span></div>`;
  if (typeof v === "string") return `<div class="jl">${k}<span class="js">${esc(v.length > 3000 ? v.slice(0, 3000) + "…" : v)}</span></div>`;
  if (v.__bytes__ !== undefined && v.hex !== undefined) return `<div class="jl">${k}<span class="pill">${num(v.__bytes__)} bytes</span> <span class="mono small dim">${esc(v.hex.slice(0, 120))}</span></div>`;
  const ent = Array.isArray(v) ? v.map((x, i) => [i, x]) : Object.entries(v).filter(([kk]) => kk !== "__type__");
  const label = Array.isArray(v) ? `[${v.length}]` : `{${ent.length}}${v.__type__ ? " " + esc(v.__type__) : ""}`;
  if (!ent.length) return `<div class="jl">${k}<span class="dim">${Array.isArray(v) ? "[]" : "{}"}</span></div>`;
  return `<details ${depth < 2 ? "open" : ""}><summary>${k}<span class="dim">${label}</span></summary><div class="jc">${ent.slice(0, 2000).map(([kk, x]) => jsonTree(x, kk, depth + 1)).join("")}</div></details>`;
}
function jtFind(q) { q = q.toLowerCase(); document.querySelectorAll("#crview .jl").forEach(l => { const m = q && l.textContent.toLowerCase().includes(q); l.classList.toggle("hlrow", !!m); if (m) { let p = l.parentElement; while (p && p.id !== "crview") { if (p.tagName === "DETAILS") p.open = true; p = p.parentElement; } } }); }
function crushTables(tables, el, title) {
  S.crTables = tables; S.crTi = Math.min(S.crTi || 0, tables.length - 1);
  const draw = () => {
    const t = tables[S.crTi];
    el.innerHTML = `${title ? `<h3>${esc(title)}</h3>` : ""}<div class="row" style="margin-bottom:8px"><select style="width:auto;max-width:420px" onchange="S.crTi=+this.value;S.crQ='';crushTables(S.crTables,$('#crview'),${title ? JSON.stringify(title).replace(/"/g, "&quot;") : "null"})">${tables.map((x, i) => `<option value="${i}" ${i === S.crTi ? "selected" : ""}>${esc(x.name)} (${num(x.total)})</option>`).join("")}</select>
        <input id="crq" placeholder="Filter rows…" value="${esc(S.crQ || "")}" style="max-width:240px" oninput="S.crQ=this.value;crFilter()"><span class="spacer"></span><button class="sm" onclick="decodeColumnDlg(S.crTables[S.crTi].columns, S.crTables[S.crTi].rows, '${esc(S.crushTarget?.name || "")} '+S.crTables[S.crTi].name)">Decode timestamps…</button>
        <span class="mono dim small">${num(t.rows.length)}${t.total > t.rows.length ? ` of ${num(t.total)}` : ""} rows</span></div>
      ${t.extra && Object.keys(t.extra).length ? `<div class="sumchips" style="margin-bottom:8px">${Object.entries(t.extra).slice(0, 8).map(([k, v]) => `<span>${esc(k)}: <b>${esc(typeof v === "object" ? JSON.stringify(v).slice(0, 80) : v)}</b></span>`).join("")}</div>` : ""}
      <div class="tbl-wrap" style="max-height:68vh"><table class="t" id="crtbl"><tr><th title="Tag a row as evidence">🏷</th>${t.columns.map(c => `<th>${esc(c)}</th>`).join("")}</tr>${t.rows.map((r, ri) => `<tr><td><button class="sm ghost tagbtn" title="Tag this record as evidence" onclick="tagCrushRow(${ri})">🏷</button></td>${(Array.isArray(r) ? r : t.columns.map(c => r[c])).map(v => `<td class="small" title="${esc(typeof v === "object" && v ? JSON.stringify(v).slice(0, 500) : v ?? "")}">${cellHtml(v)}</td>`).join("")}</tr>`).join("")}</table></div>`;
    crFilter();
  };
  draw();
}
function cellHtml(v) { if (v === null || v === undefined) return '<span class="dim">NULL</span>'; if (typeof v === "object") { if (v.__bytes__ !== undefined) return `<span class="pill">${num(v.__bytes__)} B</span> <span class="mono dim">${esc((v.hex || "").slice(0, 47))}</span>`; return esc(JSON.stringify(v).slice(0, 200)); } return esc(String(v).slice(0, 400)); }
function crFilter() { const q = (S.crQ || "").toLowerCase(); document.querySelectorAll("#crtbl tr").forEach((tr, i) => { if (i) tr.style.display = !q || tr.textContent.toLowerCase().includes(q) ? "" : "none"; }); }
async function crushRecover() {
  $("#crview").innerHTML = '<div class="scan"></div><div class="small dim" style="margin-top:8px">Carving freed pages, freeblocks and unallocated space…</div>';
  await guard(async () => {
    const r = await api("/api/crush/recover", crBody());
    if (r.error) { $("#crview").innerHTML = `<div class="notice">${esc(r.error)}</div>`; return; }
    const n = r.tables.reduce((a, t) => a + t.total, 0);
    S.crTi = 0;
    crushTables(r.tables, $("#crview"), `Deleted-record recovery — ${num(n)} item(s)${r.wal ? " · WAL overlay applied" : ""}`);
    if (r.problems?.length) $("#crview").insertAdjacentHTML("afterbegin", `<div class="notice info small">${r.problems.map(esc).join("<br>")}</div>`);
  });
}
function crushToSql() { const t = S.crushTarget; S.sqlPending = t.ev ? { ev: t.ev, node: t.node, label: `${t.ev}: ${t.name}` } : { path: t.path }; go("sql"); }
async function crushOpenApp() { const t = S.crushTarget; await guard(async () => { await api(`/api/tools/crush/launch`, { evidence: t.ev }); toast("Opening Crush"); }); }

// ================================================================ TIMESTAMP LENS (TimeGlyph)
const LENS = { on: (() => { try { return localStorage.getItem("aio_lens") !== "0"; } catch (e) { return true; } })(), cache: new Map(), timer: null, el: null, engine: "" };
const LENS_RE = /^-?\d{9,20}(\.\d+)?$/;
function lensToggle() { LENS.on = !LENS.on; try { localStorage.setItem("aio_lens", LENS.on ? "1" : "0"); } catch (e) { } lensBtn(); if (!LENS.on) lensHide(); toast(LENS.on ? "Timestamp lens on: hover a number" : "Timestamp lens off"); }
function lensBtn() { const b = $("#lensbtn"); if (b) { b.classList.toggle("on", LENS.on); b.title = LENS.on ? "Timestamp lens ON — hover any number to decode it (click to turn off)" : "Timestamp lens OFF"; } }
function lensHide() { if (LENS.el) LENS.el.style.display = "none"; }
document.addEventListener("mouseover", e => {
  if (!LENS.on) return;
  const el = e.target.closest("td, .fv, .jn, .js, .tcell, .mono");
  clearTimeout(LENS.timer);
  if (!el || el.closest("#lens")) return;
  const txt = (el.textContent || "").trim().replace(/,/g, "");
  if (!LENS_RE.test(txt)) { lensHide(); return; }
  LENS.timer = setTimeout(() => lensShow(txt, el), 320);
});
document.addEventListener("mousedown", e => { if (!e.target.closest("#lens")) lensHide(); });
async function lensShow(v, anchor) {
  if (!LENS.el) { LENS.el = document.createElement("div"); LENS.el.id = "lens"; document.body.appendChild(LENS.el); }
  const hint = S.lensHint || "";
  const key = v + "|" + hint;
  let r = LENS.cache.get(key);
  if (!r) { try { r = await api(`/api/time/identify?v=${encodeURIComponent(v)}&hint=${encodeURIComponent(hint)}`); LENS.cache.set(key, r); } catch (e) { return; } }
  const now = Date.now() / 1000, rows = (r.readings || []).filter(x => x.rendered).slice(0, 7);
  if (!rows.length) { lensHide(); return; }
  const rect = anchor.getBoundingClientRect();
  LENS.el.innerHTML = `<div class="lh"><b>⏱ ${esc(v)}</b><span class="dim small">${esc(r.engine === "timeglyph" ? "TimeGlyph" : "built-in decoder")}</span></div>
    ${rows.map(x => { const t = (x.instant || 0) / 1e9, plaus = t > 788918400 && t < now + 63072000; return `<div class="lr ${plaus ? "" : "far"}" title="${esc(x.citation || "")}"><span class="ls" style="width:${Math.round((x.score || 0) * 34)}px"></span><span class="mono">${esc((x.rendered || "").replace("T", " ").replace("Z", " UTC"))}</span><span class="ll">${esc(x.label)}</span></div>`; }).join("")}
    <div class="lf small dim">Ranked readings, not a verdict. Dimmed = outside 1995 – now+2y.</div>`;
  LENS.el.style.display = "block";
  const w = 460, x = Math.min(window.innerWidth - w - 12, Math.max(8, rect.left)), below = rect.bottom + 8;
  LENS.el.style.left = x + "px";
  LENS.el.style.top = (below + 260 > window.innerHeight ? Math.max(8, rect.top - LENS.el.offsetHeight - 8) : below) + "px";
}

// ================================================================ COLUMN DECODING
async function decodeColumnDlg(columns, rows, context) {
  const sample = ci => rows.map(r => Array.isArray(r) ? r[ci] : r[columns[ci]]).filter(v => v !== null && v !== undefined && v !== "" && typeof v !== "object" && /^-?\d+(\.\d+)?$/.test(String(v)));
  const numericCols = columns.map((c, i) => [c, i, sample(i).length]).filter(x => x[2]);
  modal(`<div class="row"><h2 style="margin:0">Decode timestamp columns</h2><span class="spacer"></span><button class="ghost" onclick="closeModal()">✕</button></div>
    <p class="small dim">Each numeric column's values are decoded every way a system might have written them (TimeGlyph), and formats are ranked by how many values land on plausible, consistent dates — then by what the database and column name suggest.</p>
    ${numericCols.length ? `<div class="chips" style="margin-bottom:10px">${numericCols.map(([c, i, n]) => `<span class="chip" onclick="decodeColumn(${i})">${esc(c)} <span class="dim">${n}</span></span>`).join("")}<span class="chip on" onclick="decodeAllCols()">Check all</span></div>` : '<div class="notice">No numeric columns in these results.</div>'}
    <div id="dcres"></div>`);
  S._dc = { columns, sample, context };
}
async function decodeColumn(ci, into) {
  const d = S._dc, col = d.columns[ci], vals = d.sample(ci);
  const box = into || $("#dcres");
  if (!into) box.innerHTML = '<div class="scan"></div>';
  const r = await api("/api/time/column", { values: vals.slice(0, 40), context: `${d.context} ${col}`, hint: S.lensHint || "" });
  const top = r.formats[0];
  const html = `<div class="card" style="margin-bottom:10px"><div class="row"><b>${esc(col)}</b><span class="small dim">${r.samples} distinct samples · ${esc(r.engine === "timeglyph" ? "TimeGlyph" : "built-in decoder")}</span><span class="spacer"></span>${top && top.coverage >= 0.8 ? `<span class="pill ok">likely ${esc(top.format_id)}</span>` : '<span class="pill">no clear format</span>'}</div>
    ${r.formats.length ? `<table class="t" style="margin-top:6px"><tr><th>Format</th><th>Plausible</th><th>Range (UTC)</th><th>Example</th><th></th></tr>${r.formats.slice(0, 5).map((f, k) => `<tr><td><b>${esc(f.format_id)}</b><div class="small dim">${esc(f.label)}</div></td><td class="mono">${Math.round(f.coverage * 100)}%</td><td class="mono small">${esc(f.range[0])}<br>${esc(f.range[1])}</td><td class="mono small">${esc(f.examples[0]?.value || "")}<br>→ ${esc((f.examples[0]?.rendered || "").replace("T", " "))}</td><td>${f.sql ? `<button class="sm ${k ? "" : "primary"}" onclick='useTsSql(${JSON.stringify(f.sql)},${JSON.stringify(col)})'>Use in SQL</button>` : ""}</td></tr>`).join("")}</table>` : '<div class="small dim">No format puts these values on plausible dates — probably not a timestamp.</div>'}</div>`;
  if (into) into.insertAdjacentHTML("beforeend", html); else box.innerHTML = html;
}
async function decodeAllCols() { const d = S._dc; const box = $("#dcres"); box.innerHTML = '<div class="scan"></div>'; const tmp = document.createElement("div"); for (const [i] of d.columns.map((c, i) => [i]).filter(([i]) => d.sample(i).length)) await decodeColumn(i, tmp); box.innerHTML = tmp.innerHTML; }
function useTsSql(expr, col) {
  const c = /^[A-Za-z_]\w*$/.test(col) ? col : `"${col}"`;
  const snippet = expr.replace(/\{c\}/g, c) + ` AS ${col.replace(/\W/g, "_")}_utc`;
  closeModal();
  if (S.view === "sql" && $("#sqled")) { sqlInsert(snippet); toast("Conversion inserted at the cursor"); }
  else { navigator.clipboard?.writeText(snippet); toast("SQL conversion copied: " + snippet.slice(0, 60)); }
}
async function launchTimeTool(tool) { await guard(async () => { await api("/api/time/launch", { tool }); toast(tool === "dcode" ? "Opening DCode" : "Opening TimeGlyph Lens — hover any number on screen"); }); }
