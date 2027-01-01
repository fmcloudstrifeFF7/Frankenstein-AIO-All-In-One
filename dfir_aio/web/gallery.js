"use strict";
/* Media triage: GLEAPP's review workflow inside DFIR-AIO (works on GLEAPP's own case file) */

const G = { f: { collapse: true, sort: "captured" }, offset: 0, items: [], sel: new Set(), last: null, cur: null };

VIEWS.gallery = async () => {
  if (!needCase()) return;
  await refreshEvidence();
  const r = await api("/api/gleapp/cases");
  if (!r.cases.length) {
    $("#view").innerHTML = `<h1>Media triage <span class="tag">// GLEAPP</span></h1>
      <div class="empty">No GLEAPP case yet.<br><br>${r.installed ? `Run <b>GLEAPP — media triage</b> on an evidence item from <a href="#analyze">Analyze</a>. Its options (key frames, duplicate threshold, screening, known-hash lists, staging, report formats) are all there. The finished case opens here for categorizing, reviewing, flagging, duplicate and similarity review, and exports.` : `Install GLEAPP from the <a href="#tools">Tools</a> page first.`}</div>`;
    return;
  }
  if (!G.g || !r.cases.find(c => c.path === G.g)) { G.g = r.cases[0].path; G.f = { collapse: true, sort: "captured" }; G.sel.clear(); }
  G.cases = r.cases;
  const ov = await api("/api/gleapp/overview?g=" + encodeURIComponent(G.g));
  G.ov = ov; G.cats = Object.fromEntries(ov.categories.map(c => [c.code, c]));
  const f = ov.facets, F = G.f;
  const gc = r.cases.find(c => c.path === G.g);
  const chk = (k, label, n) => `<label class="chk fct"><input type="checkbox" ${F[k] ? "checked" : ""} onchange="G.f.${k}=this.checked;galReload()"> ${label}${n != null ? ` <span class="count">${num(n)}</span>` : ""}</label>`;
  $("#view").innerHTML = `<div class="row"><h1>Media triage <span class="tag">// GLEAPP</span></h1>
      <select style="width:auto;max-width:360px" onchange="G.g=this.value;G.sel.clear();G.f={collapse:true,sort:'captured'};route()">${r.cases.map(c => `<option value="${esc(c.path)}" ${c.path === G.g ? "selected" : ""}>${esc(c.evidence)} — ${esc(c.title)}</option>`).join("")}</select>
      <span class="spacer"></span>
      <div class="menu-wrap"><button class="sm" onclick="this.nextElementSibling.classList.toggle('show')">GLEAPP actions ▾</button><div class="menu">
        <a onclick="galOp('add_source')">Add another evidence source…</a><a onclick="galOp('hashset')">Import known-hash lists…</a>
        <a onclick="galOp('report')">Export report (HTML / CSV / JSON / KML / MD5 / VIC / LAVA)…</a><a onclick="galOp('process')">Re-run processing</a>
        <a onclick="galOp('screen')">Run face / skin screening</a><a onclick="galOp('carve')">Carve a disk image source…</a>
        <a onclick="galAudit()">Audit log</a><a onclick="galGeo()">Geolocated media</a><a onclick="api('/api/gleapp/open',{g:G.g}).then(()=>toast('Opening GLEAPP'))">Open in GLEAPP's own window</a></div></div></div>
    <div class="galx">
      <div class="card facets">
        <input id="galq" placeholder="Path, camera, hash, notes…" value="${esc(F.q || "")}" onkeyup="if(event.key==='Enter'){G.f.q=this.value;galReload()}">
        <label>Sort</label><select onchange="G.f.sort=this.value;galReload()">${[["captured", "Capture date"], ["modified", "Modified"], ["size", "Size"], ["path", "Path"], ["category", "Category"], ["id", "Ingest order"]].map(([k, l]) => `<option value="${k}" ${F.sort === k ? "selected" : ""}>${l}</option>`).join("")}</select>
        <h3 style="margin-top:14px">Show</h3>
        ${chk("collapse", "Collapse duplicates")}${chk("dups", "Only duplicate groups", f.dup_groups)}
        ${chk("hits", '<span class="red">Known-hash hits</span>', f.hits)}${chk("gps", "With GPS", f.gps)}${f.faces != null ? chk("faces", "With faces", f.faces) : ""}${f.errors ? chk("errors", "Processing errors", f.errors) : ""}
        <label>Kind</label><select onchange="G.f.kind=this.value;galReload()"><option value="">All (${num(f.total)})</option><option value="image" ${F.kind === "image" ? "selected" : ""}>Images (${num(f.kinds.image || 0)})</option><option value="video" ${F.kind === "video" ? "selected" : ""}>Videos (${num(f.kinds.video || 0)})</option></select>
        <label>Reviewed</label><select onchange="G.f.reviewed=this.value;galReload()"><option value="">Any</option><option value="no" ${F.reviewed === "no" ? "selected" : ""}>Not reviewed (${num(f.total - f.reviewed)})</option><option value="yes" ${F.reviewed === "yes" ? "selected" : ""}>Reviewed (${num(f.reviewed)})</option></select>
        ${f.origins ? `<label>Origin</label><select onchange="G.f.origin=this.value;galReload()"><option value="">Any</option>${Object.entries(f.origins).map(([k, n]) => `<option value="${k}" ${F.origin === k ? "selected" : ""}>${esc(ov.origins[k] || k)} (${num(n)})</option>`).join("")}</select>` : ""}
        <label>Triage</label><select onchange="G.f.triage=this.value;galReload()"><option value="">Any</option>${Object.entries(ov.triage).map(([k, l]) => `<option value="${k}" ${F.triage === k ? "selected" : ""}>${esc(l)} (${num(f.triage[k] || 0)})</option>`).join("")}</select>
        <h3 style="margin-top:14px">Category</h3>
        <div class="fcat ${F.category == null || F.category === "" ? "on" : ""}" onclick="G.f.category='';galReload()"><span class="sw" style="background:#3a4a55"></span>All<span class="count">${num(f.total)}</span></div>
        ${ov.categories.map(c => `<div class="fcat ${String(F.category) === String(c.code) ? "on" : ""}" onclick="G.f.category=${c.code};galReload()" title="Key ${c.code}"><span class="sw" style="background:${esc(c.color)}"></span><span class="ell" style="flex:1">${c.code} · ${esc(c.name)}</span><span class="count">${num(f.categories[String(c.code)] || 0)}</span></div>`).join("")}
        <h3 style="margin-top:14px">Flags</h3>
        ${ov.flags.map(fl => `<div class="fcat ${String(F.flag) === String(fl.code) ? "on" : ""}" onclick="G.f.flag=G.f.flag==${fl.code}?'':${fl.code};galReload()"><span class="sw" style="background:${esc(fl.color)};border-radius:50%"></span>${esc(fl.name || "Flag " + fl.code)}</div>`).join("") || '<div class="small dim">None yet</div>'}
        <button class="sm ghost" onclick="galAddFlag()">+ New flag</button>
        ${f.hashsets && f.hashsets.length ? `<h3 style="margin-top:14px">Hash lists</h3>${f.hashsets.map(h => `<div class="small"><span class="pill ${h.kind === "known" ? "bad" : "ok"}">${esc(h.kind)}</span> ${esc(h.name)} <span class="dim">${num(h.count)}</span></div>`).join("")}` : ""}
      </div>
      <div style="min-width:0">
        <div class="card selbar" id="selbar"></div>
        <div id="galgrid" class="ggrid"></div>
        <div class="row" style="justify-content:center;margin:12px 0" id="galmore"></div>
      </div>
      <div class="card detail hidden" id="galdetail"></div>
    </div>`;
  galSelbar();
  await galLoad(true);
};
document.addEventListener("click", e => { if (!e.target.closest(".menu-wrap")) document.querySelectorAll(".menu.show").forEach(m => m.classList.remove("show")); });
document.addEventListener("keydown", e => {
  if (S.view !== "gallery" || /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName) || !$("#modal").classList.contains("hidden")) return;
  if (/^[0-9]$/.test(e.key) && G.cats && G.cats[+e.key] && galTargets().length) { e.preventDefault(); galAction("category", +e.key); }
  else if (e.key.toLowerCase() === "r" && galTargets().length) { e.preventDefault(); galAction("reviewed", true); }
  else if (e.key.toLowerCase() === "u" && galTargets().length) { e.preventDefault(); galAction("reviewed", false); }
  else if (e.key === "ArrowRight" || e.key === "ArrowLeft") { const i = G.items.findIndex(x => x.id === G.cur); const n = G.items[i + (e.key === "ArrowRight" ? 1 : -1)]; if (n) { G.sel = new Set([n.id]); galPaintSel(); galDetail(n.id); } }
  else if (e.key.toLowerCase() === "a" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); G.items.forEach(x => G.sel.add(x.id)); galPaintSel(); }
});
function galReload() { G.sel.clear(); galLoad(true); route(); }
async function galLoad(reset) {
  if (reset) { G.offset = 0; G.items = []; }
  const r = await api("/api/gleapp/items", { g: G.g, filters: G.f, offset: G.offset, limit: 150 });
  G.total = r.total; G.items = G.items.concat(r.items); G.offset += r.items.length;
  const html = r.items.map(galTile).join("");
  if (reset) $("#galgrid").innerHTML = html || '<div class="empty" style="grid-column:1/-1">Nothing matches these filters.</div>'; else $("#galgrid").insertAdjacentHTML("beforeend", html);
  $("#galmore").innerHTML = `<span class="mono dim small">${num(G.items.length)} of ${num(G.total)}${G.f.collapse ? " (duplicates collapsed)" : ""}</span>` + (G.items.length < G.total ? ` <button class="sm" onclick="galLoad(false)">Load more</button>` : "");
  galPaintSel();
}
const thumbUrl = it => it.thumb ? `/api/gleapp/thumb?g=${encodeURIComponent(G.g)}&f=${encodeURIComponent(it.thumb)}` : "";
function galTile(it) {
  const cat = G.cats[it.category ?? 5] || {}, col = cat.color || "#3a4a55";
  return `<div class="gtile" data-id="${it.id}" onclick="galClick(event,${it.id})" ondblclick="galDetail(${it.id})" style="--cc:${esc(col)}">
    ${it.thumb ? `<img loading="lazy" src="${thumbUrl(it)}">` : `<div class="nothumb">${it.kind === "video" ? "🎞" : "🖼"}<div class="small dim">${it.error ? "not decodable" : "no thumbnail"}</div></div>`}
    <div class="gbadges">${it.hashset_hit ? `<span class="gb red" title="${esc(it.hashset_hit)}">HASH</span>` : ""}${it.group_size > 1 ? `<span class="gb" title="${it.group_size} copies / visual matches">×${it.group_size}</span>` : ""}${it.kind === "video" ? `<span class="gb cyan">▶ ${it.duration ? Math.round(it.duration) + "s" : ""}</span>` : ""}${it.gps_lat != null ? '<span class="gb amber">GPS</span>' : ""}${it.faces ? `<span class="gb">☺${it.faces}</span>` : ""}</div>
    ${it.reviewed ? '<span class="grev" title="Reviewed">✓</span>' : ""}
    <div class="gflags">${(it.flags || []).map(c => { const fl = G.ov.flags.find(x => x.code === c); return `<span style="background:${esc(fl?.color || "#888")}" title="${esc(fl?.name || "")}"></span>`; }).join("")}</div>
    <div class="gcap"><div class="ell">${esc(it.name)}</div><div class="ell dim">${esc((it.created_dt || "").replace("T", " ").slice(0, 16))}${it.camera ? " · " + esc(it.camera) : ""}</div></div></div>`;
}
function galClick(e, id) {
  if (e.shiftKey && G.last != null) { const ids = G.items.map(x => x.id); const a = ids.indexOf(G.last), b = ids.indexOf(id); ids.slice(Math.min(a, b), Math.max(a, b) + 1).forEach(x => G.sel.add(x)); }
  else if (e.ctrlKey || e.metaKey) { G.sel.has(id) ? G.sel.delete(id) : G.sel.add(id); }
  else { G.sel = new Set([id]); galDetail(id); }
  G.last = id; galPaintSel();
}
function galPaintSel() { document.querySelectorAll(".gtile").forEach(t => t.classList.toggle("sel", G.sel.has(+t.dataset.id))); galSelbar(); }
function galTargets() { return G.sel.size ? [...G.sel] : (G.cur ? [G.cur] : []); }
function galSelbar() {
  const n = G.sel.size; const el = $("#selbar"); if (!el) return;
  el.innerHTML = `<span class="mono small ${n ? "green" : "dim"}">${n ? `${num(n)} selected` : "Click to select · Ctrl/Shift for many · Ctrl+A all loaded"}</span>
    <span class="spacer"></span>
    <select id="selcat" style="width:auto" ${n ? "" : "disabled"} onchange="if(this.value!=='')galAction('category',+this.value);this.value=''"><option value="">Set category…</option>${G.ov.categories.map(c => `<option value="${c.code}">${c.code} · ${esc(c.name)}</option>`).join("")}</select>
    <label class="chk" style="margin:0" title="Categorize every copy and visual match of the selected items, as GLEAPP does"><input type="checkbox" id="withgroup" checked> + duplicates</label>
    <button class="sm" ${n ? "" : "disabled"} onclick="galAction('reviewed',true)">✓ Reviewed <span class="dim">R</span></button><button class="sm" ${n ? "" : "disabled"} onclick="galAction('reviewed',false)">Unreview <span class="dim">U</span></button>
    <select style="width:auto" ${n ? "" : "disabled"} onchange="if(this.value!=='')galAction('triage',this.value==='-'?null:this.value);this.value=''"><option value="">Triage…</option>${Object.entries(G.ov.triage).map(([k, l]) => `<option value="${k}">${esc(l)}</option>`).join("")}<option value="-">Clear triage</option></select>
    <select style="width:auto" ${n && G.ov.flags.length ? "" : "disabled"} onchange="if(this.value!==''){const [c,on]=this.value.split('|');galAction('flag',+c,on==='1')};this.value=''"><option value="">Flag…</option>${G.ov.flags.map(f => `<option value="${f.code}|1">+ ${esc(f.name)}</option><option value="${f.code}|0">− ${esc(f.name)}</option>`).join("")}</select>
    ${n ? `<button class="sm ghost" onclick="G.sel.clear();galPaintSel()">Clear</button>` : ""}`;
}
async function galAction(action, value, on) {
  const ids = galTargets(); if (!ids.length) return;
  await guard(async () => {
    const r = await api("/api/gleapp/action", { g: G.g, action, value, on, ids, with_group: $("#withgroup")?.checked ?? true });
    toast(action === "category" ? `${num(r.count)} file(s) → ${G.cats[value]?.name || value}` : action === "reviewed" ? `${num(r.count)} marked ${value ? "reviewed" : "not reviewed"}` : `${num(r.count)} updated`);
    const keep = new Set(G.sel), cur = G.cur;
    await galLoadKeep(); G.sel = keep; galPaintSel(); if (cur) galDetail(cur);
  });
}
async function galLoadKeep() { const n = Math.max(150, G.items.length); G.offset = 0; G.items = []; const r = await api("/api/gleapp/items", { g: G.g, filters: G.f, offset: 0, limit: n }); G.items = r.items; G.offset = r.items.length; G.total = r.total; $("#galgrid").innerHTML = r.items.map(galTile).join(""); $("#galmore").innerHTML = `<span class="mono dim small">${num(G.items.length)} of ${num(G.total)}</span>` + (G.items.length < G.total ? ` <button class="sm" onclick="galLoad(false)">Load more</button>` : ""); }

async function galDetail(id) {
  G.cur = id;
  const el = $("#galdetail"); el.classList.remove("hidden"); el.innerHTML = '<div class="scan"></div>';
  const d = await api(`/api/gleapp/item?g=${encodeURIComponent(G.g)}&id=${id}`);
  const full = `/api/gleapp/file?g=${encodeURIComponent(G.g)}&id=${id}`;
  const cat = G.cats[d.category ?? 5] || {};
  const raw = d.raw || {};
  const kv = (k, v, cls = "") => v === undefined || v === null || v === "" ? "" : `<div class="fk ${cls}">${k}</div><div class="fv">${esc(v)}</div>`;
  const faces = (d.face_boxes || []).map(b => `<div class="facebox" style="left:${b.x * 100}%;top:${b.y * 100}%;width:${b.w * 100}%;height:${b.h * 100}%" title="face ${(b.score * 100).toFixed(0)}%"></div>`).join("");
  el.innerHTML = `<div class="row"><b class="ell" style="flex:1" title="${esc(d.name)}">${esc(d.name)}</b><button class="ghost sm" onclick="$('#galdetail').classList.add('hidden');G.cur=null">✕</button></div>
    <div class="small dim mono wrap" style="margin:4px 0 8px">${esc(d.orig_path || d.rel_path || d.path)}</div>
    <div class="gprev">${d.kind === "video" ? `<video src="${full}" controls poster="${thumbUrl(d)}"></video>` : `<div style="position:relative;display:inline-block;max-width:100%"><img src="${full}" onerror="this.src='${thumbUrl(d)}'">${faces}</div>`}</div>
    ${d.keyframes.length ? `<div class="kfs">${d.keyframes.map(k => `<img src="/api/gleapp/thumb?g=${encodeURIComponent(G.g)}&f=${encodeURIComponent(k.thumb)}" title="${(+k.ts).toFixed(1)} s">`).join("")}</div>` : ""}
    <div class="row" style="margin:10px 0"><span class="pill" style="border-color:${esc(cat.color)};color:${esc(cat.color)}">${d.category ?? 5} · ${esc(cat.name || "Uncategorized")}</span>${d.reviewed ? `<span class="pill ok">Reviewed${d.reviewed_by ? " by " + esc(d.reviewed_by) : ""}</span>` : '<span class="pill">Not reviewed</span>'}${d.triage ? `<span class="pill info">${esc(G.ov.triage[d.triage] || d.triage)}</span>` : ""}${d.hashset_hit ? `<span class="pill bad">Hash hit: ${esc(d.hashset_hit)}</span>` : ""}</div>
    <div class="row" style="flex-wrap:wrap;margin-bottom:10px"><select style="width:auto" onchange="if(this.value!==''){G.sel=new Set([${id}]);galAction('category',+this.value)}"><option value="">Category…</option>${G.ov.categories.map(c => `<option value="${c.code}">${c.code} · ${esc(c.name)}</option>`).join("")}</select><button class="sm" onclick="G.sel=new Set([${id}]);galAction('reviewed',${d.reviewed ? "false" : "true"})">${d.reviewed ? "Unreview" : "✓ Reviewed"}</button><button class="sm" onclick="galSimilar(${id})">Find similar</button><button class="sm primary" onclick='tagMedia(${id},${esc(JSON.stringify(d.name))})'>🏷 Tag as evidence</button></div>
    <div id="galtags" class="chips" style="margin-bottom:8px"></div>
    <label>Notes</label><textarea id="galnotes" style="min-height:50px">${esc(d.notes || "")}</textarea><button class="sm" style="margin-top:6px" onclick="galSaveNotes(${id})">Save notes</button>
    ${d.group.length > 1 ? `<h3 style="margin-top:14px">Duplicate group · ${d.group.length}</h3><div class="mini">${d.group.map(x => `<div title="${esc(x.orig_path || x.rel_path || "")}" onclick="galDetail(${x.id})" class="${x.id === id ? "on" : ""}">${x.thumb ? `<img src="${thumbUrl(x)}">` : "🖼"}<span class="ell">${esc(x.name)}</span></div>`).join("")}</div>` : ""}
    <div id="galsim"></div>
    <h3 style="margin-top:14px">GLEAPP record</h3>
    <div class="fields">${kv("Kind", d.kind)}${kv("Size", d.size ? human(d.size) + ` (${num(d.size)} bytes)` : "")}${kv("Dimensions", d.width ? `${d.width} × ${d.height}` : "")}${kv("Duration", d.duration ? d.duration.toFixed(1) + " s" : "")}
      ${kv("Captured (EXIF)", d.created_dt, "cyan")}${kv("Modified", d.mtime ? iso(d.mtime) : "", "cyan")}${kv("Created (FS)", d.ctime ? iso(d.ctime) : "", "cyan")}${kv("Accessed", d.atime ? iso(d.atime) : "", "cyan")}
      ${kv("Camera", d.camera)}${kv("GPS", d.gps_lat != null ? `${(+d.gps_lat).toFixed(6)}, ${(+d.gps_lon).toFixed(6)}` : "", "amber")}${kv("Origin", G.ov.origins[d.origin] || d.origin)}${kv("Faces", d.faces || "")}
      ${kv("MD5", d.md5)}${kv("SHA1", d.sha1)}${kv("SHA256", d.sha256)}${kv("pHash", d.phash)}${kv("Source", d.source)}${kv("Error", d.error, "red")}
      ${raw.hashset_vic ? kv("Project VIC", JSON.stringify(raw.hashset_vic)) : ""}${raw.alt_paths ? kv("Also under", JSON.stringify(raw.alt_paths)) : ""}</div>
    ${d.meta && d.meta.media && Object.keys(d.meta.media).length ? `<h3 style="margin-top:14px">Embedded metadata</h3>${metaTable(d.meta)}` : ""}`;
  galTagState(id);
}
async function galSaveNotes(id) { await guard(async () => { await api("/api/gleapp/action", { g: G.g, action: "notes", ids: [id], value: $("#galnotes").value }); toast("Notes saved"); }); }
async function galSimilar(id) {
  $("#galsim").innerHTML = '<div class="scan" style="margin-top:12px"></div>';
  const r = await api(`/api/gleapp/similar?g=${encodeURIComponent(G.g)}&id=${id}&t=14`);
  $("#galsim").innerHTML = `<h3 style="margin-top:14px">Visually similar · ${r.items.length}</h3>${r.items.length ? `<div class="mini">${r.items.map(x => `<div onclick="galDetail(${x.id})" title="pHash distance ${x.distance}">${x.thumb ? `<img src="${thumbUrl(x)}">` : "🖼"}<span class="ell">${esc(x.name)} · d${x.distance}</span></div>`).join("")}</div><button class="sm" style="margin-top:6px" onclick="G.f={ids:[${[id].concat(r.items.map(x => x.id)).join(",")}],sort:'id'};galReload()">Show these in the grid</button>` : '<div class="small dim">Nothing within the threshold.</div>'}`;
}
async function galAddFlag() {
  const name = prompt("Name for the new flag:"); if (!name) return;
  await guard(async () => { await api("/api/gleapp/action", { g: G.g, action: "add_flag", name, color: ["#e67e22", "#16a085", "#8e44ad", "#c0392b", "#2980b9"][G.ov.flags.length % 5] }); route(); });
}
async function galAudit() {
  const r = await api("/api/gleapp/audit?g=" + encodeURIComponent(G.g));
  modal(`<div class="row"><h2 style="margin:0">GLEAPP audit log</h2><span class="spacer"></span><button class="ghost" onclick="closeModal()">✕</button></div><p class="small dim">Every examiner action recorded in the GLEAPP case (made here or in GLEAPP itself).</p>
    <table class="t">${r.entries.map(a => `<tr><td class="mono small">${iso(a.ts)}</td><td>${esc(a.actor || "")}</td><td><b class="small">${esc(a.action)}</b></td><td class="small wrap">${esc((a.detail || "").slice(0, 300))}</td></tr>`).join("") || '<tr><td class="dim">Empty</td></tr>'}</table>`);
}
async function galGeo() {
  const r = await api("/api/gleapp/geo?g=" + encodeURIComponent(G.g));
  modal(`<div class="row"><h2 style="margin:0">Geolocated media · ${r.points.length}</h2><span class="spacer"></span><button class="ghost" onclick="closeModal()">✕</button></div>
    <p class="small dim">Coordinates only; nothing is sent to an online map. Use GLEAPP's KML report export, or the Artifacts → Locations KML export, for mapping.</p>
    <table class="t">${r.points.map(p => `<tr class="click" onclick="closeModal();galDetail(${p.id})"><td class="mono">${(+p.lat).toFixed(6)}, ${(+p.lon).toFixed(6)}</td><td class="mono small">${esc((p.created_dt || "").replace("T", " "))}</td><td class="small wrap">${esc(p.path)}</td></tr>`).join("")}</table>`);
}
function galOp(op) {
  const gc = G.cases.find(c => c.path === G.g);
  const body = {
    add_source: `<p class="small dim">Ingest another evidence item into this same GLEAPP case, so duplicates and similarity work across both.</p><label>Evidence</label><select id="opev">${S.evidence.filter(e => e.id !== gc.evidence).map(e => `<option value="${e.id}">${e.id} ${esc(e.name)}</option>`).join("")}</select><label class="chk"><input type="checkbox" id="opstage"> Copy media into the case</label>`,
    hashset: `<p class="small dim">Project VIC JSON, CAID, NSRL-style CSV/TXT or a hash list. Files are matched right after import.</p><label>Files (one per line)</label><textarea id="opfiles"></textarea><label>These lists are</label><select id="opkind"><option value="known">known (of interest)</option><option value="known-good">known-good (ignore, e.g. NSRL)</option><option value="other">other</option></select>`,
    report: `<label>Formats</label><div class="chips">${["html", "csv", "json", "kml", "md5", "vic", "lava"].map(f => `<label class="chip"><input type="checkbox" class="opfmt" value="${f}" ${["html", "csv"].includes(f) ? "checked" : ""}> ${f.toUpperCase()}</label>`).join("")}</div>
      <label>Scope</label><select id="opscope"><option value="all">All files</option><option value="categorized">Categorized only</option><option value="uncategorized">Uncategorized only</option><option value="flags">Group by flag</option></select>
      <label class="chk"><input type="checkbox" id="opnomedia"> Leave media out of the HTML report</label><label class="chk"><input type="checkbox" id="opnomaps"> No maps</label><label class="chk"><input type="checkbox" id="opthumbs"> Thumbnails only</label>`,
    process: `<p class="small dim">Re-run hashing, thumbnails, key frames, stacking and hash-set matching.</p><label class="chk"><input type="checkbox" id="opforce"> Force: reprocess files already done</label>`,
    screen: `<p class="small dim">Run GLEAPP's face and skin-tone screening over the case (adds face counts used by the filters).</p>`,
    carve: `<p class="small dim">Carve a disk-image source for deleted media a file-system walk can't reach.</p><label>Source</label><select id="opsrc">${(G.ov.sources || []).map(s => `<option>${esc(s.name)}</option>`).join("")}</select><label class="chk"><input type="checkbox" id="opunalloc" checked> Unallocated space only (recommended)</label>`,
  }[op];
  const titles = { add_source: "Add an evidence source", hashset: "Import known-hash lists", report: "Export GLEAPP report", process: "Re-run processing", screen: "Face / skin screening", carve: "Carve disk image" };
  modal(`<h2>${titles[op]}</h2>${body}<div class="row" style="margin-top:14px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" onclick="galOpRun('${op}')">Run</button></div>`);
}
async function galOpRun(op) {
  const b = { g: G.g, op };
  if (op === "add_source") { b.evidence = $("#opev").value; b.stage = $("#opstage").checked; }
  if (op === "hashset") { b.files = $("#opfiles").value; b.kind = $("#opkind").value; }
  if (op === "report") { b.formats = [...document.querySelectorAll(".opfmt:checked")].map(x => x.value).join(" "); b.scope = $("#opscope").value; b.no_media = $("#opnomedia").checked; b.no_maps = $("#opnomaps").checked; b.thumbs_only = $("#opthumbs").checked; }
  if (op === "process") b.force = $("#opforce").checked;
  if (op === "carve") { b.source = $("#opsrc").value; b.unallocated_only = $("#opunalloc").checked; }
  await guard(async () => { const r = await api("/api/gleapp/job", b); closeModal(); toast(`GLEAPP job #${r.job} started`); go("jobs"); });
}

// ---------------- metadata in the CLIP (AI media search) detail
const _origMediaDetail = typeof mediaDetail === "function" ? mediaDetail : null;
if (_origMediaDetail) {
  window.mediaDetail = async function (k) {
    _origMediaDetail(k);
    const it = S.mediaItems[k];
    if (!it || !it.real) return;
    try {
      const m = await api(`/api/media/meta?path=${encodeURIComponent(it.real)}&name=${encodeURIComponent(it.file.split("/").pop())}`);
      const box = document.querySelector("#modalbox .grid > div:last-child");
      if (box && m.media && Object.keys(m.media).length) box.insertAdjacentHTML("beforeend", `<h3 style="margin-top:14px">Embedded metadata</h3>${metaTable(m)}`);
    } catch (e) { }
  };
}
