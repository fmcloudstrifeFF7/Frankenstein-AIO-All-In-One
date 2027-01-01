/* Evidence tagging (files, GLEAPP media, Crush/SQL records, artifact rows) and the bookmarked evidence report */
"use strict";

const TAG_COLORS = { "Evidence": "green", "Bookmark": "info", "Follow up": "amber", "Exculpatory": "violet", "Not relevant": "" };
const tagPill = t => `<span class="pill ${TAG_COLORS[t] ?? ""} ${t === "Evidence" ? "solid" : ""}">${esc(t)}</span>`;

// ------------------------------------------------------------- generic tag dialog
// payload: body for /api/bookmark (kind + identifying fields); label: what is being tagged (shown to the examiner)
function tagDialog(payload, label, after) {
  S._tagPayload = payload; S._tagAfter = after || null;
  modal(`<h2>Tag as evidence</h2>
    <div class="small dim mono wrap" style="margin-bottom:10px">${esc(label)}</div>
    <label>Tag</label><div class="chips" id="tdtags">${TAGS.map((t, i) => `<span class="chip ${i === 0 ? "on" : ""}" onclick="document.querySelectorAll('#tdtags .chip').forEach(c=>c.classList.remove('on'));this.classList.add('on')">${esc(t)}</span>`).join("")}</div>
    <label>Examiner note</label><textarea id="tdnote" style="min-height:90px" placeholder="Why this matters — e.g. 'Suspect arranges meeting at the warehouse 2 h before the incident'"></textarea>
    <p class="small dim">The item's path in the evidence, the tool that parsed it, its metadata and MD5/SHA-1/SHA-256 (when the file is available) are recorded now and appear in the evidence report. The tag is written to the chain-of-custody log.</p>
    <div class="row" style="margin-top:10px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" id="tdgo" onclick="tagDialogSave()">Tag item</button></div>`);
  setTimeout(() => $("#tdnote")?.focus(), 50);
}
async function tagDialogSave() {
  const tag = document.querySelector("#tdtags .chip.on")?.textContent || "Evidence", note = $("#tdnote").value;
  $("#tdgo").disabled = true; $("#tdgo").textContent = "Hashing & recording…";
  try {
    const r = await api("/api/bookmark", { ...S._tagPayload, tag, note });
    closeModal(); toast(`Tagged as ${tag}${r.hashes?.md5 ? " · MD5 " + r.hashes.md5.slice(0, 12) + "…" : ""}`);
    if (S._tagAfter) S._tagAfter(r);
  } catch (e) { toast(e.message, true); $("#tdgo").disabled = false; $("#tdgo").textContent = "Tag item"; }
}

// file tree: current selection
function tagFile() {
  const ev = S.evidence.find(e => e.id === S.fsEv);
  let display = S.fsSel.node;
  if (ev?.kind === "image") display = "/" + [...(S.fsCrumb || []).slice(1).map(c => c.name), S.fsSel.name].join("/") + `  (${(S.fsCrumb || [])[0]?.name || ""}, inode ${S.fsSel.node.split(":")[1] || ""})`;
  tagDialog({ kind: "file", ev: S.fsEv, node: S.fsSel.node, name: S.fsSel.name, display }, `${S.fsEv}: ${display}`, () => fsTagState());
}
async function fsTagState() {
  const el = $("#fstags"); if (!el || !S.fsSel) return;
  const r = await api(`/api/bookmarks?kind=file&ref=${encodeURIComponent(S.fsEv + "|" + S.fsSel.node)}`);
  el.innerHTML = r.items.map(b => `<span class="chip on" title="${esc(b.note || "")}">${esc(b.tag)}${b.note ? " · " + esc(b.note.slice(0, 40)) : ""} <span style="cursor:pointer" onclick="untag(${b.id},fsTagState)">✕</span></span>`).join("");
}
// GLEAPP media
function tagMedia(id, name) { tagDialog({ kind: "media", g: G.g, id }, `GLEAPP item ${id}: ${name}`, () => galTagState(id)); }
async function galTagState(id) {
  const el = $("#galtags"); if (!el) return;
  const r = await api(`/api/bookmarks?kind=media&ref=${encodeURIComponent(G.g + "|" + id)}`);
  el.innerHTML = r.items.map(b => `<span class="chip on" title="${esc(b.note || "")}">${esc(b.tag)}${b.note ? " · " + esc(b.note.slice(0, 40)) : ""} <span style="cursor:pointer" onclick="untag(${b.id},()=>galTagState(${id}))">✕</span></span>`).join("");
}
// Crush parsed / recovered table row
function tagCrushRow(i) {
  const t = S.crTables[S.crTi], row = t.rows[i], cols = t.columns, tg = S.crushTarget;
  const cells = Array.isArray(row) ? row : cols.map(c => row[c]);
  const parser = S.crushRes?.parser || "parser";
  tagDialog({ kind: "record", ...(tg.ev ? { ev: tg.ev, node: tg.node } : { path: tg.path }), display: tg.ev ? tg.node : tg.path,
    tool: `crush:${/recovery/i.test($("#crview h3")?.textContent || "") ? "deleted-record recovery" : parser}`, table: t.name, columns: cols, row: cells,
    title: `${tg.name} — ${t.name}` }, `${tg.ev || ""} ${tg.name} › ${t.name} › row ${i + 1}`);
}
// SQL workbench result row
function tagSqlRow(i) {
  const r = S.sqlLast, b = S.sqlOpenBody || {};
  tagDialog({ kind: "record", ...(b.ev ? { ev: b.ev, node: b.node } : b.path ? { path: b.path } : {}), display: b.ev ? b.node : (b.path || S.sqlSchema?.label || ""),
    tool: "sql:query", table: "query result", columns: r.columns, row: r.rows[i], query: S.sqlText, title: `${S.sqlSchema?.label || "database"} — query row` },
    `${S.sqlSchema?.label || ""} › row ${i + 1}`);
}
async function untag(id, after) { await guard(async () => { await api("/api/bookmark/remove", { id }); toast("Tag removed"); after && after(); }); }

// artifact rows: edit the note of an existing tag
function editTagNote(tid, rid, tag, note) {
  modal(`<h2>Examiner note — ${esc(tag)}</h2><textarea id="tnote" style="min-height:110px">${esc(note || "")}</textarea>
    <div class="row" style="margin-top:10px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" onclick="saveTagNote(${tid},${rid},${esc(JSON.stringify(tag))})">Save</button></div>`);
}
async function saveTagNote(tid, rid, tag) { await guard(async () => { await api("/api/artifacts/tagnote", { tid, rid, tag, note: $("#tnote").value }); closeModal(); toast("Note saved"); if ($("#artdetail") && !$("#artdetail").classList.contains("hidden")) showArtRow(tid, rid); if (S.view === "report") route(); }); }

// ------------------------------------------------------------- Tagged evidence & report view
VIEWS.report = async () => {
  if (!needCase()) return;
  const R = S.rep || (S.rep = { tags: new Set(TAGS.filter(t => t !== "Not relevant")), filter: "" });
  $("#view").innerHTML = `<div class="row"><h1>Tagged evidence <span class="tag">// BOOKMARKS · NOTES · REPORT</span></h1></div>
    <p class="lead small">Everything tagged anywhere in DFIR-AIO: artifact rows, files in the file tree, GLEAPP media, Crush-parsed and recovered records, and SQL query rows. The report lists each item's source path in the evidence, the tool that parsed it, its metadata and MD5/SHA-1 values.</p>
    <div class="repx"><div style="min-width:0"><div class="row" style="margin-bottom:10px"><div class="chips" id="repchips"></div><span class="spacer"></span><input id="repq" placeholder="Filter…" value="${esc(R.filter)}" style="max-width:220px" oninput="S.rep.filter=this.value;repDraw()"></div><div id="replist"><div class="scan"></div></div></div>
    <div><div class="card"><h3>Evidence report (HTML)</h3>
      <label>Title</label><input id="rtitle" value="${esc(R.title || "Forensic examination — items of evidentiary value")}">
      <label>Include tags</label><div class="chips" id="rtags">${TAGS.map(t => `<span class="chip ${R.tags.has(t) ? "on" : ""}" onclick="this.classList.toggle('on');S.rep.tags.has('${t}')?S.rep.tags.delete('${t}'):S.rep.tags.add('${t}');repDraw()">${esc(t)}</span>`).join("")}</div>
      <label>Group items by</label><select id="rgroup"><option value="tag">Tag</option><option value="category">Artifact category</option><option value="evidence">Evidence item</option></select>
      <label>Summary / findings narrative (optional)</label><textarea id="rsum" style="min-height:90px" placeholder="Blank line = new paragraph">${esc(R.summary || "")}</textarea>
      <label class="chk"><input type="checkbox" id="rthumb" checked> Embed image thumbnails</label>
      <label class="chk"><input type="checkbox" id="rexh" checked> Copy tagged files & media to an exhibits folder (re-hashed)</label>
      <label class="chk"><input type="checkbox" id="rcoc" checked> Append relevant chain-of-custody entries</label>
      <div class="row" style="margin-top:12px"><span class="spacer"></span><button class="primary" id="rgo" onclick="repBuild()">Generate report</button></div></div>
      <div class="card" style="margin-top:12px"><h3>Reports</h3><div id="replist2" class="small dim">…</div></div></div></div>`;
  $("#rgroup").value = R.group || "tag";
  const r = await api("/api/evidence-items"); S.repItems = r.items; repDraw(); repReports();
};
function repDraw() {
  const R = S.rep, q = (R.filter || "").toLowerCase();
  const counts = {}; S.repItems.forEach(i => counts[i.tag] = (counts[i.tag] || 0) + 1);
  $("#repchips").innerHTML = `<span class="small dim">${num(S.repItems.length)} tagged</span> ` + TAGS.filter(t => counts[t]).map(t => `${tagPill(t)}<span class="small mono dim" style="margin-right:6px">${counts[t]}</span>`).join("");
  const items = S.repItems.filter(i => R.tags.has(i.tag) && (!q || JSON.stringify(i).toLowerCase().includes(q)));
  const kindLabel = { artifact: "Artifact", file: "File", media: "Media", record: "Record" };
  $("#replist").innerHTML = items.length ? items.map(i => {
    const src = (i.sources || []).filter(s => s.path).slice(0, 2);
    const flds = Object.entries(i.fields || {}).filter(([k, v]) => v !== "" && v != null).slice(0, 5);
    return `<div class="card repitem"><div class="row" style="flex-wrap:nowrap">${tagPill(i.tag)}<span class="pill">${kindLabel[i.kind] || i.kind}</span><b class="ell" style="flex:1" title="${esc(i.title)}">${esc(i.title)}</b>${toolPill((i.tool || "").split(":")[0])}<span class="mono small dim">${esc(i.evidence)}</span></div>
      ${src.map(s => `<div class="small mono dim wrap"><span class="dim">${esc(s.label)}:</span> ${esc(s.path)}</div>`).join("")}
      ${flds.length ? `<div class="small" style="margin-top:4px">${flds.map(([k, v]) => `<span class="dim">${esc(k)}:</span> ${esc(String(v).slice(0, 120))}`).join(" · ")}</div>` : ""}
      ${i.hashes?.md5 ? `<div class="hash small" style="margin-top:4px">MD5 ${esc(i.hashes.md5)} · SHA1 ${esc(i.hashes.sha1 || "")}</div>` : ""}
      <div class="note-ed"><textarea placeholder="Examiner note…" onchange="repNote('${i.key}',this.value)">${esc(i.note || "")}</textarea></div>
      <div class="row small"><span class="dim">Tagged ${esc(i.ts)} by ${esc(i.examiner)}</span><span class="spacer"></span>
        <select class="sm" style="width:auto" onchange="repRetag('${i.key}',this.value)">${TAGS.map(t => `<option ${t === i.tag ? "selected" : ""}>${esc(t)}</option>`).join("")}</select>
        <button class="sm" onclick="repOpen('${i.key}')">Open</button><button class="sm ghost" onclick="repRemove('${i.key}')">Remove</button></div></div>`;
  }).join("") : '<div class="empty">Nothing tagged with the selected tags yet. Tag items from Artifacts, the File system, Media triage, Artifact analysis or the SQL workbench.</div>';
}
const repItem = k => S.repItems.find(i => i.key === k);
async function repNote(k, note) {
  const i = repItem(k);
  await guard(async () => { if (i.kind === "artifact") await api("/api/artifacts/tagnote", { ...i.ref, tag: i.tag, note }); else await api("/api/bookmark/update", { id: i.ref.bid, note }); i.note = note; toast("Note saved"); });
}
async function repRetag(k, tag) {
  const i = repItem(k);
  await guard(async () => {
    if (i.kind === "artifact") { await api("/api/artifacts/tag", { ...i.ref, tag, note: i.note }); await api("/api/artifacts/tag", { ...i.ref, tag: i.tag, remove: true }); }
    else await api("/api/bookmark/update", { id: i.ref.bid, tag });
    toast(`Re-tagged as ${tag}`); route();
  });
}
async function repRemove(k) {
  const i = repItem(k);
  await guard(async () => { if (i.kind === "artifact") await api("/api/artifacts/tag", { ...i.ref, tag: i.tag, remove: true }); else await api("/api/bookmark/remove", { id: i.ref.bid }); toast("Removed"); S.repItems = S.repItems.filter(x => x !== i); repDraw(); });
}
function repOpen(k) {
  const i = repItem(k);
  if (i.kind === "artifact") return openArtifact(i.ref.tid, i.ref.rid);
  const p = (i.sources[0] || {}).path || "";
  if (i.kind === "media") { go("gallery"); return; }
  if (i.kind === "file" && !/inode/.test(p)) return openInTree(i.evidence, p);
  if (i.kind === "record" && i.evidence) return crushAnalyze(i.evidence, p, p.split("/").pop());
  toast("Open the item from its evidence in the File system view");
}
async function repBuild() {
  const R = S.rep; R.title = $("#rtitle").value; R.summary = $("#rsum").value; R.group = $("#rgroup").value;
  $("#rgo").disabled = true; $("#rgo").textContent = "Hashing & building…";
  try {
    const r = await api("/api/evreport", { tags: [...R.tags], title: R.title, summary: R.summary, group_by: R.group, thumbs: $("#rthumb").checked, exhibits: $("#rexh").checked, custody: $("#rcoc").checked });
    toast("Report generated"); window.open(r.url, "_blank"); repReports();
  } catch (e) { toast(e.message, true); }
  $("#rgo").disabled = false; $("#rgo").textContent = "Generate report";
}
async function repReports() {
  const r = await api("/api/evreport/list");
  $("#replist2").innerHTML = r.reports.length ? r.reports.map(x => `<div class="evrow" style="cursor:default"><div style="flex:1;min-width:0"><a href="${esc(x.url)}" target="_blank">${esc(x.created.replace("T", " "))}</a> <span class="dim">${human(x.size)}${x.exhibits ? ` · ${x.exhibits} exhibits` : ""}</span><div class="hash ell" title="SHA-256 ${esc(x.sha256)}">SHA-256 ${esc(x.sha256)}</div></div><button class="sm ghost" onclick="api('/api/reveal',{path:${esc(JSON.stringify(x.path))}})">Folder</button></div>`).join("") : "No reports yet.";
}
