"use strict";
/* DFIR-AIO — single-page UI */

const S = { state: null, view: "case", jobs: [], evidence: [], tools: [], timer: null, logTimer: null,
            analyze: { ev: new Set(), mods: {} }, media: { tag: "", min_ai: 0, sort: "ai", ev: "" } };

// ---------------------------------------------------------------- helpers
const $ = (s, el = document) => el.querySelector(s);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const human = n => { n = +n || 0; for (const u of ["B", "KB", "MB", "GB", "TB"]) { if (n < 1024 || u === "TB") return u === "B" ? `${n} B` : `${n.toFixed(1)} ${u}`; n /= 1024; } };
const fmtTime = s => s ? s.replace("T", " ").slice(0, 19) : "";
const dur = (a, b) => { if (!a) return ""; const t = ((b ? new Date(b) : new Date()) - new Date(a)) / 1000; if (t < 60) return `${t.toFixed(0)}s`; if (t < 3600) return `${(t / 60).toFixed(0)}m ${(t % 60).toFixed(0)}s`; return `${(t / 3600).toFixed(0)}h ${((t % 3600) / 60).toFixed(0)}m`; };
const secs = t => { t = +t || 0; const h = Math.floor(t / 3600), m = Math.floor(t % 3600 / 60), s = (t % 60).toFixed(1).padStart(4, "0"); return h ? `${h}:${String(m).padStart(2, "0")}:${s}` : `${m}:${s}`; };

async function api(path, body, method) {
  const opt = { method: method || (body !== undefined ? "POST" : "GET"), headers: {} };
  if (body !== undefined) { opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(body); }
  const r = await fetch(path, opt);
  let j = {};
  try { j = await r.json(); } catch (e) { }
  if (!r.ok) throw new Error(j.error || `${r.status} ${r.statusText}`);
  return j;
}
function toast(msg, err) {
  const d = document.createElement("div");
  d.className = "toast" + (err ? " err" : "");
  d.textContent = msg;
  $("#toasts").appendChild(d);
  setTimeout(() => d.remove(), err ? 8000 : 4000);
}
async function guard(fn) { try { return await fn(); } catch (e) { toast(e.message, true); } }
function modal(html) { $("#modalbox").innerHTML = html; $("#modal").classList.remove("hidden"); }
function closeModal() { $("#modal").classList.add("hidden"); $("#modalbox").innerHTML = ""; }
$("#modal")?.addEventListener("mousedown", e => { if (e.target.id === "modal") closeModal(); });

const ICONS = {
  dashboard: '<rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/>',
  artifacts: '<path d="M4 6h16M4 12h16M4 18h16"/><circle cx="7" cy="6" r="1"/><circle cx="7" cy="12" r="1"/><circle cx="7" cy="18" r="1"/>',
  files: '<path d="M3 6a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><path d="M8 13h8"/>',
  crush: '<path d="M9 3h6l1 4H8z"/><rect x="4" y="7" width="16" height="14" rx="2"/><path d="M8 12h8M8 16h5"/>',
  sql: '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
  gallery: '<rect x="3" y="3" width="8" height="8" rx="1"/><rect x="13" y="3" width="8" height="8" rx="1"/><rect x="3" y="13" width="8" height="8" rx="1"/><path d="m14 17 2 2 4-4"/>',
  case: '<path d="M3 7h18v13H3z"/><path d="M8 7V4h8v3"/><path d="M3 12h18"/>',
  evidence: '<path d="M4 4h10l6 6v10H4z"/><path d="M14 4v6h6"/><path d="M8 15h8M8 18h5"/>',
  acquire: '<rect x="7" y="2" width="10" height="20" rx="2"/><path d="M11 18h2"/><path d="M2 12h3M19 12h3"/>',
  analyze: '<circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/><path d="M8 11h6M11 8v6"/>',
  jobs: '<path d="M4 6h16M4 12h16M4 18h10"/><circle cx="19" cy="18" r="2"/>',
  results: '<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>',
  keychain: '<circle cx="7" cy="9" r="4"/><path d="M10 12l9 9M16 18l2-2M19 21l2-2"/>',
  media: '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="10" r="2"/><path d="m21 17-5-5-9 8"/>',
  transcripts: '<path d="M12 3a3 3 0 0 0-3 3v6a3 3 0 0 0 6 0V6a3 3 0 0 0-3-3z"/><path d="M5 11a7 7 0 0 0 14 0M12 18v3"/>',
  report: '<path d="M6 3h12v18l-6-4-6 4z"/><path d="M9 8h6M9 11h4"/>',
  custody: '<path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z"/><path d="m9 12 2 2 4-4"/>',
  tools: '<path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18l3 3 6.3-6.3a4 4 0 0 0 5.4-5.4l-2.5 2.5-2.4-.6-.6-2.4z"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.6 1.6 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.6 1.6 0 0 0-1.8-.3 1.6 1.6 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.6 1.6 0 0 0-1-1.5 1.6 1.6 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.6 1.6 0 0 0 .3-1.8 1.6 1.6 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.6 1.6 0 0 0 1.5-1 1.6 1.6 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.6 1.6 0 0 0 1.8.3H9a1.6 1.6 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.6 1.6 0 0 0 1 1.5 1.6 1.6 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.6 1.6 0 0 0-.3 1.8V9a1.6 1.6 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.6 1.6 0 0 0-1.5 1z"/>',
  comparison: '<path d="M3 5h8v14H3z"/><path d="M13 5h8v14h-8z"/>',
  ipedingest: '<path d="M12 15V3"/><path d="M7 8l5-5 5 5"/><path d="M4 21h16"/>',
  axiomingest: '<path d="M12 3c4 0 7 1.3 7 3v12c0 1.7-3 3-7 3s-7-1.3-7-3V6c0-1.7 3-3 7-3z"/><path d="M5 6c0 1.7 3 3 7 3s7-1.3 7-3"/>',
};
const NAV = [
  ["dashboard", "Dashboard"], ["case", "Case"], ["evidence", "Evidence"], ["acquire", "Acquire"], ["analyze", "Analyze"], ["jobs", "Jobs"],
  ["sep", "Review"], ["artifacts", "Artifacts"], ["comparison", "Comparison Results"], ["ipedingest", "IPED Results Ingest"], ["axiomingest", "AXIOM Results Ingest"], ["files", "File system"], ["crush", "Artifact analysis"], ["sql", "SQL workbench"], ["gallery", "Media triage (GLEAPP)"],
  ["media", "AI media search"], ["transcripts", "Transcripts"], ["results", "Tool reports"], ["keychain", "Keychain Decrypted DYFYK"], ["report", "Evidence report"], ["custody", "Chain of custody"],
  ["sep", "System"], ["tools", "Tools"], ["settings", "Settings"],
];
const icon = k => `<svg viewBox="0 0 24 24">${ICONS[k] || ""}</svg>`;

function renderNav() {
  const counts = { evidence: S.evidence.length || "", jobs: S.jobs.filter(j => j.status === "running" || j.status === "queued").length || "" };
  $("#navlinks").innerHTML = NAV.map(([k, l]) => k === "sep" ? `<div class="sep">${l.toUpperCase()}</div>` :
    `<a href="#${k}" class="${S.view === k ? "on" : ""}">${icon(k)}<span>${l}</span>${counts[k] ? `<span class="count">${counts[k]}</span>` : ""}</a>`).join("");
  const c = S.state?.case;
  $("#casebar").innerHTML = c ? `<span class="dim">CASE</span><span class="cn">${esc(c.number || "—")}</span><span>${esc(c.name)}</span><span class="cd">${esc(c.path)}</span>`
    : `<span class="dim">NO CASE OPEN</span>`;
  $("#navfoot").innerHTML = `${S.state?.admin ? '<span class="green">● ADMIN</span>' : '<span class="amber">● STANDARD USER</span>'}<br>${esc(S.state?.settings?.examiner || "examiner not set")}`;
}

function go(v) { location.hash = v; }
window.addEventListener("hashchange", route);
async function route() {
  const v = (location.hash || (S.state?.case ? "#dashboard" : "#case")).slice(1).split("/")[0];
  S.view = v;
  clearInterval(S.logTimer);
  renderNav();
  const fn = VIEWS[v] || VIEWS.case;
  try { await fn(); } catch (e) { $("#view").innerHTML = `<div class="notice">${esc(e.message)}</div>`; }
}
function needCase() {
  if (S.state?.case) return true;
  $("#view").innerHTML = `<h1>No case open</h1><p class="lead">Create or open a case first — everything you do is recorded against it.</p><button class="primary" onclick="go('case')">Go to Case</button>`;
  return false;
}

async function refreshState() { S.state = await api("/api/state"); renderNav(); }
async function refreshEvidence() { if (S.state?.case) S.evidence = (await api("/api/evidence")).evidence; }

// ---------------------------------------------------------------- path picking
// The file browser opens in its OWN overlay stacked above any modal, so it never destroys the input
// (Add Evidence, Locate…) it is meant to fill. It resolves a Promise with the chosen path, and pickPath
// writes that into the still-present input afterwards.
async function pickPath(mode, inputId) {
  const el = $("#" + inputId);
  const p = await fileBrowse(mode, el?.value || "");
  if (p && el) { el.value = p; el.dispatchEvent(new Event("change")); }
}
function fileBrowse(mode, start) {
  return new Promise((resolve) => {
    document.getElementById("fbrowse")?.remove();
    const ov = document.createElement("div");
    ov.id = "fbrowse";
    ov.style.cssText = "position:fixed;inset:0;background:rgba(3,6,9,.78);display:flex;align-items:center;justify-content:center;z-index:90;padding:30px";
    document.body.appendChild(ov);
    const done = (val) => { ov.remove(); resolve(val || null); };
    ov.addEventListener("mousedown", e => { if (e.target === ov) done(null); });
    const canFile = mode !== "folder", canFolder = mode !== "file";
    async function render(path) {
      let r;
      try { r = await api("/api/browse?path=" + encodeURIComponent(path || "")); } catch (e) { r = await api("/api/browse?path="); }
      let sel = null;
      ov.innerHTML = `<div class="modal-box" style="max-width:720px" onmousedown="event.stopPropagation()">
        <div class="row"><h2 style="margin:0">Choose ${mode === "folder" ? "a folder" : mode === "file" ? "a file" : "a file or folder"}</h2><span class="spacer"></span><button class="ghost" id="fbx">✕</button></div>
        <div class="mono dim" style="margin:10px 0">${esc(r.path || "This PC")}</div>
        <div class="browser">${r.parent !== null && r.path ? `<div data-up="1">⬑ ..</div>` : ""}
        ${r.entries.map(e => `<div data-p="${esc(e.path)}" data-d="${e.dir ? 1 : 0}" title="${esc(e.path)}">${e.dir ? "📁" : "📄"} <span class="spacer ell">${esc(e.name)}</span><span class="dim small">${e.dir ? "" : human(e.size)}</span></div>`).join("")}</div>
        <div class="small dim" style="margin-top:8px">${canFile ? "Click a file to select it, then “Use selected file” (or double-click it). " : ""}Click a folder to open it.</div>
        <div class="row" style="margin-top:12px">${canFolder && r.path ? `<button class="primary" id="fbfolder">Use this folder</button>` : ""}${canFile ? `<button class="primary" id="fbfile" disabled>Use selected file</button>` : ""}<span class="spacer"></span><button id="fbcancel">Cancel</button></div>`;
      ov.querySelector("#fbx").onclick = () => done(null);
      ov.querySelector("#fbcancel").onclick = () => done(null);
      const ff = ov.querySelector("#fbfolder"); if (ff) ff.onclick = () => done(r.path);
      const fi = ov.querySelector("#fbfile");
      const rows = [...ov.querySelectorAll(".browser div")];
      rows.forEach(d => {
        if (d.dataset.up) { d.onclick = () => render(r.parent); return; }
        if (!d.dataset.p) return;
        const p = d.dataset.p, isDir = d.dataset.d === "1";
        d.onclick = () => {
          if (isDir) { render(p); return; }
          if (!canFile) return;
          sel = p;
          rows.forEach(x => x.classList.remove("sel"));
          d.classList.add("sel");
          if (fi) fi.disabled = false;
        };
        if (!isDir && canFile) d.ondblclick = () => done(p);
      });
      if (fi) fi.onclick = () => { if (sel) done(sel); };
    }
    render(start || "");
  });
}
const pathInput = (id, mode, val = "", ph = "") => `<div class="row" style="flex-wrap:nowrap"><input id="${id}" value="${esc(val)}" placeholder="${esc(ph)}">
  ${mode !== "folder" ? `<button onclick="pickPath('file','${id}')">File…</button>` : ""}${mode !== "file" ? `<button onclick="pickPath('folder','${id}')">Folder…</button>` : ""}</div>`;

// ---------------------------------------------------------------- views
const VIEWS = {};

VIEWS.keychain = async () => {
  if (!needCase()) return;
  const outs = (await api("/api/outputs")).outputs.filter(o => o.module === "keychain");
  if (!outs.length) { $("#view").innerHTML = `<h1>Keychain Decrypted DYFYK</h1><div class="empty">No keychain runs yet. Run <b>Keychain &mdash; DYFYK (iOS) + GrayKey</b> on a Cellebrite or GrayKey extraction from <a href="#analyze">Analyze</a>.</div>`; return; }
  const byEv = {};
  outs.forEach(o => (byEv[o.evidence || "—"] ||= []).push(o));
  $("#view").innerHTML = `<h1>Keychain Decrypted DYFYK <span class="tag">// ${outs.length} RUN(S)</span></h1><p class="lead">Decrypted iOS keychains (DYFYK) and surfaced GrayKey keychains, for review. Contains plaintext secrets &mdash; handle as evidence. Kept out of the Dashboard and Mobile Artifacts on purpose.</p>
    <div class="split">
    <div class="card" style="max-height:78vh;overflow:auto">${Object.entries(byEv).sort((a, b) => a[0].localeCompare(b[0])).map(([ev, list]) => `<h3 style="margin-top:6px">${esc(ev)} ${esc(S.evidence.find(e => e.id === ev)?.name || "")}</h3>` + list.map(o => `<div class="evpick" data-job="${o.job}"><div style="min-width:0"><div class="ell">${esc(o.title)}</div><div class="small dim">${esc(fmtTime(o.ended))} &middot; report</div></div></div>`).join("")).join("")}</div>
    <div id="kcview"><div class="empty">Choose a keychain run on the left.</div></div></div>`;
  $("#view").querySelectorAll("[data-job]").forEach(d => d.onclick = () => {
    $("#view").querySelectorAll("[data-job]").forEach(x => x.classList.remove("on")); d.classList.add("on");
    const o = outs.find(x => x.job == d.dataset.job);
    const head = `<div class="row" style="margin-bottom:10px"><h2 style="margin:0">${esc(o.title)}</h2><span class="spacer"></span>${o.entry ? `<button class="sm" onclick='api("/api/open",{path:${JSON.stringify(o.entry)}})'>Open in browser</button>` : ""}<button class="sm" onclick='api("/api/open",{path:${JSON.stringify(o.outdir)}})'>Output folder</button></div>`;
    $("#kcview").innerHTML = o.entry_url ? head + `<iframe class="report" src="${esc(o.entry_url)}"></iframe>` : head + `<div class="empty">No report found for this run &mdash; see the Output folder.</div>`;
  });
  const first = $("#view").querySelector("[data-job]"); if (first) first.click();
};

VIEWS.case = async () => {
  const c = S.state.case;
  if (!c) {
    const rec = (await api("/api/case/recent")).cases;
    const st = S.state.settings;
    $("#view").innerHTML = `<h1>Start a case <span class="tag">// NEW INVESTIGATION</span></h1>
      <p class="lead">Every action — evidence added, hashes, tool runs, acquisitions — is written to a hash-chained chain-of-custody log inside the case folder. Evidence is referenced in place and never modified.</p>
      <div class="grid g2"><div class="card brk"><h3>New case</h3>
        <div class="grid g2"><div><label>Case number</label><input id="cnum" placeholder="2026-0142"></div><div><label>Case name</label><input id="cname" placeholder="Operation Lantern"></div></div>
        <div class="grid g2"><div><label>Examiner</label><input id="cex" value="${esc(st.examiner)}"></div><div><label>Agency / organisation</label><input id="cag" value="${esc(st.agency)}"></div></div>
        <label>Description</label><textarea id="cdesc" placeholder="Short summary of the matter"></textarea>
        <label>Cases folder</label>${pathInput("croot", "folder", st.cases_root)}
        <div class="row" style="margin-top:16px"><button class="primary" onclick="newCase()">Create case</button></div></div>
      <div class="card"><h3>Open a case</h3>
        ${rec.length ? rec.map(r => `<div class="evpick" onclick='openCase(${JSON.stringify(r.path)})'>${icon("case")}<div><div>${esc(r.name)}</div><div class="mono dim">${esc(r.path)}</div></div></div>`).join("") : '<div class="dim">No recent cases.</div>'}
        <label>Or open a case folder</label>${pathInput("copen", "folder", "")}
        <div class="row" style="margin-top:12px"><button onclick="openCase($('#copen').value)">Open</button></div></div></div>`;
    return;
  }
  await refreshEvidence();
  const jobs = (await api("/api/jobs")).jobs;
  const cus = await api("/api/custody");
  const running = jobs.filter(j => j.status === "running").length, done = jobs.filter(j => j.status === "done" && j.module !== "hash").length;
  $("#view").innerHTML = `<div class="row"><h1>${esc(c.name || c.number)} <span class="tag">// CASE ${esc(c.number)}</span></h1><span class="spacer"></span>
      <button onclick="genReport()">Generate case report</button><button onclick="api('/api/open',{path:${esc(JSON.stringify(c.path))}})">Open case folder</button><button class="ghost" onclick="closeCase()">Close case</button></div>
    <p class="lead">${esc(c.description || "")}</p>
    <div class="grid g4" style="margin-bottom:16px">
      <div class="card stat"><div class="n">${S.evidence.length}</div><div class="l">Evidence items</div></div>
      <div class="card stat"><div class="n">${running}</div><div class="l">Jobs running</div></div>
      <div class="card stat"><div class="n">${done}</div><div class="l">Analyses complete</div></div>
      <div class="card stat"><div class="n" style="color:${cus.intact ? "var(--green)" : "var(--red)"}">${cus.intact ? "INTACT" : "BROKEN"}</div><div class="l">Custody log chain</div></div></div>
    <div class="grid g2"><div class="card"><h3>Case details</h3><div class="kv">
      <div class="k">Examiner</div><div>${esc(c.examiner)}</div><div class="k">Agency</div><div>${esc(c.agency)}</div>
      <div class="k">Created</div><div class="mono">${esc(fmtTime(c.created))}</div><div class="k">Folder</div><div class="mono wrap">${esc(c.path)}</div></div>
      <h3 style="margin-top:18px">Workflow</h3>
      <div class="row"><button onclick="go('acquire')">${icon("acquire")} Acquire a device</button><button onclick="go('evidence')">${icon("evidence")} Add evidence</button><button class="primary" onclick="go('analyze')">${icon("analyze")} Analyze</button></div></div>
      <div class="card"><div class="row"><h3>Recent custody entries</h3><span class="spacer"></span><a href="#custody" class="small">View all</a></div>
      <table class="t">${cus.entries.slice(0, 8).map(e => `<tr><td class="mono dim" style="white-space:nowrap">${esc(fmtTime(e.ts).slice(11))}</td><td><b class="small">${esc(e.action)}</b><div class="small dim wrap">${esc(e.detail).slice(0, 140)}</div></td></tr>`).join("")}</table></div></div>`;
};
async function newCase() {
  await guard(async () => {
    const r = await api("/api/case/new", { number: $("#cnum").value, name: $("#cname").value, examiner: $("#cex").value, agency: $("#cag").value, description: $("#cdesc").value, root: $("#croot").value });
    if (r) { toast("Case created"); await refreshState(); go("evidence"); }
  });
}
async function openCase(p) { await guard(async () => { await api("/api/case/open", { path: p }); await refreshState(); toast("Case opened"); go("dashboard"); route(); }); }
async function closeCase() { await api("/api/case/close", {}); await refreshState(); route(); }
async function genReport() { await guard(async () => { const r = await api("/api/report", {}); toast("Case report saved in the case's exports folder"); await api("/api/open", { path: r.path }); }); }

// ---------------- evidence
VIEWS.evidence = async () => {
  if (!needCase()) return;
  await refreshEvidence();
  const types = S.state.types;
  $("#view").innerHTML = `<div class="row"><h1>Data Sources <span class="tag">// ${S.evidence.length} ITEMS</span></h1><span class="spacer"></span><button onclick="go('process')">Process Evidence…</button><button class="primary" onclick="addEvidenceModal()">+ Add evidence</button></div>
    <p class="lead">Mobile extractions (iOS/Android full file system, iTunes/Finder backups, UFDR, GrayKey/Cellebrite/Magnet zip or tar), computer images (E01, raw/dd, VMDK, VHDX, DMG, AD1), memory images, triage collections and plain folders. Type is detected automatically; correct it if needed.</p>
    ${S.evidence.length ? `<div class="card" style="padding:0"><table class="t"><tr><th>ID</th><th>Item</th><th>Type</th><th>Size</th><th>Integrity</th><th></th></tr>
    ${S.evidence.map(e => `<tr><td class="mono green">${e.id}</td>
      <td><div><b>${esc(e.name)}</b> ${e.source !== "ingested" ? `<span class="pill info">${esc(e.source)}${e.parent ? " · " + esc(e.parent) : ""}</span>` : ""}</div><div class="mono dim wrap">${esc(e.path)}</div>${e.notes ? `<div class="small amber">${esc(e.notes)}</div>` : ""}</td>
      <td><select onchange="setType('${e.id}',this.value)" style="width:auto;max-width:240px">${Object.entries(types).map(([k, v]) => `<option value="${k}" ${k === e.type ? "selected" : ""}>${esc(v)}</option>`).join("")}</select>
        ${e.details?.encrypted ? '<div><span class="pill warn">ENCRYPTED BACKUP</span></div>' : ""}</td>
      <td class="mono">${human(e.size)}</td>
      <td style="max-width:360px">${e.sha256 || e.md5 ? `<div class="hash">${e.md5 ? "MD5 " + esc(e.md5) + "<br>" : ""}${e.sha256 ? "SHA256 " + esc(e.sha256) : ""}</div>` : ""}<div class="small ${e.hash_status === "pending" || e.hash_status === "hashing" ? "amber" : "dim"}">${esc(e.hash_status)}</div></td>
      <td style="white-space:nowrap"><button class="sm primary" onclick="analyzeOne('${e.id}')">Analyze</button> <button class="sm" onclick="launchTool('crush','${e.id}')" title="Browse in Crush">Crush</button> <button class="sm" onclick="api('/api/reveal',{path:${esc(JSON.stringify(e.path))}})">Show</button> <button class="sm ghost" onclick="rehash('${e.id}')" title="Hash again">⟳</button></td></tr>`).join("")}</table></div>`
      : `<div class="empty">No evidence yet.<br><br><button class="primary" onclick="addEvidenceModal()">+ Add evidence</button> &nbsp; <button onclick="go('acquire')">Acquire from a device</button></div>`}`;
};
function addEvidenceModal() {
  const types = S.state.types;
  modal(`<div class="row"><h2 style="margin:0">Add evidence</h2><span class="spacer"></span><button class="ghost" onclick="closeModal()">✕</button></div>
    <label>Evidence file or folder</label>${pathInput("evpath", "both", "", "C:\\Evidence\\iPhone_FFS.zip")}
    <div id="evdetect" style="margin-top:12px"></div>
    <div class="grid g2"><div><label>Display name</label><input id="evname" placeholder="(file name)"></div>
    <div><label>Type</label><select id="evtype"><option value="">(auto-detect)</option>${Object.entries(types).map(([k, v]) => `<option value="${k}">${esc(v)}</option>`).join("")}</select></div></div>
    <label>Notes</label><input id="evnotes" placeholder="Seal number, where it came from…">
    <label class="chk"><input type="checkbox" id="evhash" checked> Hash on ingest (MD5 / SHA1 / SHA256; folders get a per-file manifest)</label>
    <div class="row" style="margin-top:14px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" onclick="addEvidence()">Add to case</button></div>`);
  $("#evpath").addEventListener("change", detectPath);
  $("#evpath").addEventListener("keyup", e => { if (e.key === "Enter") detectPath(); });
}
async function detectPath() {
  const p = $("#evpath").value.trim().replace(/^"|"$/g, "");
  if (!p) return;
  $("#evdetect").innerHTML = '<div class="scan"></div><div class="small dim" style="margin-top:6px">Examining…</div>';
  try {
    const d = await api("/api/detect?path=" + encodeURIComponent(p));
    $("#evtype").value = d.type;
    const c = d.details?.counts;
    $("#evdetect").innerHTML = `<div class="notice info"><b>Detected: ${esc(d.label)}</b> · ${human(d.size)} · ${esc(d.kind)}${c ? `<div class="small" style="margin-top:4px">${c.files} files sampled · iOS markers ${c.ios} · Android ${c.android} · Windows ${c.windows} · media ${c.media}</div>` : ""}${d.details?.encrypted ? '<div class="amber">Encrypted backup — enter the password when you run iLEAPP.</div>' : ""}</div>`;
  } catch (e) { $("#evdetect").innerHTML = `<div class="notice">${esc(e.message)}</div>`; }
}
async function addEvidence() {
  await guard(async () => {
    const r = await api("/api/evidence/add", { path: $("#evpath").value, name: $("#evname").value, type: $("#evtype").value, notes: $("#evnotes").value, hash: $("#evhash").checked });
    if (r) { closeModal(); toast(`${r.evidence.id} added`); route(); }
  });
}
async function setType(id, t) { await guard(async () => { await api(`/api/evidence/${id}/update`, { type: t }); toast(`${id} type updated`); }); }
async function rehash(id) { await guard(async () => { await api(`/api/evidence/${id}/hash`, {}); toast("Hashing queued"); }); }
function analyzeOne(id) { S.analyze.ev = new Set([id]); go("analyze"); }

// ---------------- acquire
VIEWS.acquire = async () => {  // tabs: ios, ufade, android, alex, ftk, velo, bitlocker
  if (!needCase()) return;
  const tab = S.acqTab || "ios";
  $("#view").innerHTML = `<h1>Acquire <span class="tag">// DEVICES & DRIVES</span></h1>
    <p class="lead">Acquisitions are saved inside the case's <span class="mono">acquisitions</span> folder, logged to the chain of custody and added to Evidence automatically when they finish.</p>
    <div class="tabs">${[["ios", "iPhone / iPad"], ["ufade", "UFADE (Apple)"], ["android", "Android (adb)"], ["alex", "ALEX (Android)"], ["ftk", "Drive — FTK Imager"], ["velo", "Live triage — Velociraptor"], ["bitlocker", "BitLocker keys"]].map(([k, l]) => `<button class="${tab === k ? "on" : ""}" onclick="S.acqTab='${k}';route()">${l}</button>`).join("")}</div>
    <div id="acq"></div>`;
  if (tab === "ios") {
    $("#acq").innerHTML = `<div class="grid g2"><div class="card brk"><h3>Connected Apple devices</h3>
      <p class="small dim">Uses pymobiledevice3. Unlock the device and tap <b>Trust</b>. On Windows the Apple Devices app (or iTunes) must be installed for its USB drivers.</p>
      <div class="row"><button onclick="iosScan()">Scan for devices</button></div><div id="iosdev" style="margin-top:12px"></div></div>
      <div class="card"><h3>What you get</h3><p class="small dim">A full logical backup (the same data class as an iTunes/Finder backup): messages, call history, photos, app data that permits backup, health (if encrypted), keychain (if encrypted). It's added as an <b>iOS backup</b> and is ready for iLEAPP, SpecTacular, GLEAPP, Whisper and the AI image index.</p>
      <div class="notice">If the device has a backup password set, the backup is encrypted. iLEAPP can decrypt it when you enter that password at analysis time.</div></div></div>`;
  } else if (tab === "android") {
    $("#acq").innerHTML = `<div class="grid g2"><div class="card brk"><h3>Connected Android devices</h3>
      <p class="small dim">Uses adb. Enable <b>Developer options → USB debugging</b> and accept the RSA prompt on the phone.</p>
      <div class="row"><button onclick="andScan()">Scan for devices</button></div><div id="anddev" style="margin-top:12px"></div></div>
      <div class="card"><h3>What you get</h3><p class="small dim">A logical pull of shared storage (photos, downloads, WhatsApp media, documents), device properties, installed packages, accounts and optionally a bug report. Private app databases under <span class="mono">/data/data</span> need a full file system extraction from a dedicated tool — add that as evidence and run ALEAPP on it.</p></div></div>`;
  } else if (tab === "ufade" || tab === "alex") {
    const T = tab === "ufade" ? { name: "UFADE", who: "Apple devices (iPhone, iPad, Apple Watch)", items: ["Logical (iTunes-style) backup, with optional backup-password brute force", "Logical+ backup: decrypted backup + AFC media + shared app folders + crash reports (TAR)", "Logical+ UFED-style ZIP with .ufd (opens in Physical Analyzer, and here)", "PRFS backup: TAR laid out like the device file system", "Full file system from a jailbroken device", "Unified logs (logarchive), sysdiagnose, developer screenshots"], need: "Install <b>Apple Devices</b> (Microsoft Store) or iTunes for the USB driver. Unlock the device and tap Trust." }
      : { name: "ALEX", who: "Android, FireOS, WearOS and Ubuntu Touch devices over ADB", items: ["Logical extraction of shared storage and app data the device allows", "ADB backup", "UFED-style ZIP with .ufd", "Physical acquisition on rooted / Ubuntu Touch devices", "Device report: properties, packages, accounts"], need: "Enable <b>USB debugging</b> and accept the RSA prompt on the phone. ALEX brings its own adb — close other adb sessions first." };
    const tl = (await api("/api/tools")).tools.find(t => t.id === tab);
    $("#acq").innerHTML = `<div class="grid g2"><div class="card brk"><h3>${T.name}</h3><p class="small dim">${T.who}. ${T.name} runs in its own window; its working folder is set to a new folder inside this case.</p>
      ${tl.installed ? `<label>Session name (optional)</label><input id="guiname" placeholder="e.g. Suspect iPhone"><div class="row" style="margin-top:12px"><button class="primary" onclick="acqGui('${tab}')">Launch ${T.name}</button></div>`
        : `<div class="notice">${T.name} isn't installed. <a href="#tools">Tools → ${esc(tl.name)} → Install</a>${tab === "ufade" ? " (about 1.1 GB)" : ""}.</div>`}
      <div class="notice info" style="margin-top:12px">${T.need}</div></div>
      <div class="card"><h3>What it can acquire</h3><ul class="small">${T.items.map(i => `<li>${i}</li>`).join("")}</ul>
      <p class="small dim">When you close ${T.name}, everything it saved in that folder (backup folders, ZIP/TAR extractions, UFD packages, log archives) is hashed and added to Evidence, ready for iLEAPP/ALEAPP, GLEAPP, the file tree and Crush analysis.</p></div></div>`;
  } else if (tab === "velo") {
    const d = await api("/api/acquire/velociraptor/defaults");
    $("#acq").innerHTML = `${!S.state.admin ? '<div class="notice">Velociraptor live collection needs administrator rights. Use the <b>(Administrator)</b> shortcut.</div>' : ""}
      <div class="grid g2"><div class="card brk"><h3>Collect from this computer</h3><p class="small dim">Runs <span class="mono">velociraptor artifacts collect … --output collection.zip</span> on the machine DFIR-AIO is running on (live response). The collection is added as evidence and imported into Artifacts.</p>
      <label>Artifacts (one per line)</label><textarea id="veloarts" style="min-height:180px">${d.artifacts.join("\n")}</textarea>
      <label>Artifact arguments (optional, one Name=Value per line)</label><textarea id="veloargs" style="min-height:50px"></textarea>
      <label>Name</label><input id="veloname" value="Live triage ${new Date().toISOString().slice(0, 10)}">
      <div class="row" style="margin-top:12px"><span class="spacer"></span><button class="primary" onclick="acqVelo()">Start collection</button></div></div>
      <div class="card"><h3>Importing an existing collection</h3><p class="small dim">An offline-collector ZIP (or its extracted folder) from another machine: add it on the Evidence page — it's recognised as a <b>Velociraptor collection</b> and its results are read into Artifacts.</p><p class="small dim">Password-protected collections hold an inner <span class="mono">data.zip</span>; extract it with the password first.</p></div></div>`;
  } else if (tab === "bitlocker") {
    const tl = (await api("/api/tools")).tools.find(t => t.id === "bitlocker_key_finder");
    await refreshEvidence();
    $("#acq").innerHTML = `<div class="grid g2"><div class="card brk"><h3>Search evidence for BitLocker keys (built in)</h3><p class="small dim">Finds <span class="mono">BitLocker Recovery Key *.txt</span> files, <span class="mono">.BEK</span> startup keys and 48-digit recovery passwords in TXT/CSV/DOCX/XLSX/RTF — <b>directly inside E01/raw images</b> (via The Sleuth Kit, including deleted files), extractions and folders. Passwords are checked with BitLocker's own checksum; valid ones are tried automatically by the Sleuth Kit module on encrypted volumes.</p>
      <label>Evidence</label><select id="blkev">${S.evidence.map(e => `<option value="${e.id}">${e.id} ${esc(e.name)} (${esc(e.details?.label || e.type)})</option>`).join("")}</select>
      <div class="row" style="margin-top:12px"><span class="spacer"></span><button class="primary" onclick="acqBitlocker()">Search for keys</button></div></div>
      <div class="card"><h3>BitLocker Key Finder (North Loop Consulting)</h3><p class="small dim">${esc(tl.description)}</p>
      ${tl.installed ? `<div class="mono small dim wrap">${esc(tl.path)}</div><div class="row" style="margin-top:10px"><button class="primary" onclick="launchTool('bitlocker_key_finder')">Launch as administrator</button></div>`
        : `<div class="notice">Point DFIR-AIO at your copy of <span class="mono">Bitlocker_Key_Finder_v3_3.exe</span>: <button class="sm" onclick="go('tools');setTimeout(()=>locateTool('bitlocker_key_finder'),800)">Locate…</button></div>`}
      <div class="notice info" style="margin-top:10px">It searches folders and mounted drive letters, not image files. To use it on an E01, mount the image read-only first (FTK Imager → Image Mounting, or Arsenal Image Mounter) and choose that drive letter. Windows shows a UAC prompt because it must run as administrator.</div></div></div>`;
  } else {
    const st = S.state;
    $("#acq").innerHTML = `${!st.admin ? '<div class="notice">Imaging physical drives needs administrator rights. Close the app and use <b>Run as administrator</b> on its shortcut. (You can still image an existing image file or convert formats.)</div>' : ""}
      <div class="grid g2"><div class="card brk"><h3>Source</h3>
        <div class="row"><button onclick="ftkDrives()">List drives</button><button class="ghost" onclick="ftkHelp()">FTK Imager help</button></div><div id="ftkdrives" style="margin-top:10px"></div>
        <label>Source (\\\\.\\PHYSICALDRIVEn, a volume like E:, or an image file)</label>${pathInput("ftksrc", "file", "", "\\\\.\\PHYSICALDRIVE1")}
        <h3 style="margin-top:18px">Destination</h3>
        <div class="grid g2"><div><label>Image name</label><input id="ftkname" value="${esc((S.state.case.number || "case") + "_E001")}"></div><div><label>Format</label><select id="ftkfmt"><option value="e01">E01 (EnCase, compressed)</option><option value="raw">Raw (dd)</option></select></div></div>
        <label>Destination folder (blank = case acquisitions folder)</label>${pathInput("ftkdest", "folder", "")}
        <div class="grid g3"><div><label>Segment size</label><input id="ftkfrag" value="2G"></div><div><label>Compression (0-9)</label><input id="ftkcomp" type="number" min="0" max="9" value="6"></div><div><label>Evidence number</label><input id="ftkevn" value="1"></div></div></div>
      <div class="card"><h3>Case metadata (written into the E01)</h3>
        <div class="grid g2"><div><label>Case number</label><input id="ftkcase" value="${esc(S.state.case.number)}"></div><div><label>Examiner</label><input id="ftkex" value="${esc(S.state.case.examiner)}"></div></div>
        <label>Description</label><input id="ftkdesc" placeholder="Seized laptop, Samsung SSD 512GB">
        <label>Notes</label><input id="ftknotes" placeholder="Write-blocker model, seal number…">
        <label class="chk"><input type="checkbox" id="ftkverify" checked> Verify the image after acquisition (re-reads and hashes)</label>
        <label>Extra FTK Imager arguments (optional)</label><input id="ftkextra" placeholder="">
        <div class="row" style="margin-top:16px"><span class="spacer"></span><button class="primary" onclick="ftkImage()">Start imaging</button></div></div></div>`;
  }
};
async function acqGui(tool) { await guard(async () => { const r = await api("/api/acquire/gui", { tool, name: $("#guiname").value }); toast(`${tool.toUpperCase()} opening (job #${r.job}) — close it when finished`); go("jobs"); }); }
async function acqVelo() { await guard(async () => { const r = await api("/api/acquire/velociraptor", { artifacts: $("#veloarts").value, args: $("#veloargs").value, name: $("#veloname").value }); toast(`Collection started (job #${r.job})`); go("jobs"); }); }
async function acqBitlocker() { await guard(async () => { const r = await api("/api/run", { evidence: [$("#blkev").value], modules: [{ id: "bitlocker", options: {} }] }); r.errors.forEach(e => toast(e, true)); if (r.jobs.length) { toast("BitLocker key search started"); go("jobs"); } }); }
async function iosScan() {
  $("#iosdev").innerHTML = '<div class="scan"></div>';
  await guard(async () => {
    const r = await api("/api/acquire/ios/devices");
    $("#iosdev").innerHTML = r.devices.length ? r.devices.map(d => `<div class="card" style="margin-bottom:8px"><div class="row"><div><b>${esc(d.DeviceName || "iOS device")}</b> <span class="pill">${esc(d.ProductType || "")}</span> <span class="pill">iOS ${esc(d.ProductVersion || "?")}</span><div class="mono dim">${esc(d.UniqueDeviceID || d.Identifier || "")} · ${esc(d.ConnectionType || "")}</div></div><span class="spacer"></span>
      <input id="iosname" style="width:180px" placeholder="Name" value="${esc(d.DeviceName || "")}"><button class="primary" onclick='iosBackup(${JSON.stringify(d.UniqueDeviceID || d.Identifier || "")})'>Full backup</button></div></div>`).join("")
      : `<div class="notice">No devices found.${r.raw ? `<pre class="logbox" style="margin-top:8px">${esc(r.raw)}</pre>` : ""}</div>`;
  });
  if ($("#iosdev").innerHTML.includes("scan")) $("#iosdev").innerHTML = "";
}
async function iosBackup(udid) { await guard(async () => { const r = await api("/api/acquire/ios/backup", { udid, name: $("#iosname")?.value }); toast(`Backup started (job #${r.job})`); go("jobs"); }); }
async function andScan() {
  $("#anddev").innerHTML = '<div class="scan"></div>';
  await guard(async () => {
    const r = await api("/api/acquire/android/devices");
    $("#anddev").innerHTML = r.devices.length ? r.devices.map(d => `<div class="card" style="margin-bottom:8px"><div><b>${esc(d.model || d.device || "Android device")}</b> <span class="pill ${d.state === "device" ? "ok" : "warn"}">${esc(d.state)}</span><div class="mono dim">${esc(d.serial)} ${esc(d.product || "")}</div></div>
      ${d.state === "device" ? `<label>Name</label><input id="andname" value="${esc(d.model || "")}"><label>Paths to pull (one per line)</label><textarea id="andpaths">/sdcard/</textarea>
      <label class="chk"><input type="checkbox" id="andbug"> Also capture a bug report (slow, includes system logs and dumpsys)</label>
      <div class="row"><span class="spacer"></span><button class="primary" onclick='andPull(${JSON.stringify(d.serial)})'>Start pull</button></div>` : `<div class="small amber">${d.state === "unauthorized" ? "Accept the USB debugging prompt on the phone, then scan again." : "Device not ready."}</div>`}</div>`).join("")
      : `<div class="notice">No devices found.${r.raw ? `<pre class="logbox" style="margin-top:8px">${esc(r.raw)}</pre>` : ""}</div>`;
  });
  if ($("#anddev").innerHTML.includes("scan")) $("#anddev").innerHTML = "";
}
async function andPull(serial) { await guard(async () => { const r = await api("/api/acquire/android/pull", { serial, name: $("#andname").value, paths: $("#andpaths").value, bugreport: $("#andbug").checked }); toast(`Pull started (job #${r.job})`); go("jobs"); }); }
async function ftkDrives() {
  $("#ftkdrives").innerHTML = '<div class="scan"></div>';
  await guard(async () => {
    const r = await api("/api/acquire/ftk/drives");
    $("#ftkdrives").innerHTML = (r.drives.length ? r.drives.map(d => `<div class="evpick" onclick="$('#ftksrc').value=${esc(JSON.stringify(d.source))}"><span class="mono green">${esc(d.source)}</span><span class="dim">${esc(d.label)}</span></div>`).join("") : "")
      + `<details><summary class="small dim">FTK output</summary><pre class="logbox">${esc(r.raw)}</pre></details>`;
  });
}
async function ftkHelp() { await guard(async () => { const r = await api("/api/acquire/ftk/help"); modal(`<div class="row"><h2 style="margin:0">ftkimager --help</h2><span class="spacer"></span><button class="ghost" onclick="closeModal()">✕</button></div><pre class="logbox">${esc(r.text)}</pre>`); }); }
async function ftkImage() {
  await guard(async () => {
    const r = await api("/api/acquire/ftk/image", { source: $("#ftksrc").value, name: $("#ftkname").value, format: $("#ftkfmt").value, dest: $("#ftkdest").value, frag: $("#ftkfrag").value, compress: $("#ftkcomp").value, evidence_number: $("#ftkevn").value, case_number: $("#ftkcase").value, examiner: $("#ftkex").value, description: $("#ftkdesc").value, notes: $("#ftknotes").value, verify: $("#ftkverify").checked, extra: $("#ftkextra").value });
    toast(`Imaging started (job #${r.job})`); go("jobs");
  });
}

// ---------------- analyze
VIEWS.analyze = async () => {
  if (!needCase()) return;
  await refreshEvidence();
  if (!S.evidence.length) { $("#view").innerHTML = `<h1>Analyze</h1><div class="empty">Add evidence first.<br><br><button class="primary" onclick="go('evidence')">Evidence</button></div>`; return; }
  for (const id of [...S.analyze.ev]) if (!S.evidence.find(e => e.id === id)) S.analyze.ev.delete(id);
  if (!S.analyze.ev.size) S.analyze.ev.add(S.evidence[0].id);
  $("#view").innerHTML = `<h1>Analyze <span class="tag">// CHOOSE EVIDENCE, THEN TOOLS</span></h1>
    <p class="lead">Only the tools that fit the selected evidence type are offered. Each runs as its own process; output lands in the case under <span class="mono">output\\&lt;evidence&gt;\\&lt;tool&gt;_&lt;time&gt;</span>.</p>
    <div class="split">
    <div class="card"><h3>Evidence</h3>${S.evidence.map(e => `<div class="evpick ${S.analyze.ev.has(e.id) ? "on" : ""}" onclick="toggleEv('${e.id}')"><input type="checkbox" ${S.analyze.ev.has(e.id) ? "checked" : ""}><div style="min-width:0"><div class="ell"><span class="mono green">${e.id}</span> ${esc(e.name)}</div><div class="small dim">${esc(e.details?.label || e.type)}</div></div></div>`).join("")}</div>
    <div><div id="mods"><div class="scan"></div></div>
    <div class="row" style="margin-top:14px"><span class="spacer"></span><button class="primary" onclick="runModules()">Run selected</button></div></div></div>`;
  await loadMods();
};
function toggleEv(id) { S.analyze.ev.has(id) ? S.analyze.ev.delete(id) : S.analyze.ev.add(id); route(); }
async function loadMods() {
  const seen = new Map();
  for (const id of S.analyze.ev) {
    for (const m of (await api("/api/modules?evidence=" + id)).modules) if (!seen.has(m.id)) seen.set(m.id, m);
  }
  const mods = [...seen.values()];
  if (!mods.length) { $("#mods").innerHTML = '<div class="empty">No tools apply to this evidence type. Change its type on the Evidence page if detection was wrong.</div>'; return; }
  for (const m of mods) if (!(m.id in S.analyze.mods)) S.analyze.mods[m.id] = m.default && m.ready;
  $("#mods").innerHTML = mods.map(m => `<div class="mod ${S.analyze.mods[m.id] ? "on" : ""}" id="mod-${m.id}">
    <div class="h"><input type="checkbox" ${S.analyze.mods[m.id] ? "checked" : ""} ${m.ready ? "" : "disabled"} onchange="S.analyze.mods['${m.id}']=this.checked;this.closest('.mod').classList.toggle('on',this.checked)">
      <div style="flex:1"><b>${esc(m.name)}</b> ${m.ready ? "" : `<span class="pill warn">${esc(m.tool_name.split(":")[0])} not installed</span> <a href="#tools" class="small">Install</a>`}<div class="small dim">${esc(m.description)}</div></div></div>
    ${m.options.length ? `<div class="opts grid g2">${m.options.map(o => optField(m.id, o)).join("")}</div>` : ""}</div>`).join("");
}
function optField(mid, o) {
  const id = `o-${mid}-${o.key}`, v = o.default ?? "";
  if (o.type === "bool") return `<label class="chk"><input type="checkbox" id="${id}" ${v ? "checked" : ""}> ${esc(o.label)}</label>`;
  if (o.type === "textarea") return `<div style="grid-column:1/-1"><label>${esc(o.label)}</label><textarea id="${id}">${esc(v)}</textarea></div>`;
  if (o.type === "select") return `<div><label>${esc(o.label)}</label><select id="${id}">${o.choices.map(c => `<option ${c === v ? "selected" : ""}>${esc(c)}</option>`).join("")}</select></div>`;
  if (o.type === "path") return `<div style="grid-column:1/-1"><label>${esc(o.label)}</label>${pathInput(id, "both", v)}</div>`;
  return `<div><label>${esc(o.label)}</label><input id="${id}" type="${o.type === "password" ? "password" : o.type === "number" ? "number" : "text"}" value="${esc(v)}"></div>`;
}
async function runModules() {
  const mods = [];
  for (const [mid, on] of Object.entries(S.analyze.mods)) {
    if (!on || !$("#mod-" + mid)) continue;
    const opts = {};
    $("#mod-" + mid).querySelectorAll("[id^='o-" + mid + "-']").forEach(el => { const k = el.id.slice(("o-" + mid + "-").length); opts[k] = el.type === "checkbox" ? el.checked : el.value; });
    mods.push({ id: mid, options: opts });
  }
  if (!mods.length) return toast("Tick at least one tool", true);
  await guard(async () => {
    const r = await api("/api/run", { evidence: [...S.analyze.ev], modules: mods });
    r.errors.forEach(e => toast(e, true));
    if (r.jobs.length) { toast(`${r.jobs.length} job(s) queued`); go("jobs"); }
  });
}

// ---------------- jobs
VIEWS.jobs = async () => {
  if (!needCase()) return;
  const draw = async () => {
    const jobs = (await api("/api/jobs")).jobs;
    S.jobs = jobs; renderNav(); updateJobsBadge();
    const sel = S.jobSel || jobs[0]?.id;
    $("#joblist").innerHTML = jobs.length ? jobs.map(j => `<div class="evpick ${j.id === sel ? "on" : ""}" onclick="S.jobSel=${j.id};S.logOff=0;$('#joblog').textContent='';VIEWS.jobs.draw()">
      <span class="dot ${j.status === "running" ? "run" : "idle"}" style="${j.status === "done" ? "background:var(--green2)" : j.status === "failed" ? "background:var(--red)" : ""}"></span>
      <div style="min-width:0;flex:1"><div class="ell"><span class="mono dim">#${j.id}</span> ${esc(j.title)}</div><div class="small dim">${esc(j.status)} · ${esc(dur(j.started, j.ended))}</div></div>${(j.status==="running"||j.status==="queued")?`<button class="sm danger" title="Terminate this job" onclick="event.stopPropagation();endJob(${j.id})">End task</button>`:""}</div>`).join("") : '<div class="dim">No jobs yet.</div>';
    if (sel) await tailLog(sel);
  };
  VIEWS.jobs.draw = draw;
  $("#view").innerHTML = `<h1>Jobs <span class="tag">// LIVE</span></h1>
    <div class="split">
    <div class="card" id="joblist" style="max-height:75vh;overflow:auto"></div>
    <div class="card"><div class="row" style="margin-bottom:10px"><h3 id="jobtitle" style="margin:0">Log</h3><span class="spacer"></span><span id="jobbtns"></span></div><pre class="logbox" id="joblog" style="max-height:66vh;min-height:300px"></pre></div></div>`;
  S.logOff = 0;
  await draw();
  S.logTimer = setInterval(draw, 2000);
};
async function tailLog(jid) {
  if (S.logJob !== jid) { S.logJob = jid; S.logOff = 0; $("#joblog").textContent = ""; }
  const r = await api(`/api/jobs/${jid}/log?offset=${S.logOff || 0}`);
  const el = $("#joblog");
  const atBottom = el.scrollTop + el.clientHeight >= el.scrollHeight - 30;
  if (r.text) { el.textContent += r.text; if (atBottom) el.scrollTop = el.scrollHeight; }
  S.logOff = r.offset;
  const j = r.job || {};
  $("#jobtitle").textContent = `#${jid} ${j.title || ""}`;
  $("#jobbtns").innerHTML = (r.status === "running" || r.status === "queued" ? `<button class="sm danger" onclick="endJob(${jid})">End task</button>` : "")
    + (j.outdir ? ` <button class="sm" onclick='api("/api/open",{path:${JSON.stringify(j.outdir)}})'>Output folder</button>` : "")
    + (r.status === "done" ? ` <button class="sm primary" onclick="go('results')">Results</button>` : "");
}
async function endJob(jid) {
  try { await api(`/api/jobs/${jid}/cancel`, {}); toast(`Ending task #${jid}\u2026`); }
  catch (e) { toast(e.message || "Could not end task", true); }
  if (VIEWS.jobs && VIEWS.jobs.draw) VIEWS.jobs.draw();
}
function updateJobsBadge() {
  const run = S.jobs.filter(j => j.status === "running").length, q = S.jobs.filter(j => j.status === "queued").length;
  $("#jobsdot").className = "dot " + (run ? "run" : "idle");
  $("#jobstxt").textContent = run ? `${run} running${q ? `, ${q} queued` : ""}` : (q ? `${q} queued` : "No jobs running");
}

// ---------------- results
VIEWS.results = async () => {
  if (!needCase()) return;
  const outs = (await api("/api/outputs")).outputs.filter(o => o.module !== "hash" && o.module !== "keychain");
  if (!outs.length) { $("#view").innerHTML = `<h1>Results</h1><div class="empty">Nothing finished yet. Results from every tool appear here.</div>`; return; }
  const byEv = {};
  outs.forEach(o => (byEv[o.evidence || "—"] ||= []).push(o));
  $("#view").innerHTML = `<h1>Results <span class="tag">// ${outs.length} COMPLETED RUNS</span></h1><p class="lead">Tool reports open inside the app; tables from dissect, Volatility, Chainsaw, YARA, search and inventory are searchable here.</p>
    <div class="split">
    <div class="card" style="max-height:78vh;overflow:auto">${Object.entries(byEv).sort((a, b) => a[0].localeCompare(b[0])).map(([ev, list]) => `<h3 style="margin-top:6px">${esc(ev)} ${esc(S.evidence.find(e => e.id === ev)?.name || "")}</h3>` + list.map(o => `<div class="evpick" data-job="${o.job}"><div style="min-width:0"><div class="ell">${esc(o.title)}</div><div class="small dim">${esc(fmtTime(o.ended))} · ${o.entry ? "report" : o.files.length + " table(s)"}</div></div></div>`).join("")).join("")}</div>
    <div id="resview"><div class="empty">Choose a result on the left.</div></div></div>`;
  $("#view").querySelectorAll("[data-job]").forEach(d => d.onclick = () => {
    $("#view").querySelectorAll("[data-job]").forEach(x => x.classList.remove("on")); d.classList.add("on");
    showResult(outs.find(o => o.job == d.dataset.job));
  });
  const first = $("#view").querySelector("[data-job]"); if (first) first.click();
};
async function showResult(o) {
  const tools = o.module === "gleapp" ? `<button class="sm" onclick='launchTool("gleapp",null,${JSON.stringify(o.outdir + "/gleapp_case")})'>Open GLEAPP gallery</button>` : "";
  let head = `<div class="row" style="margin-bottom:10px"><h2 style="margin:0">${esc(o.title)}</h2><span class="spacer"></span>${tools}
    ${o.entry ? `<button class="sm" onclick='api("/api/open",{path:${JSON.stringify(o.entry)}})'>Open in browser</button>` : ""}<button class="sm" onclick='api("/api/open",{path:${JSON.stringify(o.outdir)}})'>Output folder</button></div>`;
  if (o.module === "whisper") { $("#resview").innerHTML = head + `<div class="notice info">Open <a href="#transcripts">Transcripts</a> to read and search everything Whisper produced.</div>`; return; }
  if (o.module === "clip") { $("#resview").innerHTML = head + `<div class="notice info">Open <a href="#media">Media & AI</a> to search these images in plain English and review AI-generated scores.</div>`; return; }
  if (o.entry_url) { $("#resview").innerHTML = head + `<iframe class="report" src="${esc(o.entry_url)}"></iframe>`; return; }
  if (o.module === "tsk_recover") { $("#resview").innerHTML = head + `<div class="notice info">Recovered files were added as new evidence. Run search, inventory, AI or transcription on them from <a href="#analyze">Analyze</a>.</div>`; return; }
  if (!o.files.length) { $("#resview").innerHTML = head + `<div class="empty">This run produced no tables. See its log on the Jobs page.</div>`; return; }
  $("#resview").innerHTML = head + `<div class="row"><select id="tfile" style="width:auto;min-width:260px">${o.files.map(f => `<option value="${esc(f.path)}">${esc(f.name)}</option>`).join("")}</select>
    <input id="tq" placeholder="Filter rows…" style="max-width:320px"><span class="spacer"></span><span id="tcount" class="mono dim"></span></div><div id="tsum" style="margin-top:10px"></div><div class="tbl-wrap" style="margin-top:10px" id="tbl"></div>
    <div class="row" style="margin-top:8px"><button class="sm" id="tprev">◀ Prev</button><button class="sm" id="tnext">Next ▶</button></div>`;
  let off = 0;
  const load = async () => {
    const r = await api(`/api/table?path=${encodeURIComponent($("#tfile").value)}&offset=${off}&limit=200&q=${encodeURIComponent($("#tq").value)}`);
    $("#tcount").textContent = `${r.total ? off + 1 : 0}–${Math.min(off + 200, r.total)} of ${r.total}`;
    const q = $("#tq").value.trim().toLowerCase();
    const cell = v => { let s = esc(v ?? ""); if (q) s = s.replace(new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi"), m => `<span class="hl">${m}</span>`); return s; };
    $("#tbl").innerHTML = r.rows.length ? `<table class="t"><tr>${r.columns.map(c => `<th>${esc(c)}</th>`).join("")}</tr>${r.rows.map(row => `<tr>${r.columns.map(c => `<td class="small" title="${esc(row[c] ?? "")}">${cell(row[c])}</td>`).join("")}</tr>`).join("")}</table>` : '<div class="empty">No rows.</div>';
  };
  $("#tfile").onchange = () => { off = 0; load(); };
  let t; $("#tq").oninput = () => { clearTimeout(t); t = setTimeout(() => { off = 0; load(); }, 300); };
  $("#tprev").onclick = () => { off = Math.max(0, off - 200); load(); };
  $("#tnext").onclick = () => { off += 200; load(); };
  try { const s = await api("/api/summary?dir=" + encodeURIComponent(o.outdir)); if (Object.keys(s).length) $("#tsum").innerHTML = `<div class="sumchips">${Object.entries(s).map(([k, v]) => `<span>${esc(k.replace(/_/g, " "))}: <b>${esc(typeof v === "object" ? Object.entries(v).slice(0, 8).map(([a, b]) => Array.isArray(v) ? b : `${a} ${b}`).join(", ") : v)}</b></span>`).join("")}</div>`; } catch (e) { }
  await load();
}

// ---------------- media & AI
VIEWS.media = async () => {
  if (!needCase()) return;
  await refreshEvidence();
  const m = S.media;
  $("#view").innerHTML = `<h1>Media & AI <span class="tag">// CLIP ViT-L/14 · UnivFD</span></h1>
    <p class="lead">Describe what you're looking for in plain English (“screenshot of a bank transfer”, “person holding a rifle”, “handwritten note”) and CLIP ranks every indexed photo and video frame. The <b>AI</b> badge is UnivFD's estimate that an image is AI-generated — a lead to verify, not proof.</p>
    <div class="card" style="margin-bottom:14px"><div class="row" style="flex-wrap:nowrap"><input id="msearch" placeholder="Describe the image…" style="font-size:15px;padding:10px 12px"><button class="primary" onclick="mediaSearch()">Search</button></div>
      <div class="row" style="margin-top:12px"><select id="mev" style="width:auto" onchange="S.media.ev=this.value;mediaBrowse()"><option value="">All evidence</option>${S.evidence.map(e => `<option value="${e.id}" ${m.ev === e.id ? "selected" : ""}>${e.id} ${esc(e.name)}</option>`).join("")}</select>
      <select id="msort" style="width:auto" onchange="S.media.sort=this.value;mediaBrowse()"><option value="ai" ${m.sort === "ai" ? "selected" : ""}>Most likely AI-generated first</option><option value="tag" ${m.sort === "tag" ? "selected" : ""}>Strongest tag match first</option><option value="none" ${m.sort === "none" ? "selected" : ""}>Evidence order</option></select>
      <span class="small dim">AI score ≥</span><input type="range" min="0" max="0.95" step="0.05" value="${m.min_ai}" style="width:140px" oninput="$('#maiv').textContent=(+this.value).toFixed(2)" onchange="S.media.min_ai=+this.value;mediaBrowse()"><span id="maiv" class="mono">${m.min_ai.toFixed(2)}</span></div>
      <div class="chips" id="mtags" style="margin-top:12px"></div></div>
    <div class="row" style="margin-bottom:8px"><span id="mhead" class="mono dim"></span></div><div class="mgrid" id="mgrid"><div class="scan"></div></div>`;
  $("#msearch").addEventListener("keyup", e => { if (e.key === "Enter") mediaSearch(); });
  await mediaBrowse();
};
function mediaGrid(items) {
  S.mediaItems = items;
  $("#mgrid").innerHTML = items.length ? items.map((it, k) => {
    const ai = it.ai_score ?? 0, col = ai >= 0.7 ? "var(--red)" : ai >= 0.5 ? "var(--amber)" : "var(--green)";
    const tag = it.tags?.[0];
    return `<div class="mitem" onclick="mediaDetail(${k})"><img loading="lazy" src="${esc(it.thumb_url)}"><span class="ai" style="color:${col}">AI ${(ai * 100).toFixed(0)}%</span>${it.kind === "video" ? `<span class="vid">▶ ${it.t ?? ""}s</span>` : ""}
      <div class="cap"><div class="ell">${esc(it.file.split("/").pop())}</div><div class="ell dim">${it.score !== undefined ? `match ${(it.score * 100).toFixed(1)} · ` : ""}${tag ? esc(tag[0].replace(/^a (photo|screenshot) of (a |an )?/, "")) : ""}</div></div></div>`;
  }).join("") : '<div class="empty" style="grid-column:1/-1">No indexed media. Run <b>AI image index</b> on evidence from the Analyze page.</div>';
}
async function mediaBrowse() {
  const m = S.media;
  await guard(async () => {
    const r = await api(`/api/media?evidence=${m.ev}&tag=${encodeURIComponent(m.tag)}&min_ai=${m.min_ai}&sort=${m.sort}&limit=400`);
    $("#mtags").innerHTML = `<span class="chip ${!m.tag ? "on" : ""}" onclick="S.media.tag='';mediaBrowse()">All</span>` + r.tags.map(([t, n]) => `<span class="chip ${m.tag === t ? "on" : ""}" onclick='S.media.tag=${JSON.stringify(t)};mediaBrowse()'>${esc(t.replace(/^a (photo|screenshot) of (a |an )?/, ""))} <span class="dim">${n}</span></span>`).join("");
    $("#mhead").textContent = `${r.total} item(s)${r.total > r.items.length ? `, showing ${r.items.length}` : ""}`;
    mediaGrid(r.items);
  });
}
async function mediaSearch(similar) {
  const text = $("#msearch")?.value.trim();
  if (!similar && !text) return mediaBrowse();
  $("#mgrid").innerHTML = '<div class="scan" style="grid-column:1/-1"></div><div class="small dim" style="grid-column:1/-1">Searching… (the first search loads CLIP, which can take a little while)</div>';
  await guard(async () => {
    const body = similar ? { op: "similar", dir: similar.dir, i: similar.i, evidence: S.media.ev } : { op: "text", text, evidence: S.media.ev };
    let r;
    try { r = await api("/api/media/search", body); } catch (e) { await mediaBrowse(); throw e; }
    $("#mhead").textContent = similar ? `Images most similar to ${similar.file.split("/").pop()}` : `Best matches for “${text}”`;
    mediaGrid(r.items);
  });
}
function mediaDetail(k) {
  const it = S.mediaItems[k];
  modal(`<div class="row"><h2 style="margin:0" class="ell">${esc(it.file.split("/").pop())}</h2><span class="spacer"></span><button class="ghost" onclick="closeModal()">✕</button></div>
    <div class="grid" style="grid-template-columns:1fr 320px;margin-top:12px"><img src="${esc(it.real && it.kind === "image" ? "/evfile?path=" + encodeURIComponent(it.real) : it.thumb_url)}" onerror="if(this.src.indexOf('/case/')<0)this.src=${esc(JSON.stringify(it.thumb_url))}" style="width:100%;max-height:60vh;object-fit:contain;background:#05080B;border-radius:6px">
    <div><div class="kv"><div class="k">Evidence</div><div class="mono">${esc(it.evidence)}</div><div class="k">Path</div><div class="mono wrap small">${esc(it.file)}</div>
      <div class="k">Kind</div><div>${esc(it.kind)}${it.t !== undefined && it.t !== null ? ` @ ${it.t}s` : ""}</div><div class="k">Size</div><div>${it.w}×${it.h}</div>
      <div class="k">AI-generated</div><div><b style="color:${it.ai_score >= .5 ? "var(--amber)" : "var(--green)"}">${(it.ai_score * 100).toFixed(1)}%</b> <span class="small dim">UnivFD</span></div>
      ${it.score !== undefined ? `<div class="k">Search match</div><div>${(it.score * 100).toFixed(1)}</div>` : ""}</div>
      <h3 style="margin-top:14px">Auto-tags</h3>${(it.tags || []).map(t => `<div class="small">${esc(t[0])} <span class="mono green">${(t[1] * 100).toFixed(0)}%</span></div>`).join("") || '<div class="dim small">none</div>'}
      <div class="row" style="margin-top:16px"><button class="primary" onclick='closeModal();mediaSearch(${JSON.stringify({ dir: it.dir, i: it.i, file: it.file })})'>Find similar</button></div></div></div>`);
}

// ---------------- transcripts
VIEWS.transcripts = async () => {
  if (!needCase()) return;
  $("#view").innerHTML = `<h1>Transcripts <span class="tag">// WHISPER LARGE-V3-TURBO</span></h1>
    <p class="lead">Speech from voice notes, call recordings and videos, transcribed offline. Verify important passages against the original audio — speech recognition makes mistakes, especially with names, accents and noise.</p>
    <div class="row" style="margin-bottom:14px;flex-wrap:nowrap"><input id="trq" placeholder="Search spoken words or file names…"><button onclick="loadTranscripts()">Search</button></div><div id="trlist"><div class="scan"></div></div>`;
  $("#trq").addEventListener("keyup", e => { if (e.key === "Enter") loadTranscripts(); });
  await loadTranscripts();
};
async function loadTranscripts() {
  const q = $("#trq").value.trim();
  const r = await api("/api/transcripts?q=" + encodeURIComponent(q));
  const hl = s => { s = esc(s); if (q) s = s.replace(new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi"), m => `<span class="hl">${m}</span>`); return s; };
  $("#trlist").innerHTML = r.transcripts.length ? r.transcripts.map(t => `<div class="card" style="margin-bottom:10px">
    <div class="row"><span class="mono green">${esc(t.evidence)}</span><b class="wrap" style="flex:1">${hl(t.file)}</b><span class="pill info">${esc(t.language)} ${(t.language_probability * 100).toFixed(0)}%</span><span class="pill">${secs(t.duration)}</span><button class="sm" onclick='api("/api/reveal",{path:${esc(JSON.stringify(t.srt_path))}})'>SRT file</button></div>
    <details style="margin-top:8px" ${q ? "open" : ""}><summary class="small">${hl(t.text.slice(0, 260))}${t.text.length > 260 ? "…" : ""}${!t.text ? '<span class="dim">(no speech detected)</span>' : ""}</summary>
    <div style="margin-top:8px">${t.segments.map(s => `<div class="seg"><span class="ts">${secs(s.start)}–${secs(s.end)}</span><span>${hl(s.text)}</span></div>`).join("")}</div></details></div>`).join("")
    : `<div class="empty">${q ? "No matches." : "No transcripts yet. Run <b>Transcribe audio/video</b> from the Analyze page."}</div>`;
}

// ---------------- custody
VIEWS.custody = async () => {
  if (!needCase()) return;
  const r = await api("/api/custody");
  $("#view").innerHTML = `<div class="row"><h1>Chain of custody <span class="tag">// ${r.entries.length} ENTRIES</span></h1><span class="spacer"></span><button onclick="genReport()">Export case report</button></div>
    <p class="lead">Each entry stores the SHA-256 of itself plus the previous entry. Changing or deleting any record breaks every hash after it.</p>
    <div class="notice ${r.intact ? "info" : ""}">${r.intact ? "✔ Chain verified intact." : `✖ Chain broken at entry ${r.broken_at}. The case database was altered outside this program.`}</div>
    <div class="card" style="padding:0"><table class="t"><tr><th>Time</th><th>Examiner</th><th>Action</th><th>Detail</th><th>Entry hash</th></tr>
    ${r.entries.map(e => `<tr><td class="mono" style="white-space:nowrap">${esc(fmtTime(e.ts))}</td><td>${esc(e.examiner)}</td><td><b class="small">${esc(e.action)}</b></td><td class="small wrap">${esc(e.detail)}</td><td class="hash">${esc(e.hash.slice(0, 20))}…</td></tr>`).join("")}</table></div>`;
};

// ---------------- tools
VIEWS.axiomingest = async () => {
  if (!needCase()) return;
  await refreshEvidence();
  const evopts = S.evidence.map(e => `<option value="${e.id}">${esc(e.id)} — ${esc(e.name)}</option>`).join("");
  $("#view").innerHTML = `<h1>AXIOM Results Ingest <span class="tag">// VALIDATION TESTING · MANUAL</span></h1>
    <p class="lead">Optional. Pull a Magnet AXIOM <b>portable case</b> into this case to compare its artifacts against the open-source tools in Comparison Results — a commercial yardstick for validation. Reads <span class="mono">Case.mfdb</span> directly (artifacts, parsed values, and media MD5/SHA1); run it only when you want to validate. Point at the AXIOM portable case folder (the one holding <span class="mono">Case Files\\Case.mfdb</span>).</p>
    <div class="card" style="max-width:760px">
      <label>AXIOM portable case folder</label>
      <div class="row" style="gap:8px"><input id="axpath" placeholder="e.g. H:\\CTF\\Axiom Portable Case" style="flex:1"><button class="sm" onclick="pickPath('folder','axpath')">Browse…</button></div>
      <label style="margin-top:12px">Attach to evidence item</label>
      <select id="axev">${evopts || '<option value="">(add evidence first)</option>'}</select>
      <div class="row" style="margin-top:16px"><button class="primary" onclick="axiomIngest(this)">Ingest AXIOM case</button></div>
      <div class="small" style="margin-top:6px;opacity:.75;font-style:italic">For Validation Purposes Only</div>
      <div id="axmsg" class="small dim" style="margin-top:12px">Large AXIOM cases (hundreds of thousands of hits) can take a couple of minutes to parse.</div>
    </div>`;
};
async function axiomIngest(btn) {
  const path = ($("#axpath").value || "").trim(), ev = $("#axev").value || "";
  if (!path) return toast("Pick the AXIOM portable case folder", true);
  btn.disabled = true; const old = btn.textContent; btn.textContent = "Ingesting…";
  $("#axmsg").textContent = "Reading Case.mfdb and importing… this can take a couple of minutes for large cases.";
  try {
    const r = await api("/api/axiom/ingest", { path, evidence: ev });
    $("#axmsg").innerHTML = `&#10003; Imported <b>${r.rows}</b> hit(s) across ${r.tables} artifact table(s). Comparison index refreshed — ${r.corroborated || 0} value(s) found by 2+ tools. <a href="#comparison">Open Comparison Results</a> · <a href="#artifacts">Artifacts</a>`;
    toast(`AXIOM ingested — ${r.rows} hits`);
  } catch (e) { $("#axmsg").textContent = ""; toast(e.message, true); }
  btn.disabled = false; btn.textContent = old;
}
VIEWS.ipedingest = async () => {
  if (!needCase()) return;
  await refreshEvidence();
  const evopts = S.evidence.map(e => `<option value="${e.id}">${esc(e.id)} — ${esc(e.name)}</option>`).join("");
  $("#view").innerHTML = `<h1>IPED Results Ingest <span class="tag">// MANUAL IMPORT</span></h1>
    <p class="lead">Pull results from an IPED case you processed outside Frankenstein into this case. They land in the results browser and feed the Comparison Results tab, credited to IPED. Point at the IPED output folder (the one holding <span class="mono">FileList.csv</span> or a <span class="mono">case</span> subfolder); IPED must have had <b>File List CSV</b> enabled.</p>
    <div class="card" style="max-width:760px">
      <label>IPED output folder</label>
      <div class="row" style="gap:8px"><input id="ipedpath" placeholder="e.g. D:\\cases\\iped_out  (contains FileList.csv)" style="flex:1"><button class="sm" onclick="pickPath('folder','ipedpath')">Browse…</button></div>
      <label style="margin-top:12px">Attach to evidence item</label>
      <select id="ipedev">${evopts || '<option value="">(add evidence first)</option>'}</select>
      <div class="row" style="margin-top:16px"><button class="primary" onclick="ipedIngest(this)">Ingest IPED results</button></div>
      <div id="ipedmsg" class="small dim" style="margin-top:12px">Large cases (hundreds of thousands of items) can take a minute.</div>
    </div>`;
};
async function ipedIngest(btn) {
  const path = ($("#ipedpath").value || "").trim(), ev = $("#ipedev").value || "";
  if (!path) return toast("Pick the IPED output folder", true);
  btn.disabled = true; const old = btn.textContent; btn.textContent = "Ingesting…";
  $("#ipedmsg").textContent = "Reading FileList.csv and importing… this can take a minute.";
  try {
    const r = await api("/api/iped/ingest", { path, evidence: ev });
    $("#ipedmsg").innerHTML = `&#10003; Imported <b>${r.rows}</b> item(s) across ${r.tables} table(s). Comparison index refreshed — ${r.corroborated || 0} value(s) now found by 2+ tools. <a href="#comparison">Open Comparison Results</a> · <a href="#artifacts">Artifacts</a>`;
    toast(`IPED ingested — ${r.rows} items`);
  } catch (e) { $("#ipedmsg").textContent = ""; toast(e.message, true); }
  btn.disabled = false; btn.textContent = old;
}
VIEWS.comparison = async () => {
  if (!needCase()) return;
  $("#view").innerHTML = `<h1>Comparison Results <span class="tag">// CROSS-TOOL VALIDATION</span></h1>
    <p class="lead">Values &mdash; file hashes, device serials, accounts, IPs, SIDs &mdash; that two or more tools independently reported on this evidence. Each row shows how many tools agree and which, so convergence becomes an explicit number (your free stack validating itself, and high-end tools like IPED). Updates as new tools are run on the case; click Rebuild to recompute now.</p>
    <div class="row" style="gap:8px;margin-bottom:10px;align-items:center;flex-wrap:wrap">
      <input id="cmpq" placeholder="search value or tool…" oninput="cmpRender()" style="flex:1;min-width:180px">
      <select id="cmpmin" onchange="cmpRender()"><option value="2">2+ tools</option><option value="3">3+ tools</option><option value="4">4+ tools</option></select>
      <select id="cmptype" onchange="cmpRender()"><option value="">all types</option></select>
      <button class="sm" onclick="cmpRebuild(this)">&#x21bb; Rebuild index</button>
    </div>
    <div id="cmpmeta" class="small dim" style="margin-bottom:6px"></div>
    <div class="card" style="padding:0;max-height:70vh;overflow:auto"><div id="cmptbl"></div></div>`;
  try { S.cmp = await api("/api/comparison"); } catch (e) { S.cmp = { items: [], types: [] }; }
  $("#cmptype").innerHTML = '<option value="">all types</option>' + (S.cmp.types || []).map(t => `<option value="${esc(t)}">${esc(t)}</option>`).join("");
  cmpRender();
};
function cmpRender() {
  const d = S.cmp; if (!d) return;
  const q = ($("#cmpq").value || "").toLowerCase(), mt = +($("#cmpmin").value || 2), typ = $("#cmptype").value || "";
  const rows = (d.items || []).filter(i => i.tools >= mt && (!typ || i.type === typ) &&
    (!q || (i.value || "").toLowerCase().includes(q) || (i.tool_list || "").toLowerCase().includes(q)));
  $("#cmpmeta").textContent = `${rows.length} corroborated value(s)` + (d.items && d.items.length ? "" : " — run tools and Rebuild to populate");
  $("#cmptbl").innerHTML = rows.length ? `<table class="t"><tr><th>Value</th><th>Type</th><th>Tools</th><th>Found by</th><th>Records</th></tr>` +
    rows.slice(0, 2000).map(i => `<tr><td class="mono small" title="${esc(i.value)}">${esc((i.value || "").slice(0, 72))}</td><td class="small">${esc(i.type)}</td><td><b>${i.tools}</b></td><td class="small">${esc((i.tool_list || "").replace(/,/g, ", "))}</td><td class="small dim">${i.refs}</td></tr>`).join("") + `</table>`
    : '<div class="empty">No values corroborated by 2+ tools yet. Run more tools on this evidence, then click Rebuild.</div>';
}
async function cmpRebuild(btn) {
  btn.disabled = true; const old = btn.innerHTML; btn.textContent = "Rebuilding…";
  try {
    const r = await api("/api/comparison/rebuild", {});
    S.cmp = await api("/api/comparison");
    $("#cmptype").innerHTML = '<option value="">all types</option>' + (S.cmp.types || []).map(t => `<option value="${esc(t)}">${esc(t)}</option>`).join("");
    cmpRender();
    toast(`Comparison index rebuilt — ${r.corroborated || 0} value(s) found by 2+ tools`);
  } catch (e) { toast(e.message, true); }
  btn.disabled = false; btn.innerHTML = old;
}
VIEWS.tools = async () => {
  const r = await api("/api/tools");
  S.tools = r.tools;
  const cats = [...new Set(r.tools.map(t => t.category))];
  $("#view").innerHTML = `<h1>Tools <span class="tag">// ${r.tools.filter(t => t.installed).length} OF ${r.tools.length} READY</span></h1>
    <p class="lead">Open-source tools are downloaded from their official sources into their own private environments, so updating one never breaks another. Closed-source and licence-restricted tools (FTK Imager, adb, VESTIGEX, Agent Ransack) are installed by you and just <b>located</b> here.</p>
    ${!r.git ? '<div class="notice">Git isn\'t installed — some tools (ALEAPP) need it to install their dependencies. Install Git for Windows, then restart the app.</div>' : ""}
    <div class="card" style="border-color:#2d6b43;background:linear-gradient(90deg,rgba(63,209,107,.09),transparent);margin:8px 0 14px;padding:14px 16px">
      <div style="display:flex;align-items:center;gap:14px;flex-wrap:wrap">
        <div style="flex:1;min-width:240px">
          <b class="green">Cross-tool validation</b>
          <div class="small dim">See recovered artifacts side by side and which tool located each — or pull in a Magnet AXIOM portable case to validate against your open-source results. <span style="opacity:.7">For validation purposes only.</span></div>
        </div>
        <button class="primary" onclick="go('comparison')">&#8646; Side-by-side comparison</button>
        <button class="primary" onclick="go('axiomingest')">&#43; Add AXIOM portable case</button>
        <button onclick="go('ipedingest')">&#43; Add IPED case</button>
      </div>
    </div>
    <div id="instlog"></div>
    <div class="row" style="margin-bottom:14px"><button class="primary" onclick="installAll(false)">Install all open-source tools</button><button onclick="installAll(true)">Install AI models (large download)</button><span class="small dim">Each install runs in the background; you can keep working.</span><span class="spacer"></span><span id="instbar"></span></div>
    <div class="grid g3">${cats.flatMap(c => r.tools.filter(t => t.category === c)).map(toolCard).join("")}</div>`;
  pollInstalls();
};
function toolCard(t) {
  return `<div class="card toolcard"><div class="cat">${esc(t.category)}</div><div class="h"><div style="flex:1"><div class="name">${esc(t.name)}</div><div class="lic">${esc(t.license)}</div></div>
    <span class="pill ${t.installed ? "ok" : "warn"}">${t.installed ? (t.located_by === "user" ? "LOCATED" : "READY") : "NOT INSTALLED"}</span></div>${t.admin ? '<div style="margin-top:6px"><span class="pill warn">REQUIRES ADMINISTRATOR</span></div>' : ""}
    <p>${esc(t.description)}</p>${t.notes ? `<p class="small amber" style="margin-top:-4px">${esc(t.notes)}</p>` : ""}
    ${t.path ? `<div class="path">${esc(t.path)}</div>` : ""}
    <div class="row">${t.id === "igor" ? `<button class="sm primary" onclick="igorRunModal()">Parse extraction…</button>` : ""}${t.can_install ? `<button class="sm ${t.installed ? "" : "primary"}" onclick="installTool('${t.id}')">${t.installed ? "Update" : "Install"}</button>` : ""}
      ${t.kind !== "builtin" && t.kind !== "ai" ? `<button class="sm" onclick="locateTool('${t.id}')">Locate…</button>` : ""}
      ${t.launchable && t.installed && t.id !== "gleapp" ? (t.id === "timeglyph" ? `<button class="sm" onclick="launchTimeTool('lens')">Launch Lens</button>` : `<button class="sm" onclick="launchTool('${t.id}')">${t.admin ? "Launch as admin" : "Launch"}</button>`) : ""}
      ${t.kind === "ai" ? `<button class="sm" onclick="aiSetup()">Offline install & troubleshooting…</button>` : ""}
      ${t.download && !t.installed ? `<a class="btn sm" style="padding:4px 10px;font-size:12px" href="${esc(t.download)}" target="_blank">Download page</a>` : ""}
      <span class="spacer"></span><a class="small" href="${esc(t.homepage)}" target="_blank">Project ↗</a></div></div>`;
}
async function installAll(ai) {
  const ids = ai ? ["ai"] : S.tools.filter(t => ["git-python", "pip", "git-data", "zip-download"].includes(t.kind) && !["ufade", "crush_engine"].includes(t.id) && !t.installed).map(t => t.id);
  if (!ids.length) return toast("Everything is already installed");
  for (const id of ids) await guard(() => api(`/api/tools/${id}/install`, {}));
  toast(`${ids.length} install(s) queued`); pollInstalls();
}
async function installTool(id) {
  await guard(async () => { const r = await api(`/api/tools/${id}/install`, {}); toast("Install started"); S.instJob = r.job; pollInstalls(); });
}
async function pollInstalls() {
  clearInterval(S.logTimer);
  const tick = async () => {
    if (S.view !== "tools") return clearInterval(S.logTimer);
    const r = await api("/api/install_jobs");
    const active = r.jobs.find(j => j.status === "running" || j.status === "queued");
    const show = active || r.jobs.find(j => j.id === S.instJob);
    const bar = $("#instbar"); if (bar) bar.innerHTML = active ? `<button class="sm danger" onclick="endJob(${active.id})">Stop install</button>` : "";
    if (!show) { $("#instlog").innerHTML = ""; return; }
    const l = await api(`/api/install_jobs/${show.id}/log`);
    $("#instlog").innerHTML = `<div class="card brk" style="margin-bottom:10px"><div class="row"><h3 style="margin:0">${esc(show.title)}</h3><span class="pill ${show.status === "done" ? "ok" : show.status === "failed" ? "bad" : "info"}">${esc(show.status.toUpperCase())}</span><span class="spacer"></span>${(show.status === "running" || show.status === "queued") ? `<button class="sm danger" onclick="endJob(${show.id})">End task</button>` : `<button class="sm" onclick="S.instJob=null;VIEWS.tools()">Dismiss</button>`}</div>
      ${show.status === "running" ? '<div class="scan" style="margin:10px 0"></div>' : ""}<pre class="logbox" style="max-height:260px" id="instpre">${esc(l.text.slice(-20000))}</pre></div>`;
    const pre = $("#instpre"); if (pre) pre.scrollTop = pre.scrollHeight;
    if (!active) { clearInterval(S.logTimer); if (show.status === "done" && S.instJob) { S.instJob = null; toast(show.title + " finished"); setTimeout(() => VIEWS.tools(), 800); } }
  };
  await tick();
  S.logTimer = setInterval(tick, 1500);
}
async function locateTool(id) {
  const t = S.tools.find(x => x.id === id);
  modal(`<div class="row"><h2 style="margin:0">Locate ${esc(t.name)}</h2><span class="spacer"></span><button class="ghost" onclick="closeModal()">✕</button></div>
    <p class="dim small">Point to the program (.exe)${t.kind === "git-python" ? " or a folder containing an existing checkout" : ""}. Leave empty to clear.</p>
    ${pathInput("locp", t.kind === "git-python" || t.kind === "git-data" ? "both" : "file", t.located_by === "user" ? t.path : "")}
    <div class="row" style="margin-top:14px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" onclick="saveLocate('${id}')">Save</button></div>`);
}
async function saveLocate(id) { await guard(async () => { await api(`/api/tools/${id}/locate`, { path: $("#locp").value }); closeModal(); toast("Saved"); VIEWS.tools(); }); }
async function launchTool(id, evidence, gleappCase, aut) { await guard(async () => { await api(`/api/tools/${id}/launch`, { evidence, gleapp_case: gleappCase, aut }); toast("Launched"); }); }
function igorRunModal() {
  modal(`<div class="row"><h2 style="margin:0">Igor — parse an extraction</h2><span class="spacer"></span><button class="ghost" onclick="closeModal()">✕</button></div>
    <p class="dim small">Point Igor at an iOS/Android extraction — a folder, a .zip/.tar full-file-system (30–40 GB is fine, read directly), or a backup. Results import into this case automatically and appear in the artifact menu and on the dashboard.</p>
    <label>Extraction (folder, .zip or .tar)</label>${pathInput("igsrc", "both", "")}
    <label style="margin-top:12px">Platform</label>
    <select id="igplat"><option value="">Auto-detect</option><option value="ios">iOS</option><option value="android">Android</option></select>
    <label style="margin-top:12px">Keychain / Keystore <span class="dim small">(optional — auto-detected from the Cellebrite <code>extras</code> folder in the zip, or a keychain/keystore file beside the extraction; set only to override)</span></label>${pathInput("igaux", "file", "")}
    <div class="row" style="margin-top:16px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" onclick="igorRunSubmit()">Run Igor</button></div>`);
}
async function igorRunSubmit() {
  const input = $("#igsrc")?.value?.trim();
  if (!input) return toast("Choose an extraction first");
  await guard(async () => {
    await api("/api/tools/igor/run", { input, platform: $("#igplat")?.value || "", keychain: $("#igaux")?.value?.trim() || "" });
    closeModal(); toast("Igor started — results import when it finishes"); if (typeof go === "function") go("jobs");
  });
}

// ---------------- settings
VIEWS.settings = async () => {
  const s = S.state.settings;
  $("#view").innerHTML = `<h1>Settings</h1><p class="lead">Stored in <span class="mono">${esc(S.state.data_dir)}</span>.</p>
    <div class="grid g2"><div class="card"><h3>Examiner</h3><label>Name</label><input id="s-examiner" value="${esc(s.examiner)}"><label>Agency / organisation</label><input id="s-agency" value="${esc(s.agency)}">
      <label>Default timezone for reports (IANA name)</label><input id="s-timezone" value="${esc(s.timezone)}" placeholder="America/Chicago">
      <label>Cases folder</label>${pathInput("s-cases_root", "folder", s.cases_root)}</div>
    <div class="card"><h3>Analysis</h3><label>YARA rules folder</label>${pathInput("s-yara_rules", "both", s.yara_rules)}
      <label>AI device</label><select id="s-ai_device">${["auto", "cuda", "cpu"].map(v => `<option ${s.ai_device === v ? "selected" : ""}>${v}</option>`).join("")}</select>
      <label>Whisper language (blank = auto-detect, or e.g. en, es)</label><input id="s-whisper_language" value="${esc(s.whisper_language)}">
      <label>Skip files larger than (MB) when searching / YARA scanning</label><input id="s-search_max_file_mb" type="number" value="${esc(s.search_max_file_mb)}"></div>
    <div class="card"><h3>Local AI (photo-scan second check) <span style="font-size:.5em;color:#e0a845;border:1px solid #e0a845;border-radius:6px;padding:1px 7px;vertical-align:middle;letter-spacing:.08em;">BETA TESTING</span></h3><p class="small dim">Runs through Ollama on this computer; nothing is sent anywhere. Picture checks need a vision model (gemma3, qwen2.5vl, llava).</p>
      <label>Ollama address</label><input id="s-ollama_url" value="${esc(s.ollama_url || "http://127.0.0.1:11434")}">
      <label>Model</label><input id="s-ollama_model" value="${esc(s.ollama_model || "gemma3:12b")}">
      <div class="row" style="margin-top:8px"><button class="sm" onclick="saveSettings().then(()=>api('/api/aicheck/test')).then(t=>toast(t.ok?('Connected to Ollama — '+(t.resolved_model||t.model)+(t.vision===false?' (text only, not vision-capable)':t.vision?' (vision ready)':'')+'. '+(t.models||[]).length+' model(s) installed.'):(t.error||('Model not found. Installed: '+(t.models||[]).join(', '))),!t.ok||t.vision===false))">Test connection</button></div></div></div>
    <div class="row" style="margin-top:16px"><span class="spacer"></span><button class="primary" onclick="saveSettings()">Save settings</button></div>
    <div class="card" style="margin-top:24px"><h3>About</h3><p class="small dim">Open Source DFIR All in One brings together iLEAPP, ALEAPP, GLEAPP (MIT, Alexis Brignoni & contributors), Crush (Apache-2.0, kalink0), The Sleuth Kit (CPL-1.0 / IBM Public License, Basis Technology / Brian Carrier), Dissect (AGPL-3.0, Fox-IT), RegRipper (Harlan Carvey), Hindsight (Ryan Benson), mac_apt (Yogesh Khatri), IPED (Brazilian Federal Police), Volatility 3 (VSL), pymobiledevice3 (GPL-3.0), Chainsaw (GPL-3.0) with SigmaHQ rules (DRL-1.1), Velociraptor (AGPL-3.0), YARA (BSD-3), OpenAI CLIP ViT-L/14 via OpenCLIP (MIT), UnivFD (MIT, Ojha, Li & Lee, CVPR 2023), Whisper large-v3-turbo (MIT) via faster-whisper (MIT) and SpecTacular. The RegRipper and Hindsight integrations were prompted by FAEP (Sujay Adkesar). Each tool runs as its own program under its own licence; see THIRD_PARTY_LICENSES.md.</p></div>`;
};
async function saveSettings() {
  const keys = ["examiner", "agency", "timezone", "cases_root", "yara_rules", "ai_device", "whisper_language", "search_max_file_mb", "ollama_url", "ollama_model"];
  const b = {}; keys.forEach(k => { const el = $("#s-" + k); b[k] = el.type === "number" ? +el.value : el.value; });
  await guard(async () => { await api("/api/settings", b); await refreshState(); toast("Settings saved"); });
}

// boot is in boot.js (after all view files are loaded)

// ---------------- AI models: status, offline pack, manual model files, test
async function aiSetup() {
  const a = await api("/api/ai/status");
  const ok = (b, y, n) => `<span class="pill ${b ? "ok" : "warn"}">${b ? y : n}</span>`;
  modal(`<h2>AI models — CLIP ViT-L/14 + Whisper large-v3-turbo</h2>
    <div class="fields" style="margin-bottom:12px">
      <div class="fk">AI environment</div><div class="fv">${ok(a.env, "installed", "not installed")} <span class="mono small dim">${esc(a.root)}</span></div>
      <div class="fk">CLIP weights</div><div class="fv">${ok(a.clip, "present", "missing")}</div>
      <div class="fk">Whisper model</div><div class="fv">${ok(a.whisper, "present", "missing")}</div>
      <div class="fk">Visual C++ runtime</div><div class="fv">${ok(a.vc_redist, "present", "missing — PyTorch needs it")}</div>
      <div class="fk">Windows long paths</div><div class="fv">${ok(a.long_paths, "on", "off — a short folder is used")}</div>
      <div class="fk">NVIDIA GPU</div><div class="fv">${a.nvidia ? '<span class="pill ok">detected — CUDA build</span>' : '<span class="pill">none — CPU build</span>'}</div></div>
    <div class="tabs" id="aitabs">${[["pack", "Offline pack"], ["manual", "Model files by hand"], ["test", "Test & repair"]].map(([k, l], i) => `<button class="${i ? "" : "on"}" onclick="document.querySelectorAll('#aitabs button').forEach(b=>b.classList.remove('on'));this.classList.add('on');document.querySelectorAll('.aip').forEach(x=>x.style.display='none');$('#aip_${k}').style.display=''">${l}</button>`).join("")}</div>
    <div class="aip" id="aip_pack"><p class="small">For PCs whose network blocks <span class="mono">pypi.org</span>, <span class="mono">download.pytorch.org</span> or <span class="mono">huggingface.co</span> (common on agency networks). This is how tools like VESTIGEX work offline — the runtime and models arrive pre-packaged.</p>
      <p class="small"><b>1. On a PC with internet</b> (DFIR-AIO installed): create the pack on a USB drive or folder (~4 GB CPU, ~6 GB with GPU).</p>
      <label>Folder for the pack</label>${pathInput("aidest", "folder", "")}
      <label class="chk"><input type="checkbox" id="aigpu" ${a.nvidia ? "checked" : ""}> Include the NVIDIA CUDA build of PyTorch (for the examination PC's GPU)</label>
      <div class="row" style="margin:8px 0 14px"><button class="primary sm" onclick="aiPackCreate()">Create offline pack</button></div>
      <p class="small"><b>2. On the examination PC:</b> choose the copied <span class="mono">DFIR-AIO-AI-Pack</span> folder. Nothing is downloaded.</p>
      <label>Pack folder</label>${pathInput("aipack", "folder", "")}
      <div class="row" style="margin-top:8px"><button class="primary sm" onclick="aiPackInstall()">Install from offline pack</button></div></div>
    <div class="aip" id="aip_manual" style="display:none"><p class="small">You can also download the model files in a web browser and drop them into the models folder. The Python packages still install online (or from a pack).</p>
      <p class="small"><b>CLIP ViT-L/14</b> — from <a href="https://huggingface.co/${esc(a.clip_repo)}/tree/main" target="_blank">huggingface.co/${esc(a.clip_repo)}</a> download <span class="mono">${esc(a.clip_files[0])}</span> into<br><span class="mono small">${esc(a.clip_dir)}</span></p>
      <p class="small"><b>Whisper large-v3-turbo</b> — from <a href="https://huggingface.co/${esc(a.whisper_repo)}/tree/main" target="_blank">huggingface.co/${esc(a.whisper_repo)}</a> download ${a.whisper_files.map(f => `<span class="mono">${esc(f)}</span>`).join(", ")} into<br><span class="mono small">${esc(a.whisper_dir)}</span></p>
      <div class="row"><button class="sm" onclick="api('/api/ai/models/open',{}).then(r=>toast('Models folder: '+r.path))">Open models folder</button><button class="sm primary" onclick="closeModal();installTool('ai')">Install / finish AI setup</button></div></div>
    <div class="aip" id="aip_test" style="display:none"><p class="small">Loads both models once and reports PyTorch, GPU and any error in plain words. Takes a minute or two on CPU.</p><button class="primary sm" onclick="aiTest()" ${a.env ? "" : "disabled"}>Run test</button>${a.env ? "" : ' <span class="small dim">Install the AI environment first.</span>'}
      <p class="small" style="margin-top:14px"><b>Repair</b> deletes the AI environment and installs it again from scratch (model files already downloaded are kept). Use it if the log shows an <span class="mono">ImportError</span> inside <span class="mono">torch</span>.</p><button class="sm" onclick="aiRepair()">Repair (clean reinstall)</button></div>
    <div class="row" style="margin-top:14px"><span class="spacer"></span><button onclick="closeModal()">Close</button></div>`);
}
async function aiPackCreate() { await guard(async () => { const r = await api("/api/ai/pack/create", { dest: $("#aidest").value, gpu: $("#aigpu").checked }); closeModal(); toast("Building the offline AI pack — progress is in the install log"); S.instJob = r.job; pollInstalls(); }); }
async function aiPackInstall() { await guard(async () => { const r = await api("/api/ai/pack/install", { path: $("#aipack").value }); closeModal(); toast("Installing AI from the offline pack"); S.instJob = r.job; pollInstalls(); }); }
async function aiRepair() { await guard(async () => { const r = await api("/api/ai/repair", {}); closeModal(); toast("Rebuilding the AI environment — see the install log"); S.instJob = r.job; pollInstalls(); }); }
async function aiTest() { await guard(async () => { const r = await api("/api/ai/test", {}); closeModal(); toast("Testing the AI setup — see the install log"); S.instJob = r.job; pollInstalls(); }); }
