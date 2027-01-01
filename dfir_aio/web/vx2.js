/* VESTIGEX sidebar layout + Artifacts category pages, Registry, SQLite Databases, Hash Sets, YARA Rules, Locations,
   Connections, AI Investigation and the phone-style conversation view for chats. */
"use strict";

NAV.splice(0, NAV.length,
  ["sep", "Overview"], ["dashboard", "Dashboard"], ["artifacts", "Refined Results"], ["case", "Case Management"], ["jobs", "Jobs"],
  ["sep", "Evidence"], ["evidence", "Data Sources"], ["process", "Data Options"], ["acquire", "Acquire"], ["files", "File System"],
  ["types", "File Types"], ["deleted", "Deleted & Carved"], ["browsercreds", "Browser passwords"],
  ["sep", "Search"], ["search", "Keyword Search"], ["hashsets", "Hash Sets"], ["yara", "YARA Rules"],
  ["sep", "Analysis"], ["timeline", "Timeline"], ["locations", "Locations"], ["connections", "Connections"], ["comparison", "Comparison Results"], ["ipedingest", "IPED Results Ingest"], ["axiomingest", "AXIOM Results Ingest"],
  ["triage", "Quick Media Triage"], ["mediaan", "Media Analysis"],
  ["gleapp", "Media triage (GLEAPP)"], ["aiinv", "AI Investigation"], ["media", "AI media search"], ["vmboot", "Boot as VM"],
  ["sep", "Artifacts"], ["registry", "Registry"], ["osart", "OS Artifacts"], ["web", "Web History"], ["messaging", "Messaging"],
  ["email", "Email"], ["memory", "Memory"], ["mobile", "Mobile"], ["glasses", "Smart Glasses (Meta AI)"],
  ["sqlite", "SQLite Databases"], ["creds", "Credentials"],
  ["sep", "Reporting"], ["report", "Bookmarks & Report"], ["results", "Tool reports"], ["custody", "Audit log & custody"],
  ["sep", "System"], ["tools", "Tools"], ["settings", "Settings"]);
Object.assign(ICONS, {
  vmboot: '<rect x="2" y="4" width="20" height="13" rx="2"/><path d="M8 21h8M12 17v4M10 8l4 2.5-4 2.5z"/>',
  browsercreds: '<rect x="3" y="11" width="18" height="10" rx="2"/><path d="M7 11V8a5 5 0 0 1 10 0v3"/><circle cx="12" cy="16" r="1.5"/>',
  hashsets: '<path d="M5 9h14M5 15h14M10 4 8 20M16 4l-2 16"/>',
  yara: '<path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z"/>',
  locations: '<path d="M12 21s-7-6.2-7-11a7 7 0 0 1 14 0c0 4.8-7 11-7 11z"/><circle cx="12" cy="10" r="2.5"/>',
  connections: '<circle cx="6" cy="12" r="2.5"/><circle cx="18" cy="6" r="2.5"/><circle cx="18" cy="18" r="2.5"/><path d="M8.2 11 15.8 7M8.2 13l7.6 4"/>',
  aiinv: '<path d="M12 3l1.8 4.7L18.5 9.5l-4.7 1.8L12 16l-1.8-4.7L5.5 9.5l4.7-1.8z"/><path d="M19 15l.8 2 2 .8-2 .8-.8 2-.8-2-2-.8 2-.8z"/>',
  registry: '<circle cx="8" cy="15" r="4"/><path d="m11 12 8-8M16 7l2 2M14 9l2 2"/>',
  osart: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
  web: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3.5 3 14.5 0 18M12 3c-3 3.5-3 14.5 0 18"/>',
  messaging: '<path d="M4 5h12v8H9l-3 3v-3H4z"/><path d="M16 9h4v8h-2v3l-3-3h-5v-2"/>',
  email: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>',
  memory: '<rect x="3" y="7" width="18" height="10" rx="1"/><path d="M7 7v10M11 7v10M15 7v10M5 17v3M19 17v3"/>',
  mobile: '<rect x="7" y="2" width="10" height="20" rx="2"/><path d="M11 18h2"/>',
  glasses: '<circle cx="6.5" cy="14" r="3.5"/><circle cx="17.5" cy="14" r="3.5"/><path d="M10 14h4M3 14l2-7M21 14l-2-7"/>',
  sqlite: '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
  creds: '<rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
  triage: '<rect x="3" y="4" width="7" height="7" rx="1"/><rect x="14" y="4" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 17.5h7M17.5 14v7"/>',
});

// ---------------------------------------------------------------- Quick Media Triage (fast, metadata-only, no AI)
const TR = { f: {}, offset: 0, limit: 120, rows: [], total: 0, facets: {}, sort: "date", size: "m" };
VIEWS.triage = async () => {
  if (!S.state?.case) { $("#view").innerHTML = `<h1>Quick Media Triage</h1><div class="empty">Open a case first.</div>`; return; }
  $("#view").innerHTML = `<div class="row"><h1 style="margin:0">Quick Media Triage <span class="tag">// FAST, NO AI</span></h1><span class="spacer"></span>
    <span class="small dim" id="trcount"></span></div>
    <p class="lead small">Every picture and video in the media set, filtered instantly by type, date, size, GPS and more — no model needed. For weapon/nudity/object detection use <a onclick="go('mediaan')">Media Analysis</a>.</p>
    <div class="card" style="margin-bottom:12px"><div class="row" style="flex-wrap:wrap;gap:10px">
      <div><label class="small dim">Type</label><select id="trkind" onchange="trGo(1)"><option value="all">Photos & videos</option><option value="image">Photos only</option><option value="video">Videos only</option></select></div>
      <div><label class="small dim">Extension</label><select id="trext" onchange="trGo(1)"><option value="">Any</option></select></div>
      <div><label class="small dim">GPS</label><select id="trgps" onchange="trGo(1)"><option value="">Any</option><option value="yes">Has location</option><option value="no">No location</option></select></div>
      <div><label class="small dim">Min size (KB)</label><input id="trsmin" style="width:90px" oninput="trDeb()" placeholder="0"></div>
      <div><label class="small dim">Max size (KB)</label><input id="trsmax" style="width:90px" oninput="trDeb()" placeholder=""></div>
      <div><label class="small dim">From date</label><input id="trdf" style="width:120px" oninput="trDeb()" placeholder="2024-01-01"></div>
      <div><label class="small dim">To date</label><input id="trdt" style="width:120px" oninput="trDeb()" placeholder="2024-12-31"></div>
      <div><label class="small dim">Camera</label><input id="trmake" style="width:120px" oninput="trDeb()" placeholder="Apple…"></div>
      <div><label class="small dim">Path contains</label><input id="trq" style="width:160px" oninput="trDeb()" placeholder="DCIM…"></div>
      <div><label class="small dim">Sort</label><select id="trsort" onchange="trGo(1)"><option value="date">Newest</option><option value="size">Largest</option><option value="path">Path</option></select></div>
      <div><label class="chk" style="margin-top:18px"><input type="checkbox" id="trdel" onchange="trGo(1)"> Deleted</label></div>
      <div><label class="chk" style="margin-top:18px"><input type="checkbox" id="trcar" onchange="trGo(1)"> Carved</label></div>
      <span class="spacer"></span>
      <div style="margin-top:12px"><button class="sm" onclick="trSize('s')">S</button><button class="sm" onclick="trSize('m')">M</button><button class="sm" onclick="trSize('l')">L</button> <button class="sm" onclick="trReset()">Reset</button></div>
    </div></div>
    <div id="trgrid"></div>
    <div class="row" style="margin-top:12px"><button class="sm" id="trprev" onclick="trPage(-1)">‹ Prev</button><span class="spacer"></span><span class="small dim" id="trpg"></span><span class="spacer"></span><button class="sm" id="trnext" onclick="trPage(1)">Next ›</button></div>`;
  TR.offset = 0;
  await trLoad(true);
};
window.trDeb = () => { clearTimeout(TR._t); TR._t = setTimeout(() => trGo(1), 350); };
window.trSize = (s) => { TR.size = s; trDraw(); };
window.trReset = () => { VIEWS.triage(); };
window.trGo = (reset) => { if (reset) TR.offset = 0; trLoad(); };
window.trPage = (d) => { TR.offset = Math.max(0, TR.offset + d * TR.limit); trLoad(); };
function trFilters() {
  return {
    kind: $("#trkind")?.value || "all", ext: $("#trext")?.value || "", gps: $("#trgps")?.value || "",
    size_min: $("#trsmin")?.value || "", size_max: $("#trsmax")?.value || "",
    date_from: $("#trdf")?.value || "", date_to: $("#trdt")?.value || "", make: $("#trmake")?.value || "",
    q: $("#trq")?.value || "", sort: $("#trsort")?.value || "date",
    deleted: $("#trdel")?.checked ? 1 : 0, carved: $("#trcar")?.checked ? 1 : 0,
  };
}
async function trLoad(first) {
  const b = Object.assign(trFilters(), { offset: TR.offset, limit: TR.limit });
  $("#trgrid").innerHTML = `<div class="scan"></div>`;
  let r;
  try { r = await api("/api/triage", b); } catch (e) { $("#trgrid").innerHTML = `<div class="empty">${esc(String(e))}</div>`; return; }
  TR.rows = r.rows; TR.total = r.total; TR.facets = r.facets || {};
  if (first && r.facets?.extensions) {
    const sel = $("#trext"); if (sel) sel.innerHTML = `<option value="">Any</option>` +
      r.facets.extensions.map(e => `<option value="${esc(e.ext.replace(/^\./, ""))}">${esc(e.ext)} (${e.n})</option>`).join("");
  }
  const f = r.facets || {};
  $("#trcount").textContent = `${f.total ?? 0} media · ${f.images ?? 0} photos · ${f.videos ?? 0} videos · ${f.with_gps ?? 0} geolocated`;
  trDraw();
}
function trDraw() {
  const px = { s: 110, m: 170, l: 260 }[TR.size] || 170;
  if (!TR.rows.length) {
    $("#trgrid").innerHTML = `<div class="empty">No media match these filters.${TR.facets.total ? "" : "<br><br>No media set yet — run <a onclick=\"go('process')\">Data Options → Process Evidence</a> first."}</div>`;
  } else {
    $("#trgrid").innerHTML = `<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(${px}px,1fr));gap:8px">` +
      TR.rows.map((r, i) => `<div class="trcard" style="border:1px solid var(--line);border-radius:6px;overflow:hidden;background:var(--panel2);cursor:pointer" onclick="trOpen(${i})">
        <div style="position:relative;aspect-ratio:1;background:#0a0f14">
          <img loading="lazy" src="/api/media/thumb?rel=${encodeURIComponent(r.rel)}" style="width:100%;height:100%;object-fit:cover" onerror="this.style.display='none';this.nextElementSibling.style.display='flex'">
          <div style="display:none;align-items:center;justify-content:center;width:100%;height:100%;position:absolute;inset:0" class="dim small">${r.kind === "video" ? "▶ video" : "no preview"}</div>
          ${r.kind === "video" ? `<span style="position:absolute;top:4px;right:4px;background:rgba(0,0,0,.6);border-radius:3px;padding:0 4px;font-size:10px">▶</span>` : ""}
          ${r.lat != null ? `<span style="position:absolute;top:4px;left:4px;background:rgba(0,0,0,.6);border-radius:3px;padding:0 4px;font-size:10px">📍</span>` : ""}
          ${r.deleted ? `<span style="position:absolute;bottom:4px;left:4px;background:#b4232a;border-radius:3px;padding:0 4px;font-size:10px">DEL</span>` : ""}
          ${r.carved ? `<span style="position:absolute;bottom:4px;right:4px;background:#8a6d00;border-radius:3px;padding:0 4px;font-size:10px">CARVED</span>` : ""}
        </div>
        <div class="small" style="padding:4px 6px"><div class="ell mono" style="font-size:10px" title="${esc(r.path)}">${esc((r.path || "").split(/[\\/]/).pop())}</div>
          <div class="dim" style="font-size:10px">${human(r.size)}${r.w ? ` · ${r.w}×${r.h}` : ""}${r.taken ? ` · ${esc((r.taken || "").slice(0, 10))}` : (r.mtime_s ? ` · ${esc(r.mtime_s.slice(0, 10))}` : "")}</div></div>
      </div>`).join("") + `</div>`;
  }
  const pg = Math.floor(TR.offset / TR.limit) + 1, pages = Math.max(1, Math.ceil(TR.total / TR.limit));
  $("#trpg").textContent = `Page ${pg} of ${pages} · ${TR.total} match`;
  $("#trprev").disabled = TR.offset <= 0; $("#trnext").disabled = TR.offset + TR.limit >= TR.total;
}
window.trOpen = (i) => {
  const r = TR.rows[i];
  const src = `/api/media/file?rel=${encodeURIComponent(r.rel)}`;
  const meta = [["Path", r.path], ["Evidence", `${r.ev} ${r.evidence_name || ""}`], ["Size", human(r.size)],
    ["Type", r.kind], ["Dimensions", r.w ? `${r.w}×${r.h}` : ""], ["Taken", r.taken || ""], ["Modified", r.mtime_s || ""],
    ["Camera", [r.make, r.model].filter(Boolean).join(" ")], ["GPS", r.lat != null ? `${r.lat}, ${r.lon}` : ""],
    ["State", r.deleted ? "deleted" : r.carved ? "carved" : "allocated"], ["MD5", r.md5 || ""]].filter(x => x[1]);
  modal(`<div class="row"><h2 style="margin:0" class="ell">${esc((r.path || "").split(/[\\/]/).pop())}</h2><span class="spacer"></span><button class="ghost" onclick="closeModal()">✕</button></div>
    <div style="display:grid;grid-template-columns:1fr 300px;gap:14px;margin-top:10px">
      <div style="text-align:center;background:#0a0f14;border-radius:6px;min-height:200px;display:flex;align-items:center;justify-content:center">
        ${r.kind === "video"
          ? `<video src="${src}" controls style="max-width:100%;max-height:60vh"></video>`
          : `<img src="${src}" style="max-width:100%;max-height:60vh;object-fit:contain">`}</div>
      <div><table class="t">${meta.map(x => `<tr><td class="dim small" style="white-space:nowrap">${esc(x[0])}</td><td class="small mono" style="word-break:break-all">${esc(String(x[1]))}</td></tr>`).join("")}</table>
        <div class="row" style="margin-top:10px;flex-wrap:wrap;gap:6px">
          <button class="sm" onclick='api("/api/vlc/open",{rel:${JSON.stringify(r.rel)}}).then(()=>toast("Opening in VLC")).catch(e=>toast(String(e)))'>Play in VLC</button>
          ${r.lat != null ? `<button class="sm" onclick="go('locations')">Map</button>` : ""}
        </div></div>
    </div>`);
};

// ---------------------------------------------------------------- artifact category pages (Refined Results filtered)
const _artView = VIEWS.artifacts;
VIEWS.artifacts = async () => { if (S.view === "artifacts") S.artFilter = null; return _artView(); };
const ART_PAGES = {
  osart: { title: "OS Artifacts", groups: ["Operating System", "Applications", "File System", "Connected Devices & Network", "Detections & Alerts", "Documents"] },
  web: { title: "Web History", groups: ["Web Related"] },
  messaging: { title: "Messaging", groups: ["Chats & Messages", "Calls & Contacts"] },
  email: { title: "Email", groups: ["Email"] },
  memory: { title: "Memory", groups: ["Memory"], tools: ["volatility3"] },
  mobile: { title: "Mobile", tools: ["ileapp", "aleapp"] },
  glasses: { title: "Smart Glasses (SpecTacular + Meta AI)", groups: ["Smart Glasses"], tools: ["spectacular", "metaai"] },
  creds: { title: "Credentials", groups: ["Accounts & Identity"] },
};
for (const [k, f] of Object.entries(ART_PAGES)) VIEWS[k] = async () => { if (!needCase()) return; S.artFilter = f; S.artTab = "artifacts"; if (S.artFilterKey !== k) { S.art = {}; S.artFilterKey = k; } return _artView(); };
VIEWS.locations = async () => { if (!needCase()) return; S.artFilter = null; S.artTab = "geo"; return _artView(); };
// filter the explorer tree when a category page is open
const _origFetchTree = api;
window.api = async function (path, body, method) {
  const r = await _origFetchTree(path, body, method);
  if (S.artFilter && typeof path === "string" && path.startsWith("/api/artifacts/tree") && r.groups && ["osart", "web", "messaging", "email", "memory", "mobile", "glasses", "creds"].includes(S.view)) {
    const f = S.artFilter;
    r.groups = r.groups.map(g => ({ ...g, tables: g.tables.filter(t => (f.groups && f.groups.includes(g.group)) || (f.tools && f.tools.includes(t.tool))) }))
      .filter(g => g.tables.length).map(g => ({ ...g, count: g.tables.reduce((a, t) => a + t.rows, 0) }));
  }
  return r;
};
const _artHeader = new MutationObserver(() => {
  if (!S.artFilter || !ART_PAGES[S.view]) return;
  const h = document.querySelector("#view > .row h1");
  if (h && !h.dataset.vx) { h.dataset.vx = 1; h.innerHTML = `${esc(S.artFilter.title)} <span class="tag">// ARTIFACTS</span>`; }
  const e = document.querySelector("#artbody .empty");
  if (e && !e.dataset.vx) { e.dataset.vx = 1; e.textContent = `No ${S.artFilter.title} artifacts yet. They appear when the parsers that produce them (Data Options → Artifacts) finish.`; }
});
_artHeader.observe(document.getElementById("view"), { childList: true, subtree: true });

// ---------------------------------------------------------------- phone-style conversation view
function isChatTable(m) { return m && (m.grp === "Chats & Messages" || /(message|chat|sms|imessage|whatsapp|telegram|signal)/i.test(m.name || "")); }
async function convView(m) {
  const C = S.conv && S.conv.tid === m.id ? S.conv : (S.conv = { tid: m.id, thread: null, q: "" });
  const r = await api(`/api/conversations/threads?tid=${m.id}&q=${encodeURIComponent(C.q)}`);
  if (!r.mapping.usable) { S.art.conv = false; toast("This table has no message-text column; showing the table.", true); return loadArtTable(); }
  if (!C.thread || !r.threads.find(t => t.thread === C.thread)) C.thread = r.threads[0]?.thread;
  $("#arttable").innerHTML = `<div class="row" style="margin-bottom:8px">${gicon(m.grp, 22)}<div style="min-width:0;flex:1"><h2 style="margin:0" class="ell">${esc(m.name)}</h2><div class="small dim">${toolPill(m.tool)} ${esc(m.evidence)} · ${num(m.rows)} messages in ${num(r.threads.length)} conversation(s) · text: <b>${esc(r.mapping.body)}</b>${r.mapping.thread ? ` · grouped by <b>${esc(r.mapping.thread)}</b>` : ""}${r.mapping.direction ? ` · direction: <b>${esc(r.mapping.direction)}</b>` : r.mapping.sender ? ` · sender: <b>${esc(r.mapping.sender)}</b>` : ""}</div></div>
      <button class="sm" onclick="S.art.conv=false;loadArtTable()">▦ Table view</button></div>
    <div class="convx"><div class="convlist"><input placeholder="Search messages…" value="${esc(C.q)}" onkeyup="if(event.key==='Enter'){S.conv.q=this.value;loadArtTable()}">
      ${r.threads.map(t => `<div class="convt ${t.thread === C.thread ? "on" : ""}" onclick='S.conv.thread=${JSON.stringify(t.thread)};loadArtTable()'><div class="row" style="flex-wrap:nowrap"><b class="ell" style="flex:1">${esc(t.parties.length && t.thread === "All messages" ? t.parties.join(", ") : t.thread)}</b><span class="count">${num(t.count)}</span></div><div class="small dim ell">${esc(t.preview)}</div><div class="small dim mono">${esc(t.last)}</div></div>`).join("") || '<div class="small dim">No messages.</div>'}</div>
    <div class="phone"><div class="phonehead">${esc(C.thread || "")}</div><div class="phonebody" id="phonebody"><div class="scan"></div></div></div></div>`;
  if (!C.thread) return;
  const mm = await api(`/api/conversations/messages?tid=${m.id}&thread=${encodeURIComponent(C.thread)}`);
  let lastDay = "";
  $("#phonebody").innerHTML = mm.messages.map(x => {
    const day = (x.time || "").slice(0, 10); const sep = day && day !== lastDay ? `<div class="daysep">${esc(day)}</div>` : ""; lastDay = day || lastDay;
    const side = x.out === true ? "out" : x.out === false ? "in" : "unk";
    const media = x.media.map(md => md.url ? (/\.(jpe?g|png|gif|webp|heic|bmp)$/i.test(md.path) ? `<img src="${esc(md.url)}" class="bubimg">` : /\.(mp4|mov|m4v|3gp)$/i.test(md.path) ? `<video src="${esc(md.url)}" controls class="bubimg"></video>` : /\.(m4a|mp3|amr|opus|caf|aac|wav)$/i.test(md.path) ? `<audio src="${esc(md.url)}" controls></audio>` : `<a href="${esc(md.url)}" target="_blank">📎 ${esc(md.path.split(/[\\/]/).pop())}</a>`) : `<div class="small dim">📎 ${esc(String(md.path).split(/[\\/]/).pop())}</div>`).join("");
    return `${sep}<div class="bub ${side} ${x.tagged ? "tagged" : ""}" onclick="convPick(${m.id},${x.rid})">${side !== "out" && x.sender ? `<div class="bsender">${esc(x.sender)}</div>` : ""}${media}${x.body ? `<div class="btext">${esc(x.body)}</div>` : ""}<div class="btime">${esc((x.time || "").slice(11, 19))}${x.tagged ? " ★" : ""}</div></div>`;
  }).join("") || '<div class="small dim">No messages.</div>';
  const pb = $("#phonebody"); pb.scrollTop = pb.scrollHeight;
}
function convPick(tid, rid) { $("#artdetail").classList.remove("hidden"); showArtRow(tid, rid); }

// ---------------------------------------------------------------- Registry
VIEWS.registry = async () => {
  if (!needCase()) return;
  const r = await api("/api/hives");
  S.hive = S.hive && r.hives.find(h => h.id === S.hive.id) ? S.hive : r.hives[0] || null;
  $("#view").innerHTML = `<h1>Registry <span class="tag">// EVERY HIVE IN THE CASE</span></h1>
    <p class="small dim">Hives found by signature in every data source (SYSTEM, SOFTWARE, SAM, SECURITY, NTUSER.DAT, UsrClass.dat, Amcache.hve …). Parsed registry artifacts (Run keys, USB, UserAssist, ShellBags …) are under OS Artifacts.</p>
    ${r.hives.length ? `<div class="regpage"><div class="card" style="padding:6px">${r.hives.map(h => `<div class="ti ${S.hive?.id === h.id ? "on" : ""}" onclick='S.hive=${JSON.stringify(h)};route()'><span class="mono green small">${h.ev}</span><span class="ell" style="flex:1" title="${esc(h.path)}">${esc(h.name)}</span>${h.deleted ? '<span class="pill bad">del</span>' : ""}<span class="count">${human(h.size)}</span></div>`).join("")}</div>
      <div class="card" style="min-width:0"><div class="small dim mono wrap" style="margin-bottom:6px">${esc(S.hive.ev)} ${esc(S.hive.path)}</div><div id="fdreg" class="reghost"></div></div></div>`
      : `<div class="empty">No registry hives in the file catalog. Process a Windows image or triage collection on <a href="#process">Data Options</a>.</div>`}`;
  if (S.hive) regView($("#fdreg"), { ev: S.hive.ev, node: S.hive.node, name: S.hive.name });
};

// ---------------------------------------------------------------- SQLite Databases
VIEWS.sqlite = async () => {
  if (!needCase()) return;
  const r = await api("/api/sqlitedbs");
  const n = r.groups.reduce((a, g) => a + g.dbs.length, 0);
  $("#view").innerHTML = `<h1>SQLite Databases <span class="tag">// ${num(n)} FOUND BY SIGNATURE</span></h1>
    <p class="small dim">Every SQLite database in the evidence, grouped by the app it belongs to. <b>Browse</b> opens it in the SQL workbench (read-only copy with its WAL, joins across databases); <b>Open in Crush app</b> opens it in Crush Forensics for deleted-record recovery and format decoding.</p>
    <input placeholder="Filter by app or path…" style="max-width:360px;margin-bottom:10px" oninput="document.querySelectorAll('.dbg').forEach(g=>{const m=g.textContent.toLowerCase().includes(this.value.toLowerCase());g.style.display=m?'':'none'})">
    ${r.groups.map(g => `<div class="card dbg" style="margin-bottom:10px"><div class="row"><h3 style="margin:0">${esc(g.app)}</h3><span class="count">${g.dbs.length}</span></div>
      <table class="t" style="margin-top:6px">${g.dbs.map(d => `<tr><td class="mono green small">${d.ev}</td><td>${esc(d.name)}${d.deleted ? ' <span class="pill bad">deleted</span>' : ""}${d.carved ? ' <span class="pill warn">carved</span>' : ""}<div class="small dim ell" style="max-width:640px" title="${esc(d.path)}">${esc(d.path)}</div></td><td class="mono small">${human(d.size)}</td><td class="mono small">${esc(d.mtime_s)}</td>
        <td style="white-space:nowrap"><button class="sm primary" onclick='S.sqlPending={ev:${JSON.stringify(d.ev)},node:${JSON.stringify(d.node)},label:${JSON.stringify(d.ev + ": " + d.name)}};go("sql")'>Browse</button> <button class="sm ghost" onclick='crushAnalyze(${JSON.stringify(d.ev)},${JSON.stringify(d.node)},${JSON.stringify(d.name)})'>Open in Crush app ↗</button></td></tr>`).join("")}</table></div>`).join("") || `<div class="empty">No databases in the file catalog yet — process the evidence on <a href="#process">Data Options</a>.</div>`}`;
};

// ---------------------------------------------------------------- Hash Sets
VIEWS.hashsets = async () => {
  if (!needCase()) return;
  const r = await api("/api/hashsets");
  const per = r.per_set || {};
  $("#view").innerHTML = `<div class="row"><h1>Hash Sets</h1><span class="spacer"></span><button class="primary" onclick="hsImportDlg()">Import hash set…</button></div>
    <p class="small dim">Known-file and alert lists shared by every case on this computer: MD5 / SHA-1 / SHA-256 text or CSV lists, NSRL RDSv3 SQLite databases and Project VIC / CAID (VICS) JSON exports with their categories. Matches come from the hashes taken during processing (Data Options → File hashing).</p>
    <div class="grid" style="grid-template-columns:minmax(260px,380px) minmax(0,1fr);gap:16px;align-items:start">
    <div class="card"><h3>Sets</h3>${r.sets.map(s => `<div class="evrow" style="cursor:default"><span class="pill ${s.kind === "alert" ? "bad" : "ok"}">${esc(s.kind)}</span><div style="flex:1;min-width:0"><div class="ell">${esc(s.name)}</div><div class="small dim">${num(s.count)} hashes · ${esc(s.added.slice(0, 10))}</div></div><span class="pill ${per[s.id] ? "warn" : ""}">${num(per[s.id] || 0)} hit(s)</span><button class="sm ghost" onclick="hsDelete(${s.id})">✕</button></div>`).join("") || '<div class="small dim">No hash sets yet.</div>'}</div>
    <div class="card" style="min-width:0"><h3>Matching files (${num(r.rows?.length || 0)})</h3><div class="tbl-wrap"><table class="t"><tr><th>Set</th><th>File</th><th>Type</th><th>Source</th><th>MD5</th></tr>${(r.rows || []).map(x => `<tr class="click" onclick="openCatalogItem(${x.id})"><td><span class="pill ${x.set_kind === "alert" ? "bad" : "ok"}">${esc(x.set_name)}</span>${x.vic_category ? ` <span class="small amber">VIC ${esc(x.vic_category)}</span>` : ""}</td><td>${esc(x.name)}${x.deleted ? ' <span class="pill bad">deleted</span>' : ""}<div class="small dim ell">${esc(x.path)}</div></td><td class="small">${esc(x.type)}</td><td class="mono small">${esc(x.ev)}</td><td class="mono small">${esc(x.md5 || "")}</td></tr>`).join("")}</table></div>${r.rows?.length ? "" : '<div class="small dim">No matches.</div>'}</div></div>`;
};
function hsImportDlg() {
  modal(`<h2>Import a hash set</h2><label>File (.txt / .csv list, Project VIC .json, NSRL RDSv3 .db)</label>${pathInput("hsp", "file", "")}
    <label>Name</label><input id="hsn" placeholder="e.g. Project VIC 2026-10, NSRL modern">
    <label>Kind</label><select id="hsk"><option value="alert">Alert (files of interest)</option><option value="known">Known (ignorable / known-good)</option></select>
    <div class="row" style="margin-top:12px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" onclick="hsImport()">Import</button></div>`);
}
async function hsImport() { await guard(async () => { toast("Importing…"); const r = await api("/api/hashsets/import", { path: $("#hsp").value, name: $("#hsn").value, kind: $("#hsk").value }); closeModal(); toast(`${num(r.count)} hashes imported`); route(); }); }
async function hsDelete(id) { if (!confirm("Remove this hash set from the library?")) return; await guard(async () => { await api("/api/hashsets/delete", { id }); route(); }); }

// ---------------------------------------------------------------- YARA Rules
VIEWS.yara = async () => {
  if (!needCase()) return;
  const r = await api("/api/yara");
  $("#view").innerHTML = `<div class="row"><h1>YARA Rules</h1><span class="spacer"></span><button onclick="yaraImportDlg()">Import .yar / folder…</button><button onclick="yaraEdit()">Write a rule…</button><button class="primary" onclick="yaraScan()">Scan case files</button></div>
    <p class="small dim">A rule library shared by all cases (<span class="mono">${esc(r.folder)}</span>). Each file is compiled to check it. <b>Scan case files</b> runs every rule over the files of each data source; matches go to Refined Results → Detections & Alerts. Disk images: scan their extracted / carved files.</p>
    <div class="card"><table class="t"><tr><th>File</th><th>Rules</th><th>Status</th><th>Size</th></tr>${r.files.map(f => `<tr><td>${esc(f.name)}</td><td class="mono">${f.rules}</td><td>${f.status === "ok" ? '<span class="pill ok">compiles</span>' : f.status === "error" ? `<span class="pill bad" title="${esc(f.error)}">error</span> <span class="small red">${esc(f.error.slice(0, 120))}</span>` : '<span class="pill">not checked</span>'}</td><td class="mono small">${human(f.size)}</td></tr>`).join("") || '<tr><td colspan="4" class="small dim">No rules yet. Import a .yar file or folder, or write one.</td></tr>'}</table></div>
    <div class="card" style="margin-top:12px"><h3>Recent scans</h3>${r.jobs.map(j => `<div class="evrow" onclick="go('jobs')"><span class="pill ${j.status === "done" ? "ok" : j.status === "failed" ? "bad" : "info"}">${j.status}</span><span class="ell">${esc(j.title)}</span><span class="small dim">${esc((j.ended || "").slice(0, 16))}</span></div>`).join("") || '<div class="small dim">None yet.</div>'}</div>`;
};
function yaraImportDlg() { modal(`<h2>Import YARA rules</h2><label>A .yar file or a folder of rules</label>${pathInput("yp", "both", "")}<div class="row" style="margin-top:12px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" onclick="guard(async()=>{const r=await api('/api/yara/import',{path:$('#yp').value});closeModal();toast(r.imported+' file(s) imported');route()})">Import</button></div>`); }
function yaraEdit() { modal(`<h2>Write a YARA rule</h2><label>File name</label><input id="yn" value="my_rules.yar"><label>Rule</label><textarea id="yt" class="mono" style="min-height:220px">rule Example_Bitcoin_Address\n{\n  strings:\n    $a = /\\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\\b/\n  condition:\n    $a\n}</textarea><div class="row" style="margin-top:12px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" onclick="guard(async()=>{await api('/api/yara/save',{name:$('#yn').value,text:$('#yt').value});closeModal();toast('Saved (it compiles)');route()})">Check &amp; save</button></div>`); }
async function yaraScan() { await guard(async () => { const r = await api("/api/yara/scan", {}); r.errors.forEach(e => toast(e, true)); toast(`${r.jobs.length} YARA scan job(s) started`); go("jobs"); }); }

// ---------------------------------------------------------------- Connections
VIEWS.connections = async () => {
  if (!needCase()) return;
  const C = S.cn || (S.cn = { type: "", q: "", id: null });
  const r = await api(`/api/connections?type=${encodeURIComponent(C.type)}&q=${encodeURIComponent(C.q)}`);
  $("#view").innerHTML = `<div class="row"><h1>Connections</h1><span class="spacer"></span><button class="primary" onclick="cnBuild()">${r.entities.length ? "Rebuild" : "Build connections"}</button></div>
    <p class="small dim">E-mail addresses, phone numbers, accounts, IP addresses and web domains collected from every parsed artifact and linked when they appear in the same records. Pick an entity to centre it; click a linked entity to see the records behind the link.</p>
    <div class="cnx"><div class="card" style="padding:8px"><div class="row" style="gap:6px;flex-wrap:nowrap"><select style="width:auto" onchange="S.cn.type=this.value;route()"><option value="">All types</option>${["e-mail", "phone number", "account", "IP address", "web domain"].map(t => `<option ${C.type === t ? "selected" : ""}>${t}</option>`).join("")}</select><input placeholder="Find…" value="${esc(C.q)}" onkeyup="if(event.key==='Enter'){S.cn.q=this.value;route()}"></div>
      <div style="max-height:calc(100vh - 290px);overflow:auto;margin-top:6px">${r.entities.map(e => `<div class="ti ${C.id === e.id ? "on" : ""}" onclick="S.cn.id=${e.id};cnShow()"><span class="small dim" style="width:92px;white-space:nowrap">${esc(e.type)}</span><span class="ell" style="flex:1" title="${esc(e.value)}">${esc(e.value)}</span><span class="count">${num(e.count)}</span></div>`).join("") || '<div class="small dim">Nothing yet — press Build connections after the artifact parsers have run.</div>'}</div></div>
    <div class="card" style="min-width:0" id="cnmain"><div class="empty small">Select an entity.</div></div></div>`;
  if (C.id) cnShow();
};
async function cnBuild() { await guard(async () => { const r = await api("/api/connections/build", {}); toast(`Building connections (job #${r.job})`); go("jobs"); }); }
async function cnShow() {
  const C = S.cn; document.querySelectorAll(".cnx .ti").forEach(t => t.classList.toggle("on", t.getAttribute("onclick").includes(`=${C.id};`)));
  const d = await api(`/api/connections/entity?id=${C.id}`);
  const W = 640, H = 420, cx = W / 2, cy = H / 2;
  const links = d.links.slice(0, 24), evs = d.evidence;
  const nodes = links.map((l, i) => { const a = (i / Math.max(1, links.length)) * Math.PI * 2; return { ...l, x: cx + Math.cos(a) * 170, y: cy + Math.sin(a) * 150 }; });
  const evn = evs.map((e, i) => ({ e, x: 40 + i * 70, y: H - 24 }));
  const col = t => ({ "e-mail": "#3AD4FF", "phone number": "#39FF88", account: "#B48CFF", "IP address": "#FFB000", "web domain": "#FF8A65" }[t] || "#9AA");
  $("#cnmain").innerHTML = `<div class="row"><h3 style="margin:0">${esc(d.entity.value)}</h3><span class="pill">${esc(d.entity.type)}</span><span class="small dim">${num(d.entity.count)} record(s) · ${d.sources.length} artifact(s) · ${evs.join(", ")}</span></div>
    <svg viewBox="0 0 ${W} ${H}" class="cngraph">${nodes.map(n => `<line x1="${cx}" y1="${cy}" x2="${n.x}" y2="${n.y}" stroke="#2A3F50" stroke-width="${Math.min(6, 1 + Math.log2(n.n))}" onclick="cnShared(${C.id},${n.id})" style="cursor:pointer"/>`).join("")}
      ${evn.map(e => `<line x1="${cx}" y1="${cy}" x2="${e.x}" y2="${e.y}" stroke="#1E2E3B" stroke-dasharray="4 4"/><rect x="${e.x - 26}" y="${e.y - 11}" width="52" height="22" rx="4" fill="#152230" stroke="#2A3F50"/><text x="${e.x}" y="${e.y + 4}" text-anchor="middle" font-size="11" fill="#9fb">${esc(e.e)}</text>`).join("")}
      <circle cx="${cx}" cy="${cy}" r="16" fill="${col(d.entity.type)}"/>${nodes.map(n => `<g onclick="cnShared(${C.id},${n.id})" style="cursor:pointer"><circle cx="${n.x}" cy="${n.y}" r="8" fill="${col(n.type)}"/><text x="${n.x}" y="${n.y - 12}" text-anchor="middle" font-size="10.5" fill="#cfe">${esc(n.value.length > 26 ? n.value.slice(0, 25) + "…" : n.value)}</text></g>`).join("")}</svg>
    <div class="grid g2" style="gap:12px"><div><div class="sec">Appears in</div>${d.sources.map(s => `<div class="evrow" onclick="openGroupTable(${s.tid})"><span class="mono green small">${esc(s.evidence)}</span><span class="ell" style="flex:1">${esc(s.name)}</span><span class="count">${s.n}</span></div>`).join("")}</div>
    <div><div class="sec">Linked entities</div>${d.links.map(l => `<div class="evrow" onclick="cnShared(${C.id},${l.id})"><span class="small dim" style="width:80px">${esc(l.type)}</span><span class="ell" style="flex:1">${esc(l.value)}</span><span class="count">${l.n}</span></div>`).join("") || '<div class="small dim">None</div>'}</div></div><div id="cnshared"></div>`;
}
function openGroupTable(tid) { S.artFilter = null; S.art = { tid }; S.artTab = "artifacts"; go("artifacts"); }
async function cnShared(a, b) {
  const r = await api(`/api/connections/shared?a=${a}&b=${b}`);
  $("#cnshared").innerHTML = `<div class="sec" style="margin-top:14px">Records linking them (${r.records.length})</div>${r.records.map(x => `<div class="card" style="margin-bottom:6px;padding:8px;cursor:pointer" onclick="openArtifact(${x.tid},${x.rid})"><div class="small"><b>${esc(x.artifact)}</b> <span class="dim">${esc(x.evidence)}</span></div><div class="small dim">${Object.entries(x.values).slice(0, 8).map(([k, v]) => `${esc(k)}: ${esc(String(v).slice(0, 120))}`).join(" · ")}</div></div>`).join("")}`;
  $("#cnshared").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

// ---------------------------------------------------------------- AI Investigation
VIEWS.aiinv = async () => {
  if (!needCase()) return;
  const [h, t] = await Promise.all([api("/api/aiinv/history"), api("/api/aicheck/test")]);
  $("#view").innerHTML = `<h1>AI Investigation <span style="font-size:.5em;color:#e0a845;border:1px solid #e0a845;border-radius:6px;padding:1px 7px;vertical-align:middle;letter-spacing:.08em;">BETA TESTING</span></h1>
    <p class="small dim">Ask questions about the case in plain language. The local model (${esc(t.model)} via Ollama — nothing leaves this computer) answers from the case's own records and cites them; click a citation to open the record. Citations the model couldn't back with a record are marked unverified. Answers are leads to verify.</p>
    ${t.models?.length ? "" : `<div class="notice">${esc(t.error || "Ollama isn't reachable.")} Set it up under Settings → Local AI.</div>`}
    <div id="aichat" class="aichat">${h.items.map(aiTurn).join("") || '<div class="empty small">Try: “Who did the suspect talk to about the warehouse?”, “Which USB devices were connected?”, “List messages that mention money”.</div>'}</div>
    <form class="row" style="margin-top:10px" onsubmit="event.preventDefault();aiAsk()"><input id="aiq" placeholder="Ask about the case…" ${t.models?.length ? "" : "disabled"}><button class="primary" ${t.models?.length ? "" : "disabled"}>Ask</button></form>`;
  const c = $("#aichat"); c.scrollTop = c.scrollHeight;
};
function aiTurn(x) {
  const ans = esc(x.answer).replace(/\[(\d{1,3})\]/g, (m, n) => { const c = (x.cites || []).find(r => r.n === +n); return c ? `<a class="cite" href="javascript:void(0)" onclick="openArtifact(${c.tid},${c.rid})" title="${esc(c.artifact)} · ${esc(c.evidence)}">[${n}]</a>` : `<span class="cite bad" title="unverified: no such record was given to the model">[${n}?]</span>`; });
  return `<div class="aiq">${esc(x.question)}</div><div class="aia">${ans.replace(/\n/g, "<br>")}${(x.unverified || []).length ? `<div class="small amber">Unverified citation(s): ${x.unverified.join(", ")}</div>` : ""}
    <details class="small dim"><summary>${(x.cites || []).length} record(s) given to the model · ${esc(x.model || "")}</summary>${(x.cites || []).map(c => `<div class="evrow" onclick="openArtifact(${c.tid},${c.rid})"><span class="mono">[${c.n}]</span>${c.cited ? '<span class="pill ok">cited</span>' : ""}<span class="ell">${esc(c.artifact)} · ${esc(c.evidence)}</span></div>`).join("")}</details></div>`;
}
async function aiAsk() {
  const q = $("#aiq").value.trim(); if (!q) return;
  const c = $("#aichat"); c.insertAdjacentHTML("beforeend", `<div class="aiq">${esc(q)}</div><div class="aia" id="aipending"><div class="scan"></div></div>`); c.scrollTop = c.scrollHeight; $("#aiq").value = "";
  try { const r = await api("/api/aiinv/ask", { q }); $("#aipending").outerHTML = aiTurn({ question: "", ...r }).replace('<div class="aiq"></div>', ""); }
  catch (e) { $("#aipending").innerHTML = `<span class="red">${esc(e.message)}</span>`; $("#aipending").removeAttribute("id"); }
  c.scrollTop = c.scrollHeight;
}

// ---------------------------------------------------------------- Refined Results → Media: thumbnail view with size / format filters
async function mediaThumbs(m) {
  const T = S.mt && S.mt.tid === m.id ? S.mt : (S.mt = { tid: m.id, items: null, fmt: new Set(), kind: new Set(), min: "", max: "", unit: 1048576, size: "M" });
  $("#arttable").innerHTML = `<div class="scan"></div>`;
  if (!T.items) { const r = await api(`/api/artifacts/media_items?tid=${m.id}`); T.items = r.items; T.totalRows = r.total_rows; }
  const fmts = [...new Set(T.items.map(i => i.ext))].sort(), kinds = [...new Set(T.items.map(i => i.kind))];
  const lo = T.min === "" ? 0 : +T.min * T.unit, hi = T.max === "" ? Infinity : +T.max * T.unit;
  const list = T.items.filter(i => (!T.fmt.size || T.fmt.has(i.ext)) && (!T.kind.size || T.kind.has(i.kind)) && i.size >= lo && i.size <= hi);
  T.list = list;
  const q = s => s.rel ? `rel=${encodeURIComponent(s.rel)}` : `path=${encodeURIComponent(s.path)}`;
  $("#arttable").innerHTML = `<div class="row" style="margin-bottom:8px">${gicon(m.grp, 22)}<div style="min-width:0;flex:1"><h2 style="margin:0" class="ell">${esc(m.name)}</h2><div class="small dim">${toolPill(m.tool)} ${esc(m.evidence)} · ${num(T.items.length)} of ${num(T.totalRows)} rows have viewable media</div></div><button class="sm" onclick="S.art.thumbs=false;loadArtTable()">▦ Table view</button></div>
    <div class="mtf"><span class="small dim">Size</span><input type="number" min="0" placeholder="min" value="${esc(T.min)}" style="width:80px" onchange="S.mt.min=this.value;mediaThumbs(S.mtMeta)"><span class="dim">–</span><input type="number" min="0" placeholder="max" value="${esc(T.max)}" style="width:80px" onchange="S.mt.max=this.value;mediaThumbs(S.mtMeta)">
      <select style="width:auto" onchange="S.mt.unit=+this.value;mediaThumbs(S.mtMeta)">${[[1024, "KB"], [1048576, "MB"], [1073741824, "GB"]].map(([v, l]) => `<option value="${v}" ${T.unit === v ? "selected" : ""}>${l}</option>`).join("")}</select>
      <span class="small dim" style="margin-left:10px">Format</span>${fmts.map(f => `<span class="chip ${T.fmt.has(f) ? "on" : ""}" onclick="S.mt.fmt.has('${f}')?S.mt.fmt.delete('${f}'):S.mt.fmt.add('${f}');mediaThumbs(S.mtMeta)">${esc(f)} <span class="dim">${T.items.filter(i => i.ext === f).length}</span></span>`).join("")}
      ${kinds.length > 1 ? `<span class="small dim" style="margin-left:10px">Kind</span>${kinds.map(k => `<span class="chip ${T.kind.has(k) ? "on" : ""}" onclick="S.mt.kind.has('${k}')?S.mt.kind.delete('${k}'):S.mt.kind.add('${k}');mediaThumbs(S.mtMeta)">${k}</span>`).join("")}` : ""}
      <span class="spacer"></span>${["S", "M", "L"].map(z => `<button class="sm ${T.size === z ? "primary" : ""}" onclick="S.mt.size='${z}';mediaThumbs(S.mtMeta)">${z}</button>`).join("")}<span class="mono small dim">${num(list.length)} shown</span></div>
    <div class="fgal fgal-${T.size}" style="max-height:calc(100vh - 360px);overflow:auto">${list.slice(0, 1500).map((i, k) => `<div class="ftile" data-i="${k}" onclick="mtPick(${k})">${i.kind === "image" ? `<img loading="lazy" src="/api/thumb?${q(i.src)}" onerror="this.replaceWith(Object.assign(document.createElement('div'),{className:'nothumb',textContent:'🖼'}))">` : `<div class="nothumb">${i.kind === "video" ? "🎞" : "🎙"}</div>`}<div class="cap" title="${esc(i.path || "")}"><span class="ell" style="flex:1">${esc(i.name)}</span><span class="dim">${human(i.size)}</span></div><div class="cap2 ell" title="${esc(i.path || "")}">${esc(i.path || "")}</div></div>`).join("")}</div>
    ${list.length > 1500 ? `<div class="small dim">Showing the first 1,500 — narrow the filters.</div>` : ""}${T.items.length ? "" : '<div class="empty">No rows of this artifact point at a media file DFIR-AIO can read.</div>'}`;
  S.mtMeta = m;
}
function mtPick(k) {
  const i = S.mt.list[k], m = S.mtMeta;
  document.querySelectorAll("#arttable .ftile.sel").forEach(e => e.classList.remove("sel")); document.querySelector(`#arttable .ftile[data-i="${k}"]`)?.classList.add("sel");
  const q = i.src.rel ? `rel=${encodeURIComponent(i.src.rel)}` : `path=${encodeURIComponent(i.src.path)}`;
  const raw = i.src.rel ? `/api/media/file?${q}` : `/api/rawfile?${q}`;
  const el = $("#artdetail"); el.classList.remove("hidden");
  el.innerHTML = `<div class="row"><b class="ell" style="flex:1">${esc(i.name)}</b><button class="ghost sm" onclick="$('#artdetail').classList.add('hidden')">✕</button></div>
    ${i.kind === "video" ? `<video src="${raw}" controls class="detail-img"></video>` : i.kind === "audio" ? `<audio src="${raw}" controls style="width:100%"></audio>` : `<img src="${raw}" class="detail-img" style="max-height:50vh">`}
    <div class="small dim">${esc(i.ext)} · ${human(i.size)}</div>
    <div class="row" style="margin:8px 0;gap:6px">${i.kind !== "image" ? `<button class="sm" onclick='api("/api/vlc/open",${JSON.stringify(i.src)}).then(()=>toast("Opened in VLC")).catch(e=>toast(e.message,true))'>▶ Play in VLC</button>` : ""}<button class="sm" onclick='api("/api/hxd/open",${JSON.stringify(i.src)}).then(()=>toast("Opened a read-only copy in HxD")).catch(e=>toast(e.message,true))'>Open in HxD</button><button class="sm primary" onclick="showArtRow(${m.id},${i.rid})">Record &amp; tag…</button></div>`;
}

// ================================================================ Browser icons + Usernames & passwords (browsers)
const BROWSER_EMOJI = {
  "Google Chrome": "🟢", "Microsoft Edge": "🌐", "Brave": "🦁", "Mozilla Firefox": "🦊", "Apple Safari": "🧭",
  "Opera": "🔴", "Vivaldi": "🎻", "Samsung Internet": "🔵", "Tor Browser": "🧅", "Yandex": "🟡", "UC Browser": "🐿",
  "Browser (unknown)": "🌐"
};
const brIcon = b => `<span class="bricon" title="${esc(b || "Browser")}">${BROWSER_EMOJI[b] || "🌐"}</span>`;
function browserOf(s) {
  const l = (s || "").toLowerCase();
  const pats = [["Microsoft Edge", /edge|msedge|emmx/], ["Brave", /brave/], ["Opera", /opera/], ["Vivaldi", /vivaldi/],
    ["Samsung Internet", /sbrowser|samsung internet/], ["Yandex", /yandex/], ["Tor Browser", /tor ?browser/],
    ["Mozilla Firefox", /firefox|mozilla|gecko/], ["Google Chrome", /chrome|chromium/], ["Apple Safari", /safari|webkit/]];
  for (const [n, rx] of pats) if (rx.test(l)) return n;
  return "";
}

VIEWS.browsercreds = async () => {
  if (!needCase()) return;
  $("#view").innerHTML = `<div class="small dim" style="letter-spacing:.12em;font:600 11px var(--mono)">EVIDENCE</div>
    <div class="row"><h1 style="margin-top:2px">Usernames &amp; passwords recovered from browsers</h1><span class="spacer"></span><button class="sm" onclick="bcDecrypt()" title="Offline-decrypt Chrome/Edge saved passwords using the user's Windows account password">🔓 Decrypt Chrome/Edge saved passwords…</button></div>
    <p class="lead small">Logins and autofill the parsers pulled from browser databases, plus the browser credential stores found in the file system — with full paths. Chrome/Edge passwords are encrypted with Windows DPAPI; supply the user's account password to decrypt them offline from the image (nothing is brute-forced).</p>
    <div id="bcdec"></div>
    <div id="bcbody"><div class="scan"></div></div>`;
  const d = await api("/api/browsercreds");
  const box = $("#bcbody");
  const chips = d.by_browser.length ? `<div class="row" style="gap:8px;flex-wrap:wrap;margin-bottom:12px">${d.by_browser.map(b => `<span class="chip on">${brIcon(b.browser)} ${esc(b.browser)} <span class="dim">${b.records ? b.records + " login" + (b.records === 1 ? "" : "s") : ""}${b.records && b.stores ? " · " : ""}${b.stores ? b.stores + " store" + (b.stores === 1 ? "" : "s") : ""}</span></span>`).join("")}</div>` : "";
  const recs = d.records.length ? `<div class="card" style="margin-bottom:14px"><div class="row"><h3 style="margin:0">Recovered logins</h3><span class="spacer"></span><span class="small dim">${num(d.records.length)} from parsers</span></div>
      <div class="tbl-wrap" style="max-height:48vh"><table class="t"><tr><th>Browser</th><th>Username / account</th><th>Password</th><th>Site / service</th><th>Tool</th><th>Source path</th><th></th></tr>
      ${d.records.map(r => `<tr><td style="white-space:nowrap">${brIcon(r.browser)} ${esc(r.browser)}</td><td class="mono small">${esc(r.username || "—")}</td><td class="mono small">${r.password ? `<span class="pwcell" data-pw="${esc(r.password)}">••••••••</span> <a href="javascript:void 0" class="small" onclick="this.previousElementSibling.textContent=this.previousElementSibling.dataset.pw;this.remove()">show</a>` : '<span class="dim">—</span>'}</td><td class="small" title="${esc(r.url)}">${esc((r.url || "").slice(0, 60))}</td><td class="small">${esc(TOOL_LABEL[r.tool] || r.tool)}</td><td class="pathcell">${esc(r.source || "")}</td><td><button class="sm ghost" onclick="openArtifact(${r.tid},${r.rid})" title="Open this record">↗</button></td></tr>`).join("")}</table></div></div>` : "";
  const stores = d.stores.length ? `<div class="card"><div class="row"><h3 style="margin:0">Browser credential stores on disk</h3><span class="spacer"></span><span class="small dim">${num(d.stores.length)} file(s)</span></div>
      <p class="small dim">These hold saved passwords/autofill. Open a file from the File System view to export it, run it through Crush, or decrypt it with the right secret.</p>
      <div class="tbl-wrap" style="max-height:48vh"><table class="t"><tr><th>Browser</th><th>File</th><th>Holds</th><th>Profile</th><th>Source path</th><th>To open it</th><th></th></tr>
      ${d.stores.map(s => `<tr class="${s.deleted ? "del" : ""}"><td style="white-space:nowrap">${brIcon(s.browser)} ${esc(s.browser)}</td><td class="mono small">${esc(s.name)}${s.deleted ? ' <span class="pill bad">deleted</span>' : ""}${s.carved ? ' <span class="pill warn">carved</span>' : ""}</td><td class="small">${esc(s.holds)}</td><td class="small mono">${esc(s.profile || "—")}</td><td class="pathcell">${esc(s.path)}</td><td class="small dim">${esc(s.needs)}</td><td>${s.ev && s.node ? `<button class="sm ghost" onclick='openInTree(${JSON.stringify(s.ev)},${JSON.stringify(s.node)})' title="Open in File System">📁</button>` : ""}</td></tr>`).join("")}</table></div></div>` : "";
  box.innerHTML = (chips + recs + stores) || `<div class="notice info">No browser logins or credential stores found yet. Add a data source and run Data Options → Process; browser parsers (iLEAPP, ALEAPP, Dissect) and the file catalog feed this page.</div>`;
};
// Offline Chrome/Edge decryption: asks for the user's Windows account password, decrypts DPAPI-protected
// saved passwords from the image, and shows the plaintext here (not written back to the case).
function bcDecrypt() {
  modal(`<h2>🔓 Decrypt Chrome/Edge saved passwords</h2>
    <p class="small dim">Chrome and Edge encrypt saved passwords with Windows DPAPI, keyed to the user's account. Enter that user's <b>Windows logon password</b> to decrypt them offline from the image. The password is used only to derive the DPAPI key; it isn't stored, and the recovered passwords are shown here for this session only, not saved into the case.</p>
    <label>User's Windows account password</label><input id="bcpw" type="password" autocomplete="off" placeholder="e.g. the suspect's login password">
    <div class="row" style="margin-top:14px"><span class="spacer"></span><button onclick="closeModal()">Cancel</button><button class="primary" onclick="bcDecryptGo()">Decrypt</button></div>`);
  setTimeout(() => $("#bcpw") && $("#bcpw").focus(), 50);
}
async function bcDecryptGo() {
  const pw = $("#bcpw") ? $("#bcpw").value : "";
  if (!pw) return toast("Enter the Windows account password.", true);
  closeModal();
  const box = $("#bcdec");
  box.innerHTML = '<div class="card" style="margin-bottom:14px"><div class="scan"></div><div class="small dim">Extracting Login Data, Local State and DPAPI master keys from the image and decrypting…</div></div>';
  let r;
  try { r = await api("/api/browserdecrypt", { password: pw }); }
  catch (e) { box.innerHTML = `<div class="card" style="margin-bottom:14px"><div class="small red">${esc(e.message || e)}</div></div>`; return; }
  const s = r.stats || {};
  if (!r.records || !r.records.length) {
    box.innerHTML = `<div class="card" style="margin-bottom:14px"><div class="small amber">No passwords decrypted. ${s.decrypted === 0 && s.total ? "The password may be wrong for this user, or the DPAPI master key wasn't recoverable." : "No Chrome/Edge Login Data was found for a user with DPAPI keys in this image."}</div>${(s.skipped || []).length ? `<div class="small dim" style="margin-top:6px">Skipped: ${esc(s.skipped.join("; "))}</div>` : ""}</div>`;
    return;
  }
  box.innerHTML = `<div class="card" style="margin-bottom:14px"><div class="row"><h3 style="margin:0">🔓 Decrypted Chrome/Edge passwords</h3><span class="spacer"></span><span class="small dim">${num(s.decrypted)}/${num(s.total)} decrypted · ${s.profiles} profile(s)</span></div>
    <div class="tbl-wrap" style="max-height:52vh"><table class="t"><tr><th>Browser</th><th>Username</th><th>Password</th><th>Site</th><th>Method</th><th>Source</th></tr>
    ${r.records.map(x => `<tr><td style="white-space:nowrap">${brIcon(x.browser)} ${esc(x.browser)}</td><td class="mono small">${esc(x.username || "—")}</td><td class="mono small">${x.password ? `<span class="pwcell" data-pw="${esc(x.password)}">••••••••</span> <a href="javascript:void 0" class="small" onclick="this.previousElementSibling.textContent=this.previousElementSibling.dataset.pw;this.remove()">show</a>` : `<span class="dim">${esc((x.method || "").startsWith("error") ? x.method : "—")}</span>`}</td><td class="small" title="${esc(x.url)}">${esc((x.url || "").slice(0, 60))}</td><td class="small dim">${esc(x.method || "")}</td><td class="pathcell small">${esc(x.source || "")}</td></tr>`).join("")}</table></div></div>`;
}


// ================================================================ Boot as VM (VMware)
VIEWS.vmboot = async () => {
  if (!needCase()) return;
  await refreshEvidence();
  const imgs = S.evidence.filter(e => e.kind === "image");
  $("#view").innerHTML = `<div class="small dim" style="letter-spacing:.12em;font:600 11px var(--mono)">ANALYSIS</div>
    <h1 style="margin-top:2px">Boot as VM <span class="tag">// VMWARE</span></h1>
    <p class="lead small">Builds a VMware virtual machine that boots a disk image, the way Arsenal Image Mounter or OSForensics do. The image is <b>only read</b> — a working copy is made and the VM runs with the disk in independent-nonpersistent mode, so nothing is written back to your evidence. Best-effort: some images (NVMe/RAID controllers, BitLocker, Secure Boot/TPM) may need extra steps, and a Windows 11 image boots as Windows 11, not 10.</p>
    <div class="notice">You need <b>VMware Workstation or the free VMware Player</b> installed and located on the <a href="#tools">Tools</a> page. Building the working disk needs free space about the size of the full (uncompressed) image.</div>
    ${imgs.length ? imgs.map(e => `<div class="card" id="vmb-${e.id}" style="margin-bottom:12px"><div class="row"><span class="mono green">${e.id}</span><b class="ell">${esc(e.name)}</b><span class="small dim">${esc(e.label || e.type)} · ${human(e.size)}</span><span class="spacer"></span><button class="sm" onclick="vmbPlan('${e.id}')">Inspect…</button></div><div id="vmb-body-${e.id}"></div></div>`).join("") : '<div class="empty">No disk-image evidence. Add an E01 / raw / VMDK on <a href="#evidence">Data Sources</a>.</div>'}`;
};
async function vmbPlan(ev) {
  const box = $("#vmb-body-" + ev); box.innerHTML = '<div class="scan"></div>';
  let p; try { p = await api("/api/vmboot/plan?ev=" + ev); } catch (e) { box.innerHTML = `<div class="small red">${esc(e.message || e)}</div>`; return; }
  S.vmb = S.vmb || {}; S.vmb[ev] = p;
  const opts = p.guest_os_options.map(([v, l]) => `<option value="${v}" ${v === p.plan.guestos ? "selected" : ""}>${esc(l)}</option>`).join("");
  box.innerHTML = `<div class="kv" style="margin-top:10px">
      <div class="k">Detected OS</div><div>${esc(p.os || "unknown")}</div>
      <div class="k">Partition scheme</div><div>${p.scheme.toUpperCase()} → firmware ${p.plan.firmware.toUpperCase()}, boot disk on ${p.plan.controller.toUpperCase()}</div>
      <div class="k">Full disk size</div><div>${human(p.size)}</div>
      <div class="k">Free space on case drive</div><div class="${p.enough_space ? "" : "red"}">${human(p.free)} ${p.enough_space ? "" : "— not enough for the working copy"}</div>
      <div class="k">VMware</div><div class="${p.vmware ? "" : "amber"}">${p.vmware ? "found" : "not located — install/locate it on the Tools page"}</div></div>
    <div class="row" style="margin-top:12px;gap:10px;flex-wrap:wrap">
      <label class="small dim">Guest OS</label><select id="vmb-os-${ev}" style="width:auto">${opts}</select>
      <label class="small dim">RAM (MB)</label><input id="vmb-mem-${ev}" type="number" value="4096" style="width:90px">
      <label class="small dim">CPUs</label><input id="vmb-cpu-${ev}" type="number" value="2" style="width:60px">
      <label class="chk" style="margin:0"><input type="checkbox" id="vmb-persist-${ev}"> Keep changes between runs</label>
      <span class="spacer"></span>
      <button class="primary" ${p.enough_space ? "" : "disabled"} onclick="vmbBuild('${ev}')">Build working disk & boot</button></div>
    <div class="small dim" style="margin-top:6px">If the VM stops at <span class="mono">0x7B INACCESSIBLE_BOOT_DEVICE</span>, run <span class="mono">boot-fix-if-needed.bat</span> in the VM folder (instructions are inside it).</div>`;
}
async function vmbBuild(ev) {
  const body = { ev, guestos: $("#vmb-os-" + ev).value, guestos_name: (S.vmb[ev] || {}).os,
    mem: +$("#vmb-mem-" + ev).value || 4096, cpus: +$("#vmb-cpu-" + ev).value || 2,
    persistent: $("#vmb-persist-" + ev).checked, launch: true };
  await guard(async () => { const r = await api("/api/vmboot/build", body); toast("Building the VM — this copies the whole disk, watch Jobs for progress. VMware opens when it's ready."); go("jobs"); });
}
