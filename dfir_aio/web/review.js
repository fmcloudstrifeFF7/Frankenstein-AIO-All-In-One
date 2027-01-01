"use strict";
/* Dashboard, Artifact explorer (artifacts / timeline / tagged / locations) and universal search */

const GROUP_ICON = {
  "Chats & Messages": '<path d="M4 5h16v10H8l-4 4z"/>',
  "Calls & Contacts": '<path d="M5 4h4l2 5-2.5 1.5a11 11 0 0 0 5 5L15 13l5 2v4a2 2 0 0 1-2 2A16 16 0 0 1 3 6a2 2 0 0 1 2-2"/>',
  "Email": '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>',
  "Location & Travel": '<path d="M12 21s-7-6.2-7-12a7 7 0 0 1 14 0c0 5.8-7 12-7 12z"/><circle cx="12" cy="9" r="2.5"/>',
  "Web Related": '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3.5 3 14.5 0 18M12 3c-3 3.5-3 14.5 0 18"/>',
  "Media": '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="10" r="2"/><path d="m21 17-5-5-9 8"/>',
  "Accounts & Identity": '<circle cx="12" cy="8" r="4"/><path d="M4 21c1-4 4-6 8-6s7 2 8 6"/>',
  "Connected Devices & Network": '<rect x="7" y="2" width="10" height="20" rx="2"/><path d="M2 9v6M22 9v6"/>',
  "Applications": '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  "Documents": '<path d="M5 3h10l4 4v14H5z"/><path d="M9 12h6M9 16h6"/>',
  "File System": '<path d="M3 6a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
  "Operating System": '<rect x="3" y="4" width="18" height="13" rx="2"/><path d="M8 21h8M12 17v4"/>',
  "Memory": '<rect x="5" y="7" width="14" height="10" rx="1"/><path d="M8 7V4M12 7V4M16 7V4M8 20v-3M12 20v-3M16 20v-3"/>',
  "Detections & Alerts": '<path d="M12 3 2 21h20z"/><path d="M12 10v5M12 18v.5"/>',
  "Keyword Search": '<circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/>',
  "Audio Transcripts": '<path d="M12 3a3 3 0 0 0-3 3v6a3 3 0 0 0 6 0V6a3 3 0 0 0-3-3z"/><path d="M5 11a7 7 0 0 0 14 0"/>',
  "Smart Glasses": '<circle cx="6.5" cy="13" r="3.5"/><circle cx="17.5" cy="13" r="3.5"/><path d="M10 13h4M3 13V9M21 13V9"/>',
  "Other": '<circle cx="5" cy="12" r="1.5"/><circle cx="12" cy="12" r="1.5"/><circle cx="19" cy="12" r="1.5"/>',
};
const GROUP_COLOR = {
  "Chats & Messages": "#3AD4FF", "Calls & Contacts": "#39FF88", "Email": "#7FB2FF", "Location & Travel": "#FF7A59",
  "Web Related": "#B48CFF", "Media": "#FFB000", "Accounts & Identity": "#F25F9C", "Connected Devices & Network": "#2DD4BF",
  "Applications": "#9BE15D", "Documents": "#E2C779", "File System": "#8FA3B0", "Operating System": "#6EA8C8",
  "Memory": "#C792EA", "Detections & Alerts": "#FF4D5E", "Keyword Search": "#FFD166", "Audio Transcripts": "#64D2FF",
  "Smart Glasses": "#FF9F43", "Other": "#7D9389",
};
const gicon = (g, size = 20) => `<svg viewBox="0 0 24 24" width="${size}" height="${size}" style="stroke:${GROUP_COLOR[g] || "#7D9389"};fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;flex:none">${GROUP_ICON[g] || GROUP_ICON.Other}</svg>`;
const num = n => (+n || 0).toLocaleString();
const TOOL_LABEL = { ileapp: "iLEAPP", aleapp: "ALEAPP", rleapp: "RLEAPP", dleapp: "DLEAPP", volatility3: "Volatility", velociraptor: "Velociraptor",
  spectacular: "SpecTacular", metaai: "Meta AI parser", gleapp: "GLEAPP", dissect: "Dissect", sleuthkit: "Sleuth Kit", chainsaw: "Chainsaw", yara: "YARA",
  search: "Keyword search", inventory: "Inventory", whisper: "Whisper", clip: "CLIP" };
const toolPill = t => `<span class="pill tool">${esc(TOOL_LABEL[t] || t)}</span>`;

function histogramSvg(h, height = 120, clickable = true) {
  if (!h || !h.bins || !h.bins.length) return '<div class="empty small">No timestamped artifacts yet.</div>';
  const max = Math.max(...h.bins.map(b => b.count), 1), n = h.bins.length, W = 1000, bw = W / n;
  const bars = h.bins.map((b, i) => {
    const bh = Math.max(b.count ? 2 : 0, (b.count / max) * (height - 22));
    return `<rect x="${(i * bw + 0.5).toFixed(1)}" y="${(height - 18 - bh).toFixed(1)}" width="${Math.max(1, bw - 1.5).toFixed(1)}" height="${bh.toFixed(1)}" class="hbar" ${clickable ? `onclick="openTimeline(${b.start},${b.end})"` : ""}><title>${iso(b.start)} – ${iso(b.end)}\n${num(b.count)} events</title></rect>`;
  }).join("");
  const ticks = [0, Math.floor(n / 2), n - 1].map(i => `<text x="${Math.min(W - 70, i * bw)}" y="${height - 3}" class="htick">${iso(h.bins[i].start).slice(0, 10)}</text>`).join("");
  return `<svg viewBox="0 0 ${W} ${height}" preserveAspectRatio="none" class="hist" style="height:${height}px">${bars}${ticks}</svg>`;
}
const iso = e => e == null ? "" : new Date(e * 1000).toISOString().replace("T", " ").slice(0, 19);

// ================================================================ DASHBOARD
VIEWS.dashboard = async () => {
  if (!needCase()) return;
  $("#view").innerHTML = '<div class="scan"></div>';
  const d = await api("/api/dashboard");
  const c = d.case, st = d.stats, g = d.gleapp;
  const tile = (n, l, cls = "", click = "") => `<div class="card stat ${click ? "click" : ""}" ${click ? `onclick="${click}"` : ""}><div class="n ${cls}">${num(n)}</div><div class="l">${l}</div></div>`;
  const empty = !st.rows;
  $("#view").innerHTML = `
    <div class="row"><h1>${esc(c.name || c.number)} <span class="tag">// CASE DASHBOARD</span></h1><span class="spacer"></span>
      <button onclick="go('analyze')">${icon("analyze")} Analyze</button><button onclick="genReport()">Case report</button></div>
    <p class="lead">${esc(c.description || "")} <span class="mono dim">· ${esc(c.number || "")} · ${esc(c.examiner || "")}</span></p>
    <div class="grid g8" style="margin-bottom:16px">
      ${tile(d.evidence.length, "Evidence sources", "", "go('evidence')")}${tile(st.rows, "Artifacts", "", "go('artifacts')")}
      ${tile(st.timeline_events, "Timeline events", "cyan", "openTimeline()")}${tile(st.geo_points, "Locations", "amber", "S.artTab='geo';go('artifacts')")}
      ${tile(d.media_files ?? 0, "Media files", "", "S.ma&&(S.ma.cat='all');go('mediaan')")}${tile(d.detections, "Detections", d.detections ? "red" : "", "openGroup('Detections & Alerts')")}
      ${tile(st.tagged, "Tagged items", "violet", "go('report')")}${tile(d.jobs.running + d.jobs.queued, "Jobs running", d.jobs.running ? "green" : "dim", "go('jobs')")}
    </div>
    <div class="card" id="devcard" style="margin-bottom:16px"><div class="row"><h3 style="margin:0">Identified Device</h3><span class="small dim" id="devupd"></span><span class="spacer"></span><span id="devmode" class="row" style="gap:4px;margin-right:8px"></span><button class="ghost sm" onclick="loadDevices(true)" title="Search the registries, iLEAPP/ALEAPP results, plists and account databases again">Refresh</button></div><div id="devbody"><div class="small dim">Looking for device identifiers…</div></div></div>
    ${empty ? `<div class="notice info">No artifacts yet. Run iLEAPP, ALEAPP, Igor, Dissect, Volatility, SpecTacular, GLEAPP or a Velociraptor import from <a href="#analyze">Analyze</a> — their results land here automatically and become searchable from the bar at the top.</div>` : ""}
    <div class="grid dash2">
      <div class="card"><div class="row"><h3>Artifact categories</h3><span class="spacer"></span><a href="#artifacts" class="small">Explore all</a></div>
        <div class="cats">${st.by_group.map(x => `<div class="cat-tile" onclick="openGroup(${esc(JSON.stringify(x.grp))})">${gicon(x.grp, 26)}<div><div class="cn">${num(x.rows)}</div><div class="cl">${esc(x.grp)}</div><div class="cs">${x.tables} artifact${x.tables > 1 ? "s" : ""}</div></div></div>`).join("") || '<div class="dim small">Nothing imported yet.</div>'}</div></div>
      <div class="card"><h3>Evidence sources</h3>
        ${d.evidence.map(e => `<div class="evrow" onclick="S.fsEv='${e.id}';go('files')"><span class="mono green">${e.id}</span><div style="min-width:0;flex:1"><div class="ell">${esc(e.name)}</div><div class="small dim ell">${esc(e.label)} · ${human(e.size)}</div></div><div style="text-align:right"><div class="mono">${num(e.artifacts)}</div><div class="small dim">artifacts</div></div></div>`).join("") || '<div class="dim small">No evidence yet.</div>'}</div>
    </div>
    <div class="card" style="margin-top:16px"><div class="row"><h3>Activity timeline</h3><span class="small dim">${st.timeline_events ? `${iso(d.histogram.start).slice(0, 10)} → ${iso(d.histogram.end).slice(0, 10)} · click a bar to open those events` : ""}</span><span class="spacer"></span><a class="small" href="javascript:openTimeline()">Open timeline</a></div>
      ${histogramSvg(d.histogram, 130)}</div>
    <div class="grid dash3" style="margin-top:16px">
      <div class="card"><h3>Largest artifacts</h3><table class="t">${st.top.map(t => `<tr class="click" onclick="openArtifact(${t.id})"><td style="width:26px">${gicon(t.grp, 16)}</td><td><div class="ell">${esc(t.name)}</div><div class="small dim">${esc(TOOL_LABEL[t.tool] || t.tool)} · ${esc(t.evidence)}</div></td><td class="mono" style="text-align:right">${num(t.rows)}</td></tr>`).join("") || '<tr><td class="dim small">—</td></tr>'}</table></div>
      <div class="card"><h3>Media analysis</h3>
        <div class="kv"><div class="k">Pictures</div><div class="mono">${num((d.media && d.media.pictures) || 0)}</div>
        <div class="k">Videos</div><div class="mono">${num((d.media && d.media.videos) || 0)}</div>
        <div class="k">With GPS (EXIF)</div><div class="mono">${num((d.media && d.media.gps) || 0)}</div>
        <div class="k">Scanned by AI</div><div class="mono">${num(d.ai.indexed)}</div>
        <div class="k">AI-generated ≥ 50%</div><div class="mono ${d.ai.flagged ? "amber" : ""}">${num(d.ai.flagged)}</div></div>
        <div class="row" style="margin-top:12px"><button class="sm" onclick="go('mediaan')">Open Media Analysis</button><button class="sm" onclick="go('media')">AI search</button></div></div>
      <div class="card"><div class="row"><h3 style="margin:0">Recently tagged</h3><span class="spacer"></span><a class="small" href="#report">Report →</a></div>${d.tagged.length ? d.tagged.map(t => `<div class="evrow" onclick="openArtifact(${t.tid},${t.rid})"><span class="pill violet">${esc(t.tag)}</span><div style="min-width:0;flex:1"><div class="ell small">${esc(t.artifact)}</div><div class="small dim ell">${esc(t.note || t.summary)}</div></div></div>`).join("") : '<div class="dim small">Tag rows in the Artifacts view to collect evidential items here and in the report.</div>'}
        <h3 style="margin-top:16px">By tool</h3><div class="chips">${st.by_tool.map(t => `<span class="chip">${esc(TOOL_LABEL[t.tool] || t.tool)} <span class="dim">${num(t.rows)}</span></span>`).join("")}</div></div>
    </div>
    <div id="insights" style="margin-top:16px"></div>`;
  loadDevices(false);
  loadInsights();
};

// ---------------------------------------------------------------- Dashboard insights (charts for mobile + computer)
const CHART_COLORS = ["#4f9cf0", "#52c41a", "#faad14", "#f5455c", "#9b6bf0", "#13c2c2", "#eb7d3c", "#8fbf3f", "#d94fd0", "#6a7bd1"];
function pieSvg(data) {
  if (!data || !data.length) return `<div class="dim small" style="padding:14px">No data available.</div>`;
  const total = data.reduce((a, d) => a + d.count, 0) || 1;
  const cx = 75, cy = 75, r = 70;
  let ang = -Math.PI / 2, arcs = "";
  data.forEach((d, i) => {
    const frac = d.count / total, a2 = ang + frac * 2 * Math.PI;
    const x1 = cx + r * Math.cos(ang), y1 = cy + r * Math.sin(ang), x2 = cx + r * Math.cos(a2), y2 = cy + r * Math.sin(a2);
    const large = frac > 0.5 ? 1 : 0;
    arcs += data.length === 1
      ? `<circle cx="${cx}" cy="${cy}" r="${r}" fill="${CHART_COLORS[0]}"/>`
      : `<path d="M${cx},${cy} L${x1.toFixed(1)},${y1.toFixed(1)} A${r},${r} 0 ${large},1 ${x2.toFixed(1)},${y2.toFixed(1)} Z" fill="${CHART_COLORS[i % CHART_COLORS.length]}"><title>${esc(d.label)}: ${d.count}</title></path>`;
    ang = a2;
  });
  const legend = data.map((d, i) => `<div class="row" style="gap:6px;align-items:center;font-size:12px;margin:2px 0">
    <span style="width:10px;height:10px;border-radius:2px;background:${CHART_COLORS[i % CHART_COLORS.length]};flex:none"></span>
    <span class="ell" title="${esc(d.label)}">${esc(d.label)}</span><span class="spacer"></span><span class="mono dim">${num(d.count)}</span></div>`).join("");
  return `<div style="display:flex;gap:14px;align-items:center;flex-wrap:wrap"><svg width="150" height="150" viewBox="0 0 150 150" style="flex:none">${arcs}</svg><div style="flex:1;min-width:150px">${legend}</div></div>`;
}
function recentList(items, kind) {
  if (!items || !items.length) return `<div class="dim small" style="padding:14px">No data available.</div>`;
  return `<ol style="margin:4px 0 0;padding-left:20px">${items.map(it => `<li style="margin:4px 0;font-size:12px">
    <span class="mono">${esc(it.label)}</span>${it.time ? `<div class="dim" style="font-size:11px">${esc((it.time || "").replace("T", " ").slice(0, 19))}</div>` : ""}</li>`).join("")}</ol>`;
}
const _chartCard = (title, body) => `<div class="card"><h3 style="margin-top:0">${title}</h3>${body}</div>`;
async function loadInsights() {
  const box = $("#insights"); if (!box) return;
  let d;
  try { d = await api("/api/dashboard/insights"); } catch (e) { box.innerHTML = ""; return; }
  let html = "";
  if (d.has_mobile) {
    const m = d.mobile;
    html += `<h2 style="margin:6px 0">📱 Phone insights</h2><div class="grid dash2" style="margin-bottom:8px">
      ${_chartCard("Top contacts messaged", pieSvg(m.messaged))}
      ${_chartCard("Top contacts called", pieSvg(m.called))}
      ${_chartCard("Top websites visited", pieSvg(m.websites))}
      ${_chartCard("Last 5 locations", recentList(m.locations))}
    </div>`;
  }
  if (d.has_computer) {
    const k = d.computer;
    html += `<h2 style="margin:12px 0 6px">💻 Computer insights</h2><div class="grid dash2">
      ${_chartCard("Top 5 websites visited", pieSvg(k.websites))}
      ${_chartCard("Top 5 USB devices", pieSvg(k.usb))}
      ${_chartCard("Last 5 searches", recentList(k.searches))}
      ${_chartCard("Last 5 downloads", recentList(k.downloads))}
    </div>`;
  }
  box.innerHTML = html;
}
// ---------------------------------------------------------------- Identified Device
const DEV_GROUPS = ["Device", "Cellular", "Accounts", "Network", "Connected wearables", "Other identifiers"];
const devFam = s => s.family || s.tool || "Other";
async function loadDevices(refresh) {
  const box = $("#devbody"); if (!box) return;
  if (refresh) box.innerHTML = '<div class="small dim">Searching registries, iLEAPP / ALEAPP results, plists and account databases…</div>';
  let d;
  try { d = refresh ? await api("/api/devices", {}) : await api("/api/devices"); }
  catch (e) { box.innerHTML = `<div class="small red">${esc(e.message || e)}</div>`; return; }
  S.devices = d;
  if ($("#devupd")) $("#devupd").textContent = d.updated ? ` · checked ${d.updated.replace("T", " ")}` : "";
  renderDevices();
}
const DEV_TOOL_ORDER = ["iLEAPP", "ALEAPP", "SpecTacular", "Meta AI parser (DFIR-AIO)", "Windows registry (DFIR-AIO)", "Dissect"];
function devToolRank(f) { const i = DEV_TOOL_ORDER.indexOf(f); return i < 0 ? 50 : i; }
function devHeadline(items) {
  const first = {}; items.forEach(i => { if (!(i.label in first)) first[i.label] = i.value; });
  const name = first["Device name"] || first["Computer name"] || first["Glasses model"] || "";
  const s = [first["Make / manufacturer"], first["Model"], first["Software version"]].filter(Boolean).join(" ");
  return [name, s].filter(Boolean).join(" — ");
}
function devMode(m) { S.devMode = m; try { localStorage.setItem("devMode2", m); } catch (e) {} renderDevices(); }
function devRow(label, value, sub, srcs, extra = "") {
  const tip = srcs.map(s => `${s.tool}${s.key && s.key !== label ? " [" + s.key + "]" : ""}\n  ${s.source}`).join("\n");
  return `<div class="devrow" title="${esc(tip)}"><div class="k">${esc(label)}</div><div class="v"><div class="mono">${esc(value)}${extra}</div><div class="s small dim ell">${esc(sub)}</div></div><button class="ghost sm devcp" onclick="event.stopPropagation();copyText(${esc(JSON.stringify(value))})" title="Copy">⧉</button></div>`;
}
function renderDevices() {
  const box = $("#devbody"), d = S.devices; if (!box || !d) return;
  if (!S.devMode) { try { S.devMode = localStorage.getItem("devMode2") || "tool"; } catch (e) { S.devMode = "tool"; } }
  const mode = S.devMode;
  const tb = $("#devmode");
  if (tb) tb.innerHTML = [["tool", "By tool"], ["category", "Combined"]].map(([k, l]) => `<button class="sm ${mode === k ? "primary" : "ghost"}" onclick="devMode('${k}')">${l}</button>`).join("");
  if (!d.devices.length) { box.innerHTML = '<div class="small dim">Add evidence to identify the device.</div>'; return; }
  box.innerHTML = d.devices.map(dv => {
    let body;
    if (!dv.items.length) body = `<div class="small dim">No identifiers found yet. They appear after the file listing finishes (Windows registry, iOS/Android system files) or after iLEAPP / ALEAPP / the Meta AI parser run on this source.</div>`;
    else if (mode === "tool") {
      // one section per tool (iLEAPP, ALEAPP, SpecTacular, Meta AI parser, registry ...), each laid out by category
      const fams = {};
      dv.items.forEach(i => { const seen = new Set(); i.sources.forEach(s => { const f = devFam(s); if (seen.has(f)) return; seen.add(f);
        (fams[f] = fams[f] || []).push({ i, srcs: i.sources.filter(x => devFam(x) === f) }); }); });
      const order = Object.keys(fams).sort((a, b) => devToolRank(a) - devToolRank(b) || fams[b].length - fams[a].length);
      body = order.map(f => {
        // SpecTacular: show only the Device column (make/model/serial/detected). The glasses' case, account
        // username and email are already covered by the Meta AI parser, so drop those columns here to save space.
        const famGroups = f === "SpecTacular" ? DEV_GROUPS.filter(g => g !== "Accounts" && g !== "Connected wearables") : DEV_GROUPS;
        const groups = famGroups.map(g => [g, fams[f].filter(x => x.i.group === g).sort((x, y) => x.i.label.localeCompare(y.i.label))]).filter(([, a]) => a.length);
        const head = devHeadline(fams[f].map(x => x.i));
        return `<div class="devtool"><div class="devth"><span class="pill tool">${esc(f)}</span>${head ? `<span class="mono small">${esc(head)}</span>` : ""}<span class="spacer"></span><span class="small dim">${fams[f].length} identifier${fams[f].length === 1 ? "" : "s"}</span></div>
          <div class="devgrid">${groups.map(([g, a]) => `<div class="devgrp"><div class="devgh">${esc(g)}</div>${a.map(({ i, srcs }) => devRow(i.label, i.value, srcs.map(x => x.tool).filter((v, n, all) => all.indexOf(v) === n).join(" · "), srcs)).join("")}</div>`).join("")}</div></div>`;
      }).join("");
    } else {
      const groups = DEV_GROUPS.map(g => [g, dv.items.filter(i => i.group === g)]).filter(([, a]) => a.length);
      body = `<div class="devgrid">${groups.map(([g, a]) => `<div class="devgrp"><div class="devgh">${esc(g)}</div>${a.map(i => {
        const fams = [...new Set(i.sources.map(devFam))];
        const conf = fams.length > 1 ? ` <span class="pill ok" title="Found by: ${esc(fams.join(", "))}">✓ ${fams.length} tools</span>` : "";
        return devRow(i.label, i.value, i.sources[0].tool + (i.sources.length > 1 ? ` · +${i.sources.length - 1} more source${i.sources.length > 2 ? "s" : ""}` : ""), i.sources, conf);
      }).join("")}</div>`).join("")}</div>`;
    }
    const nf = new Set(dv.items.flatMap(i => i.sources.map(devFam))).size;
    return `<div class="devsrc"><div class="row" style="margin:6px 0"><span class="mono green">${esc(dv.ev)}</span><b class="ell">${esc(dv.name)}</b><span class="small dim">${esc(dv.type)}</span><span class="spacer"></span>${dv.headline ? `<span class="pill">${esc(dv.headline)}</span>` : ""}<span class="small dim">${dv.items.length} identifier${dv.items.length === 1 ? "" : "s"} from ${nf} tool${nf === 1 ? "" : "s"}</span></div>${body}</div>`;
  }).join("");
}
function copyText(t) { try { navigator.clipboard.writeText(t); toast("Copied"); } catch (e) { prompt("Copy:", t); } }

// media tables: the Media group, and media hits elsewhere (e.g. SpecTacular's "Media hits" under Smart Glasses)
function isMediaTable(m) { return m && (m.grp === "Media" || /(media|photo|image|picture|video|camera roll|thumbnail)/i.test(m.name || "")); }
function openGroup(g) { S.art = { group: g }; S.artTab = "artifacts"; go("artifacts"); }
function openArtifact(tid, rid) { S.art = { tid, rid }; S.artTab = "artifacts"; if (location.hash === "#artifacts") route(); else go("artifacts"); }
function openTimeline(start, end) { S.tl = { start, end, offset: 0 }; S.artTab = "timeline"; if (location.hash === "#artifacts") route(); else go("artifacts"); }

// ================================================================ ARTIFACT EXPLORER
VIEWS.artifacts = async () => {
  if (!needCase()) return;
  await refreshEvidence();
  const tab = S.artTab || "artifacts";
  S.art = S.art || {};
  $("#view").innerHTML = `<div class="row"><h1>Artifacts <span class="tag">// ALL TOOLS, ONE VIEW</span></h1><span class="spacer"></span>
      <select id="artev" style="width:auto" onchange="S.artEv=this.value;route()"><option value="">All evidence</option>${S.evidence.map(e => `<option value="${e.id}" ${S.artEv === e.id ? "selected" : ""}>${e.id} ${esc(e.name)}</option>`).join("")}</select>
      <button class="ghost sm" onclick="reimportAll()" title="Re-read every finished tool run into the artifact database">Re-import</button></div>
    <div class="tabs">${[["artifacts", "Artifacts"], ["timeline", "Timeline"], ["tagged", "Tagged items"], ["geo", "Locations"]].map(([k, l]) => `<button class="${tab === k ? "on" : ""}" onclick="S.artTab='${k}';route()">${l}</button>`).join("")}</div>
    <div id="artbody"></div>`;
  if (tab === "artifacts") return artExplorer();
  if (tab === "timeline") return artTimeline();
  if (tab === "tagged") return artTagged();
  return artGeo();
};
async function reimportAll() { if (!confirm("Re-read every finished tool run into the artifact database? Tags on re-imported rows are kept only if row numbers are unchanged.")) return; await guard(async () => { const r = await api("/api/artifacts/reimport", {}); toast(`${num(r.rows)} rows imported`); route(); }); }

async function artExplorer() {
  const tree = (await api("/api/artifacts/tree" + (S.artEv ? "?evidence=" + S.artEv : ""))).groups;
  const all = tree.flatMap(g => g.tables);
  if (!all.length) { $("#artbody").innerHTML = '<div class="empty">No artifacts imported yet. Results from iLEAPP, ALEAPP, Igor, Volatility, Velociraptor, SpecTacular, Dissect, GLEAPP and the built-in modules appear here when their jobs finish.</div>'; return; }
  if (S.art.group && !S.art.tid) { const g = tree.find(x => x.group === S.art.group); if (g) S.art.tid = g.tables.sort((a, b) => b.rows - a.rows)[0].id; }
  if (!S.art.tid || !all.find(t => t.id === S.art.tid)) S.art.tid = all.sort((a, b) => b.rows - a.rows)[0].id;
  const open = S.artOpen || (S.artOpen = new Set());
  const cur = all.find(t => t.id === S.art.tid); if (cur) open.add(cur.grp);
  $("#artbody").innerHTML = `<div class="explorer"><div class="card tree" id="arttree">
      <input id="treeq" placeholder="Filter artifact names…" style="margin-bottom:8px" oninput="filterTree(this.value)">
      ${tree.map(g => `<div class="tg ${open.has(g.group) ? "open" : ""}" data-g="${esc(g.group)}"><div class="tgh" onclick="toggleGroup(this)">${gicon(g.group, 16)}<span class="ell" style="flex:1">${esc(g.group)}</span><span class="count">${num(g.count)}</span></div>
        <div class="tgb">${g.tables.sort((a, b) => a.name.localeCompare(b.name)).map(t => `<div class="ti ${t.id === S.art.tid ? "on" : ""}" data-n="${esc(t.name.toLowerCase())}" onclick="selectArtifact(${t.id})">${webBadge(g.group, t) ? webBadge(g.group, t) + " " : ""}<span class="ell" style="flex:1" title="${esc(t.name)}">${esc(t.name)}</span>${t.tagged ? `<span class="tagdot" title="${t.tagged} tagged"></span>` : ""}<span class="tt">${esc((TOOL_LABEL[t.tool] || t.tool).slice(0, 10))}</span><span class="count">${num(t.rows)}</span></div>`).join("")}</div></div>`).join("")}
    </div><div id="arttable" class="card" style="min-width:0;padding:14px"></div><div id="artdetail" class="card detail hidden"></div></div>`;
  await loadArtTable();
  if (S.art.rid) { showArtRow(S.art.tid, S.art.rid); S.art.rid = null; }
}
function toggleGroup(el) { const g = el.parentElement; g.classList.toggle("open"); const n = g.dataset.g; g.classList.contains("open") ? S.artOpen.add(n) : S.artOpen.delete(n); }
function filterTree(q) { q = q.toLowerCase(); document.querySelectorAll("#arttree .tg").forEach(g => { let any = false; g.querySelectorAll(".ti").forEach(t => { const m = !q || t.dataset.n.includes(q); t.style.display = m ? "" : "none"; any = any || m; }); g.style.display = any ? "" : "none"; if (q && any) g.classList.add("open"); }); }
function selectArtifact(tid) { S.art = { tid, offset: 0 }; document.querySelectorAll("#arttree .ti").forEach(e => e.classList.toggle("on", e.getAttribute("onclick") === `selectArtifact(${tid})`)); $("#artdetail").classList.add("hidden"); loadArtTable(); }

async function loadArtTable() {
  const a = S.art; a.offset = a.offset || 0;
  const qs = new URLSearchParams({ tid: a.tid, offset: a.offset, limit: 100, q: a.q || "", sort: a.sort ?? "", desc: a.desc ? 1 : 0, tagged: a.tagged ? 1 : 0 });
  const r = await api("/api/artifacts/rows?" + qs);
  const m = r.meta || {};
  if (S.art.conv && isChatTable(m)) return convView(m);
  if (S.art.thumbs && isMediaTable(m)) return mediaThumbs(m);
  const tcols = new Set(m.time_cols || []), mcols = new Set(m.media_cols || []);
  $("#arttable").innerHTML = `<div class="row" style="margin-bottom:10px">${gicon(m.grp, 22)}<div style="min-width:0"><h2 style="margin:0" class="ell">${esc(m.name)}</h2><div class="small dim">${(m.grp === "Web Related" && typeof browserOf === "function" && browserOf((m.name||"")+" "+(m.source||"")+" "+(m.tool||""))) ? `<span class="chip on" style="padding:1px 7px">${brIcon(browserOf((m.name||"")+" "+(m.source||"")+" "+(m.tool||"")))} ${esc(browserOf((m.name||"")+" "+(m.source||"")+" "+(m.tool||"")))}</span> ` : ""}${toolPill(m.tool)} ${esc(m.category || "")} · ${esc(m.evidence)} · ${num(m.rows)} rows${m.source ? ` · <span class="mono pathtxt">${esc(m.source)}</span>` : ""}</div></div><span class="spacer"></span>
      ${m.report_url ? `<a class="btn sm" href="${esc(m.report_url)}" target="_blank" style="padding:4px 10px;font-size:12px">Native report</a>` : ""}${isChatTable(m) ? `<button class="sm primary" onclick="S.art.conv=true;loadArtTable()">💬 Conversation view</button>` : ""}${isMediaTable(m) ? `<button class="sm primary" onclick="S.art.thumbs=true;loadArtTable()">🖼 Thumbnail view</button>` : ""}<button class="sm" onclick="sqlOnArtifact('${esc(m.view)}')">Query in SQL</button><button class="sm" onclick="exportArtifact(${m.id})">Export CSV</button></div>
    <div class="row" style="margin-bottom:8px;flex-wrap:nowrap"><input id="artq" value="${esc(a.q || "")}" placeholder="Filter rows (all columns)…" onkeyup="if(event.key==='Enter'){S.art.q=this.value;S.art.offset=0;loadArtTable()}"><label class="chk" style="margin:0;white-space:nowrap"><input type="checkbox" ${a.tagged ? "checked" : ""} onchange="S.art.tagged=this.checked;S.art.offset=0;loadArtTable()"> Tagged only</label><span class="mono dim" style="white-space:nowrap">${r.total ? a.offset + 1 : 0}–${Math.min(a.offset + 100, r.total)} of ${num(r.total)}</span><button class="sm" ${a.offset ? "" : "disabled"} onclick="S.art.offset-=100;loadArtTable()">◀</button><button class="sm" ${a.offset + 100 < r.total ? "" : "disabled"} onclick="S.art.offset+=100;loadArtTable()">▶</button></div>
    <div class="tbl-wrap" style="max-height:calc(100vh - 330px)"><table class="t art"><tr><th style="width:18px"></th>${r.columns.map((c, i) => `<th class="sortable ${tcols.has(c) ? "tcol" : ""}" onclick="sortArt(${i})">${esc(c)}${a.sort == i ? (a.desc ? " ▾" : " ▴") : ""}</th>`).join("")}</tr>
    ${r.rows.map(row => `<tr class="click" onclick="showArtRow(${a.tid},${row._rid},this)"><td>${row.tags.length ? '<span class="tagdot"></span>' : ""}</td>${row.cells.map((v, i) => { const c = r.columns[i]; if (mcols.has(c) && v) return `<td><span class="pill info">media</span></td>`; const pc = PATH_COL.test(c); return `<td class="${tcols.has(c) ? "mono tcell" : pc ? "pathcell" : ""}" title="${esc(v ?? "")}">${hlq(v, a.q, pc)}</td>`; }).join("")}</tr>`).join("")}</table>${r.rows.length ? "" : '<div class="empty">No rows match.</div>'}</div>`;
}
function webBadge(group, t) {
  if (group !== "Web Related" && !/web ?(history|visits|search|form)|browser|cookies?|downloads?|autofill|bookmarks?/i.test(t.name || "")) return "";
  if (typeof browserOf !== "function") return "";
  const b = browserOf((t.name || "") + " " + (t.source || "") + " " + (t.tool || ""));
  return b ? brIcon(b) : "";
}
const PATH_COL = /(path|source|file ?name|location|^file$|folder|directory|url)/i;   // shown in full, wrapped
function hlq(v, q, full) { let s = esc(v ?? ""); if (!full && s.length > 300) s = s.slice(0, 300) + "…"; if (q) { const t = q.replace(/"/g, "").split(/\s+/).filter(Boolean); for (const w of t) s = s.replace(new RegExp(w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi"), m => `<span class="hl">${m}</span>`); } return s; }
function sortArt(i) { if (S.art.sort == i) S.art.desc = !S.art.desc; else { S.art.sort = i; S.art.desc = false; } loadArtTable(); }
async function exportArtifact(tid) { await guard(async () => { const m = (await api(`/api/artifacts/rows?tid=${tid}&limit=1`)).meta; S.sqlPending = { kind: "artifacts", sql: `SELECT * FROM "${m.view}"` }; const s = await api("/api/sql/open", { kind: "artifacts" }); const r = await api("/api/sql/export", { s: s.id, sql: `SELECT * FROM "${m.view}"` }); toast(`${num(r.rows)} rows exported`); api("/api/reveal", { path: r.path }); }); }
function sqlOnArtifact(view) { S.sqlPending = { kind: "artifacts", sql: `SELECT *\nFROM "${view}"\nLIMIT 500` }; go("sql"); }

const TAGS = ["Evidence", "Bookmark", "Follow up", "Exculpatory", "Not relevant"];
async function showArtRow(tid, rid, tr) {
  document.querySelectorAll("#arttable tr.sel").forEach(x => x.classList.remove("sel")); if (tr) tr.classList.add("sel");
  const r = await api(`/api/artifacts/row?tid=${tid}&rid=${rid}`);
  const m = r.meta, tcols = new Set(m.time_cols || []);
  const el = $("#artdetail"); el.classList.remove("hidden");
  el.innerHTML = `<div class="row"><h3 style="margin:0">Row ${rid}</h3><span class="spacer"></span><button class="ghost sm" onclick="$('#artdetail').classList.add('hidden')">✕</button></div>
    <div class="small dim" style="margin:4px 0 10px">${toolPill(m.tool)} ${esc(m.name)} · ${esc(m.evidence)}</div>
    ${r.media.map(x => /\.(jpe?g|png|gif|webp|bmp|heic)$/i.test(x.path) ? `<img src="${esc(x.url)}" class="detail-img">` : /\.(mp4|mov|m4v|3gp)$/i.test(x.path) ? `<video src="${esc(x.url)}" controls class="detail-img"></video>` : /\.(m4a|mp3|amr|opus|wav|caf|aac)$/i.test(x.path) ? `<audio src="${esc(x.url)}" controls style="width:100%"></audio>` : `<a href="${esc(x.url)}" target="_blank">${esc(x.column)}</a>`).join("")}
    <div class="fields">${Object.entries(r.values).filter(([k, v]) => v !== null && v !== "").map(([k, v]) => `<div class="fk ${tcols.has(k) ? "cyan" : ""}">${esc(k)}</div><div class="fv">${linkify(v)}</div>`).join("")}</div>
    <h3 style="margin-top:14px">Tags</h3>
    <div class="chips" style="margin-bottom:8px">${r.tags.map(t => `<span class="chip on" title="Click to edit the note. ${esc(t.note || "")} — ${esc(t.examiner)} ${esc(t.ts)}" onclick='editTagNote(${tid},${rid},${esc(JSON.stringify(t.tag))},${esc(JSON.stringify(t.note || ""))})'>${esc(t.tag)}${t.note ? " · " + esc(t.note.slice(0, 50)) : ""} <span onclick="event.stopPropagation();tagRow(${tid},${rid},${esc(JSON.stringify(t.tag))},'',true)" style="cursor:pointer">✕</span></span>`).join("") || '<span class="small dim">None</span>'}</div>
    <div class="row" style="flex-wrap:nowrap"><select id="tagname" style="width:auto">${TAGS.map(t => `<option>${t}</option>`).join("")}</select><input id="tagnote" placeholder="Examiner note (optional)"><button class="sm primary" onclick="tagRow(${tid},${rid},$('#tagname').value,$('#tagnote').value)">Tag</button></div>`;
}
function linkify(v) { const s = String(v); return s.length > 4000 ? esc(s.slice(0, 4000)) + "…" : esc(s); }
async function tagRow(tid, rid, tag, note, remove) { await guard(async () => { await api("/api/artifacts/tag", { tid, rid, tag, note, remove: !!remove }); toast(remove ? "Tag removed" : `Tagged as ${tag}`); showArtRow(tid, rid); }); }

// ---------------- timeline
async function artTimeline() {
  const t = S.tl || (S.tl = { offset: 0 });
  const hq = S.artEv ? "?evidence=" + S.artEv : "";
  const [h, groups] = await Promise.all([api("/api/artifacts/histogram" + hq), api("/api/artifacts/tree" + hq)]);
  const toLocal = e => e == null ? "" : iso(e).replace(" ", "T").slice(0, 16);
  $("#artbody").innerHTML = `<div class="card" style="margin-bottom:12px">${histogramSvg(h, 110)}</div>
    <div class="row" style="margin-bottom:10px"><label class="small dim" style="margin:0">From (UTC)</label><input type="datetime-local" id="tls" value="${toLocal(t.start)}" style="width:auto"><label class="small dim" style="margin:0">To</label><input type="datetime-local" id="tle" value="${toLocal(t.end)}" style="width:auto">
      <select id="tlg" style="width:auto"><option value="">All categories</option>${groups.groups.map(g => `<option ${t.group === g.group ? "selected" : ""}>${esc(g.group)}</option>`).join("")}</select>
      <input id="tlq" placeholder="Contains…" value="${esc(t.q || "")}" style="max-width:240px"><button class="primary sm" onclick="applyTl()">Apply</button><button class="ghost sm" onclick="S.tl={offset:0};artTimeline()">Reset</button></div>
    <div id="tllist"><div class="scan"></div></div>`;
  const qs = new URLSearchParams({ offset: t.offset, limit: 200, q: t.q || "", group: t.group || "", evidence: S.artEv || "" });
  if (t.start != null) qs.set("start", t.start); if (t.end != null) qs.set("end", t.end);
  const r = await api("/api/artifacts/timeline?" + qs);
  $("#tllist").innerHTML = `<div class="row" style="margin-bottom:6px"><span class="mono dim">${r.total ? t.offset + 1 : 0}–${Math.min(t.offset + 200, r.total)} of ${num(r.total)} events (UTC)</span><span class="spacer"></span><button class="sm" ${t.offset ? "" : "disabled"} onclick="S.tl.offset-=200;artTimeline()">◀</button><button class="sm" ${t.offset + 200 < r.total ? "" : "disabled"} onclick="S.tl.offset+=200;artTimeline()">▶</button></div>
    <div class="card" style="padding:0"><table class="t">${r.events.map(e => `<tr class="click" onclick="openArtifact(${e.tid},${e.rid})"><td class="mono" style="white-space:nowrap">${esc(e.time)}</td><td style="white-space:nowrap">${gicon(e.group, 15)}</td><td style="max-width:220px"><div class="ell">${esc(e.artifact)}</div><div class="small dim">${esc(e.field)} · ${esc(TOOL_LABEL[e.tool] || e.tool)} · ${esc(e.evidence)}</div></td><td class="small">${esc(e.summary)}</td></tr>`).join("") || '<tr><td class="empty">No events in this range.</td></tr>'}</table></div>`;
}
function applyTl() { const p = v => v ? Math.floor(Date.parse(v + ":00Z") / 1000) : undefined; S.tl = { start: p($("#tls").value), end: p($("#tle").value), group: $("#tlg").value, q: $("#tlq").value, offset: 0 }; artTimeline(); }

// ---------------- tagged
async function artTagged() {
  const r = await api("/api/artifacts/tagged");
  $("#artbody").innerHTML = r.items.length ? `<div class="card" style="padding:0"><table class="t"><tr><th>Tag</th><th>Artifact</th><th>Note</th><th>Content</th><th>By</th></tr>${r.items.map(t => `<tr class="click" onclick="openArtifact(${t.tid},${t.rid})"><td><span class="pill violet">${esc(t.tag)}</span></td><td><div>${esc(t.artifact)}</div><div class="small dim">${esc(TOOL_LABEL[t.tool] || t.tool)} · ${esc(t.evidence)}</div></td><td class="small">${esc(t.note || "")}</td><td class="small">${esc(t.summary)}</td><td class="small dim">${esc(t.examiner)}<br>${esc(t.ts)}</td></tr>`).join("")}</table></div>`
    : '<div class="empty">Nothing tagged yet. Open any artifact row and tag it as Evidence, Bookmark, Follow up…</div>';
}

// ---------------- locations
async function artGeo() {
  const r = await api("/api/artifacts/geo");
  const pts = r.points;
  if (!pts.length) { $("#artbody").innerHTML = '<div class="empty">No coordinates found in the imported artifacts yet.</div>'; return; }
  const lats = pts.map(p => p.lat), lons = pts.map(p => p.lon);
  let [a, b, c, d] = [Math.min(...lats), Math.max(...lats), Math.min(...lons), Math.max(...lons)];
  const pad = Math.max(0.01, (b - a) * 0.08, (d - c) * 0.08); a -= pad; b += pad; c -= pad; d += pad;
  const W = 1000, H = 420, x = lon => (lon - c) / (d - c) * W, y = lat => H - (lat - a) / (b - a) * H;
  const dots = pts.slice(0, 5000).map((p, i) => `<circle cx="${x(p.lon).toFixed(1)}" cy="${y(p.lat).toFixed(1)}" r="4" class="gdot" onclick="openArtifact(${p.tid},${p.rid})"><title>${esc(p.artifact)} ${esc(p.time)}\n${p.lat.toFixed(5)}, ${p.lon.toFixed(5)}</title></circle>`).join("");
  $("#artbody").innerHTML = `<div class="notice info">Points are plotted on a plain coordinate grid — nothing is sent to an online map service. Export KML to view them in Google Earth or another offline mapping tool.</div>
    <div class="card"><div class="row"><h3 style="margin:0">${num(pts.length)} location points</h3><span class="small dim mono">lat ${a.toFixed(3)}…${b.toFixed(3)} · lon ${c.toFixed(3)}…${d.toFixed(3)}</span><span class="spacer"></span><button class="sm primary" onclick="exportKml()">Export KML</button></div>
    <svg viewBox="0 0 ${W} ${H}" class="geo">${[...Array(9)].map((_, i) => `<line x1="${i * W / 8}" y1="0" x2="${i * W / 8}" y2="${H}" class="gl"/><line x1="0" y1="${i * H / 8}" x2="${W}" y2="${i * H / 8}" class="gl"/>`).join("")}${dots}</svg></div>
    <div class="card" style="padding:0;margin-top:12px"><table class="t"><tr><th>Time (UTC)</th><th>Latitude</th><th>Longitude</th><th>Artifact</th><th>Evidence</th></tr>${pts.slice(0, 500).map(p => `<tr class="click" onclick="openArtifact(${p.tid},${p.rid})"><td class="mono">${esc(p.time)}</td><td class="mono">${p.lat.toFixed(6)}</td><td class="mono">${p.lon.toFixed(6)}</td><td>${esc(p.artifact)}</td><td>${esc(p.evidence)}</td></tr>`).join("")}</table></div>`;
}
async function exportKml() { await guard(async () => { const r = await api("/api/artifacts/geo/kml", {}); toast(`${num(r.count)} points exported`); api("/api/reveal", { path: r.path }); }); }

// ================================================================ UNIVERSAL SEARCH
async function globalSearch(q) {
  q = q ?? $("#gq").value.trim();
  if (!q) return;
  if (!S.state?.case) return toast("Open a case first", true);
  $("#gq").value = q; S.gsq = q;
  if (location.hash !== "#search") { location.hash = "search"; return; }
  route();
}
VIEWS.search = async () => {
  if (!needCase()) return;
  const q = S.gsq || $("#gq").value.trim();
  if (!q) { $("#view").innerHTML = '<h1>Search</h1><p class="lead">Type in the bar at the top and press Enter. Searches every imported artifact (messages, calls, web history, locations, logs, memory, detections, transcripts, GLEAPP catalogue…) and file names in every extraction.</p>'; return; }
  $("#view").innerHTML = `<h1>Search <span class="tag">// "${esc(q)}"</span></h1><div class="scan"></div>`;
  const r = await api("/api/search?q=" + encodeURIComponent(q));
  const snip = s => esc(s).replace(/\[\[/g, '<span class="hl">').replace(/\]\]/g, "</span>");
  $("#view").innerHTML = `<h1>Search <span class="tag">// "${esc(q)}"</span></h1>
    <p class="lead">${num(r.total)}${r.capped ? "+" : ""} matching rows in ${r.groups.length} artifact${r.groups.length === 1 ? "" : "s"}${r.files.length ? `, ${num(r.files.length)} file name${r.files.length === 1 ? "" : "s"}` : ""}. Words match as prefixes; put a phrase in "quotes".${r.error ? `<br><span class="red">${esc(r.error)}</span>` : ""}</p>
    <div class="grid" style="grid-template-columns:minmax(0,1fr) minmax(280px,380px);align-items:start;gap:16px">
    <div>${r.groups.map(g => `<div class="card" style="margin-bottom:10px"><div class="row" style="margin-bottom:6px">${gicon(g.grp, 18)}<b class="click" onclick="S.art={tid:${g.id},q:${esc(JSON.stringify(q))}};S.artTab='artifacts';go('artifacts')">${esc(g.name)}</b>${toolPill(g.tool)}<span class="small dim">${esc(g.evidence)}</span><span class="spacer"></span><span class="pill">${num(g.hits)} hit${g.hits === 1 ? "" : "s"}</span></div>
      ${g.items.map(it => `<div class="hitrow" onclick="openArtifact(${g.id},${it.rid})">${snip(it.snippet)}</div>`).join("")}
      ${g.hits > g.items.length ? `<a class="small" href="javascript:void(0)" onclick='S.art={tid:${g.id},q:${JSON.stringify(q)}};S.artTab="artifacts";go("artifacts")'>Show all ${num(g.hits)} in this artifact →</a>` : ""}</div>`).join("") || '<div class="empty">No artifact rows matched.</div>'}</div>
    <div class="card"><h3>File names</h3>${r.files.length ? r.files.map(f => `<div class="evrow" onclick='${f.catalog_id ? `openCatalogItem(${f.catalog_id})` : `openInTree(${JSON.stringify(f.evidence)},${JSON.stringify(f.node)})`}'><span class="mono green">${esc(f.evidence)}</span><div style="min-width:0"><div class="ell">${f.dir ? "📁 " : ""}${esc(f.name)}${f.deleted ? ' <span class="pill bad">deleted</span>' : ""}${f.carved ? ' <span class="pill warn">carved</span>' : ""}</div><div class="small dim ell">${esc(f.path || f.node)}${f.type ? " · " + esc(f.type) : ""}</div></div></div>`).join("") : '<div class="small dim">No file names or hashes matched.</div>'}</div></div>`;
};
