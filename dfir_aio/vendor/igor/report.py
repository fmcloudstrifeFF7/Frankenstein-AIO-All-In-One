"""Igor HTML report — dashboard (device identifiers, keychain/keystore, apps found) + per-app artifact detail.
Dark terminal-green theme."""
import html
from pathlib import Path

def _esc(s): return html.escape(str(s), quote=True)

def _sqlite_html(sq):
    if sq.get("error"): return f'<div class="err">SQLite error: {_esc(sq["error"])}</div>'
    out = []
    for t in sq.get("tables", []):
        if t.get("error"):
            out.append(f'<div class="tbl"><div class="tn">{_esc(t["name"])} <span class="err">({_esc(t["error"])})</span></div></div>'); continue
        cols = t.get("columns", []); sample = t.get("sample", [])
        head = "".join(f"<th>{_esc(c)}</th>" for c in cols)
        body = "".join("<tr>" + "".join(f"<td>{_esc(r.get(c,''))}</td>" for c in cols) + "</tr>" for r in sample[:200])
        more = f' · showing {min(len(sample),200)} of {t["rows"]}' if t["rows"] else ""
        out.append(f'<details class="tbl"><summary class="tn">▸ {_esc(t["name"])} <span class="cnt">{t["rows"]} rows{more}</span></summary>'
                   f'<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div></details>')
    return "".join(out) or '<div class="dim">no tables</div>'

def _plist_html(pl):
    if pl.get("error"): return f'<div class="err">plist error: {_esc(pl["error"])}</div>'
    rows = "".join(f"<tr><td class=k>{_esc(k)}</td><td>{_esc(v)}</td></tr>" for k, v in pl.get("values", {}).items())
    return f'<div class="scroll"><table class="kv">{rows}</table></div>' if rows else '<div class="dim">empty</div>'

def _artifact_html(a):
    meta = f'<span class="dim">{_esc(a["type"])} · {a.get("size","?")} B · sha1 {_esc((a.get("sha1") or "")[:16])}…</span>'
    if "sqlite" in a: body = _sqlite_html(a["sqlite"])
    elif "plist" in a: body = _plist_html(a["plist"])
    elif "xml" in a: body = f'<pre class="xml">{_esc(a["xml"].get("text") or a["xml"].get("error",""))}</pre>'
    else: body = f'<div class="dim mono">{_esc(a.get("rel",a.get("file","")))}</div>'
    return f'<div class="art"><div class="arth">{_esc(a["catalog_path"])}<b>{_esc(a["catalog_name"])}</b> &nbsp;{meta}</div>{body}</div>'

def _app_detail(app):
    arts = "".join(_artifact_html(a) for a in app["artifacts"])
    guid = f' <span class="dim">GUID {_esc(app["guid"])}</span>' if app.get("guid") else ""
    return (f'<section class="app" id="{_esc(app["id"])}"><h2>{_esc(app["name"])} <span class="pkg">{_esc(app["id"])}</span>{guid}'
            f'<span class="cnt">{app["artifact_count"]} artifact(s)</span></h2>'
            f'<div class="dim mono small">{_esc(app["container"])}</div>{arts}</section>')

def _kinds(app):
    k = {"SQLite": 0, "plist": 0, "XML": 0, "media/other": 0}
    for a in app["artifacts"]:
        if "sqlite" in a: k["SQLite"] += 1
        elif "plist" in a: k["plist"] += 1
        elif "xml" in a: k["XML"] += 1
        else: k["media/other"] += 1
    return ", ".join(f"{v} {n}" for n, v in k.items() if v)

def _dash_device(info):
    if not info: return '<div class="dim">No device identifiers recovered.</div>'
    order = ["Make", "Model", "Model (ProductType)", "Device name", "iOS version", "Android version",
             "Phone number", "Carrier", "iCloud / Apple ID", "iCloud display name", "Google account", "Account",
             "Serial number", "IMEI", "ICCID", "MEID", "UDID", "Build fingerprint", "Device"]
    keys = order + [k for k in info if k not in order]
    rows = ""
    for k in keys:
        for v in info.get(k, []):
            rows += f'<tr><td class="k">{_esc(k)}</td><td>{_esc(v["value"])}</td><td class="src dim mono small" title="{_esc(v["source"])}">{_esc(Path(v["source"]).name)}</td></tr>'
    return f'<table class="kv dev"><thead><tr><th>Identifier</th><th>Value</th><th>Source</th></tr></thead><tbody>{rows}</tbody></table>'

def _dash_secrets(sec):
    items = sec.get("items", []) if sec else []
    if not items: return '<div class="dim">No keychain/keystore artifacts located.</div>'
    rows = "".join(f'<tr><td>{_esc(i["kind"])}</td><td>{_esc(i["status"])}</td><td class="dim mono small">{_esc(Path(i["path"]).name)}</td></tr>' for i in items[:60])
    extra = f'<div class="dim small">…and {len(items)-60} more</div>' if len(items) > 60 else ""
    return f'<table class="kv"><thead><tr><th>Store</th><th>Status</th><th>File</th></tr></thead><tbody>{rows}</tbody></table>{extra}'

def build(result, path):
    apps_all = result["apps"]
    hit = [a for a in apps_all if a["artifact_count"]]
    hit.sort(key=lambda a: a["name"].lower())
    tiles = "".join(
        f'<a class="tile" href="#{_esc(a["id"])}"><div class="tname">{_esc(a["name"])}</div>'
        f'<div class="tpkg dim mono">{_esc(a["id"])}</div>'
        f'<div class="tcnt">{a["artifact_count"]} artifacts</div><div class="tk dim small">{_esc(_kinds(a))}</div></a>'
        for a in hit)
    detail = "".join(_app_detail(a) for a in hit)
    di = result.get("device_info", {}); nsec = len(result.get("secrets", {}).get("items", []))
    doc = f"""<!doctype html><html><head><meta charset="utf-8"><title>Igor — {_esc(result['platform'])} report</title>
<style>
:root{{--g:#39ff88;--g2:#1f9d57;--bg:#06100a;--pan:#0c1a12;--line:#17351f;--fg:#cde6d7;--dim:#6f9a81}}
*{{box-sizing:border-box}} body{{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif}}
.mono,pre,table{{font-family:'Courier New',ui-monospace,monospace}}
header{{padding:20px 26px;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:16px;background:linear-gradient(180deg,#09160f,#06100a)}}
header h1{{margin:0;font-size:22px;letter-spacing:.14em;color:var(--g)}} header .sub{{color:var(--dim);font-size:12px;letter-spacing:.2em}}
main{{padding:20px 26px;max-width:1240px;margin:0 auto}}
h3.sec{{color:var(--g);letter-spacing:.1em;font-size:13px;border-bottom:1px solid var(--line);padding-bottom:6px;margin:26px 0 12px}}
.cards{{display:grid;grid-template-columns:1.4fr 1fr;gap:16px}}
.card{{border:1px solid var(--line);border-radius:12px;background:var(--pan);padding:14px 16px}}
.card h4{{margin:0 0 8px;color:var(--g);font-size:13px;letter-spacing:.08em}}
.kv{{border-collapse:collapse;width:100%;font-size:12.5px}} .kv td,.kv th{{border-bottom:1px solid #12291b;padding:4px 8px;text-align:left;vertical-align:top}}
.kv th{{color:var(--g);font-size:11px;letter-spacing:.06em}} .kv td.k{{color:var(--g2);white-space:nowrap}} .kv .src{{max-width:150px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:12px;margin-top:6px}}
.tile{{display:block;border:1px solid var(--line);border-radius:10px;background:var(--pan);padding:11px 13px;text-decoration:none;color:var(--fg)}}
.tile:hover{{border-color:var(--g);background:#0f2418}} .tname{{color:var(--g);font-weight:700;font-size:15px}} .tpkg{{font-size:11px}} .tcnt{{margin-top:4px;font-size:12px}} .tk{{margin-top:2px}}
.app{{margin:0 0 22px;border:1px solid var(--line);border-radius:12px;background:var(--pan);padding:16px 18px}}
.app h2{{margin:0 0 2px;font-size:18px;color:var(--g);display:flex;align-items:center;gap:10px;flex-wrap:wrap}} .pkg{{font:12px 'Courier New',monospace;color:var(--g2)}} .cnt{{margin-left:auto;font-size:12px;color:var(--dim)}}
.small{{font-size:12px}} .dim{{color:var(--dim)}}
.art{{margin:12px 0;border-top:1px dashed var(--line);padding-top:10px}} .arth{{font-size:13px;margin-bottom:6px}} .arth b{{color:var(--g)}}
details.tbl{{margin:6px 0;border:1px solid var(--line);border-radius:8px;background:#071510}} summary.tn{{cursor:pointer;padding:7px 10px;color:var(--g);list-style:none}} summary::-webkit-details-marker{{display:none}} .tn .cnt{{color:var(--dim);font-size:12px}}
.scroll{{overflow:auto;max-height:420px;border-top:1px solid var(--line)}}
table{{border-collapse:collapse;width:100%;font-size:12px}} th,td{{border:1px solid #14301d;padding:3px 7px;text-align:left;vertical-align:top;max-width:360px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}} th{{background:#0c2016;color:var(--g);position:sticky;top:0}} td:hover{{white-space:normal;word-break:break-word}}
pre.xml{{white-space:pre-wrap;word-break:break-word;max-height:360px;overflow:auto;background:#071510;border:1px solid var(--line);padding:8px;border-radius:8px;font-size:12px}}
.err{{color:#ff6a6a}} .stat{{display:flex;gap:22px;margin:6px 0 2px;flex-wrap:wrap}} .stat b{{color:var(--g);font-size:22px}} .stat .l{{color:var(--dim);font-size:12px}}
</style></head><body>
<header><div><h1>⚡ IGOR</h1><div class="sub">THIRD-PARTY APP ARTIFACT FINDER</div></div>
<div class="dim small" style="margin-left:auto;text-align:right">platform <b style="color:var(--g)">{_esc(result['platform'])}</b>{' · iOS backup' if result.get('backup') else ''}<br>{_esc(result.get('input', result['root']))}</div></header>
<main>
<h3 class="sec">DASHBOARD</h3>
<div class="stat"><div><b>{len(hit)}</b><div class="l">apps with artifacts</div></div>
<div><b>{sum(a['artifact_count'] for a in hit)}</b><div class="l">artifacts extracted</div></div>
<div><b>{sum(len(v) for v in di.values())}</b><div class="l">device identifiers</div></div>
<div><b>{nsec}</b><div class="l">keychain/keystore items</div></div></div>
<div class="cards">
<div class="card"><h4>📱 DEVICE INFO</h4>{_dash_device(di)}</div>
<div class="card"><h4>🔐 KEYCHAIN / KEYSTORE</h4>{_dash_secrets(result.get('secrets',{}))}</div>
</div>
<h3 class="sec">APPS DETECTED ({len(hit)})</h3>
<div class="grid">{tiles or '<div class="dim">No catalog apps detected.</div>'}</div>
<h3 class="sec">ARTIFACT DETAIL</h3>
{detail or '<div class="dim">Nothing to show.</div>'}
<p class="dim small" style="margin-top:30px">Igor — read-only. App catalog from the SANS DFIR Third-Party Apps posters (Mattia Epifani). SQLite tables, plists and XML parsed inline; media/other listed.</p>
</main></body></html>"""
    Path(path).write_text(doc, encoding="utf-8")
    return len(hit)
