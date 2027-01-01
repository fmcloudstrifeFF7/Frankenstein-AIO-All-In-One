"""Export Igor findings in the LEAPP 'LAVA' contract so Frankenstein AIO ingests
them with its EXISTING importer (import_leapp) — no changes to Frankenstein.

Writes two files into the output folder:
  _lava_data.lava        JSON manifest: {lava_db_name, artifacts:{Category:[{name,tablename,
                         source_path,column_map,object_columns}]}}
  _lava_artifacts.db     SQLite with one table per artifact (Frankenstein does SELECT * on it)

Point Frankenstein's import at the Igor output folder (it rglobs _lava_data.lava).
"""
from __future__ import annotations
import json
import re
import sqlite3
from pathlib import Path

from . import messaging


def _safe(name):
    t = re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_").lower()
    return "igor_" + (t or "x")


def _mk(con, tablename, columns, rows):
    cols_sql = ", ".join(f'"{c}" TEXT' for c in columns)
    con.execute(f'CREATE TABLE "{tablename}" ({cols_sql})')
    ph = ",".join("?" * len(columns))
    con.executemany(f'INSERT INTO "{tablename}" VALUES ({ph})',
                    [[("" if v is None else str(v)) for v in r] for r in rows])


def write_lava(result, outdir):
    import tempfile, shutil
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    dbp = outdir / "_lava_artifacts.db"
    # Build in a local temp file first — some destination filesystems (network shares,
    # bridge mounts) don't support SQLite's locking and fail with "disk I/O error".
    tmpdb = Path(tempfile.mkdtemp(prefix="igor_lava_")) / "_lava_artifacts.db"
    con = sqlite3.connect(tmpdb)
    manifest = {"lava_db_name": "_lava_artifacts.db", "generator": "Igor", "artifacts": {}}

    def add(category, name, columns, rows, source="", colmap=None):
        rows = list(rows)
        if not rows:
            return
        tbl = _safe(category + "_" + name)
        _mk(con, tbl, columns, rows)
        manifest["artifacts"].setdefault(category, []).append({
            "name": name, "tablename": tbl, "source_path": source,
            "column_map": colmap or {c: c for c in columns}})

    # ---- Communication: one table per messaging app ----
    cols = ["chat", "direction", "sender", "message", "timestamp", "source_path"]
    cmap = {"chat": "Chat", "direction": "Direction", "sender": "Sender",
            "message": "Message", "timestamp": "Timestamp (UTC)", "source_path": "Source"}
    for a in result.get("messaging", []):
        src0 = a["sources"][0]["source_path"] if a.get("sources") else ""
        merged = {}
        for s in a.get("sources", []):
            try:
                b = messaging.build(a, s["file"])
            except Exception:  # noqa: BLE001
                b = {"threads": []}
            for t in b.get("threads", []):
                merged.setdefault(t["id"], []).extend([(m, s["source_path"]) for m in t["messages"]])
        rows = []
        for cid, msgs in merged.items():
            for m, sp in msgs:
                rows.append([cid, ("Outgoing" if m.get("me") else "Incoming" if m.get("me") is False else ""),
                             ("Me" if m.get("me") else (m.get("sender") or "")),
                             m.get("text", ""), m.get("time", ""), sp])
        add("Communication", a["name"], cols, rows, source=src0, colmap=cmap)

    # ---- Device Information ----
    di = result.get("device_info") or {}
    if di:
        drows = []
        for k, v in di.items():
            vals = v if isinstance(v, list) else [v]
            for item in vals:
                if isinstance(item, dict):
                    drows.append([k, item.get("value", ""), item.get("source", "")])
                else:
                    drows.append([k, item, ""])
        add("Device Information", "Device Identifiers", ["attribute", "value", "source"], drows,
            colmap={"attribute": "Attribute", "value": "Value", "source": "Source"})

    # ---- Encryption & Credentials (crackable app locks, decrypted stores) ----
    creds = (result.get("credentials") or {}).get("items") or []
    if creds:
        ccols = ["app", "type", "account", "detail", "hash", "hash_type", "hashcat_mode", "note", "source"]
        crows = []
        for e in creds:
            crows.append([e.get("app", ""), e.get("type", ""),
                          e.get("account_email", ""), e.get("hidden_folder", ""),
                          e.get("hash", ""), e.get("hash_type", ""),
                          str(e.get("hashcat_mode", "")), e.get("note", ""), e.get("source", "")])
        add("Encryption & Credentials", "Crackable App Credentials", ccols, crows,
            colmap={"app": "Application", "type": "Type", "account": "Account",
                    "detail": "Detail", "hash": "Hash", "hash_type": "Hash Type",
                    "hashcat_mode": "hashcat Mode", "note": "Note", "source": "Source"})

    # ---- Encryption status of messaging stores (e.g. Signal decrypted via keystore) ----
    enc_rows = []
    for a in result.get("messaging", []):
        for s in a.get("sources", []):
            if s.get("decrypt"):
                enc_rows.append([a.get("name", ""), s.get("db", ""), s.get("decrypt", ""), s.get("source_path", "")])
    if enc_rows:
        add("Encryption & Credentials", "Encrypted Database Status",
            ["app", "database", "status", "source"], enc_rows,
            colmap={"app": "Application", "database": "Database", "status": "Status", "source": "Source"})

    # ---- Installed Apps (from poster catalog detection) ----
    apps = result.get("apps") or []
    if apps:
        arows = [[a.get("name", ""), a.get("id", ""), a.get("guid") or "", a.get("artifact_count", 0),
                  a.get("container", "")] for a in apps if a.get("artifact_count")]
        add("Installed Applications", "Third-Party Apps (poster catalog)",
            ["app", "id", "guid", "artifacts", "container"], arows,
            colmap={"app": "Application", "id": "App ID", "guid": "GUID/Package",
                    "artifacts": "Artifacts", "container": "Container"})

    con.commit()
    con.close()
    shutil.copy2(tmpdb, dbp)
    try:
        shutil.rmtree(tmpdb.parent, ignore_errors=True)
    except OSError:
        pass
    (outdir / "_lava_data.lava").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    ntables = sum(len(v) for v in manifest["artifacts"].values())
    return {"lava": str(outdir / "_lava_data.lava"), "db": str(dbp), "tables": ntables}
