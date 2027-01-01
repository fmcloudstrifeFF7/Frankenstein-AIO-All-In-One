"""Conversation view for any parsed chat / message table (iLEAPP, ALEAPP, VESTIGEX import, ...): works out
which columns hold the thread, the other party, the sender / direction, the text, the time and attachments, then
groups rows into threads shown as phone-style bubbles."""
from __future__ import annotations

import re

BODY = ["message", "text", "body", "content", "msg", "message text", "message body", "snippet"]
THREAD = ["thread", "chat", "conversation", "chat id", "thread id", "conversation id", "chat name", "group", "session",
          "room", "channel", "chat_identifier", "chat identifier"]
PARTY = ["contact", "handle", "address", "phone", "number", "participant", "participants", "remote", "partner", "to", "from/to",
         "recipient", "recipients", "chat with", "other party", "name"]
DIRECTION = ["direction", "is from me", "from me", "is_from_me", "isfromme", "message direction", "type", "folder",
             "outgoing", "sent/received", "status", "msg type", "message type"]
SENDER = ["sender", "from", "author", "sender name", "from name", "sender id", "from address", "user"]
OUT_WORDS = re.compile(r"\b(sent|outgoing|outbound|out|from me|me|self|owner|1|true|yes|2)\b", re.I)
IN_WORDS = re.compile(r"\b(received|incoming|inbound|in|0|false|no)\b", re.I)


def _pick(cols, names, exclude=()):
    low = {c: c.lower().strip() for c in cols}
    for n in names:
        for c, l in low.items():
            if l == n and c not in exclude:
                return c
    for n in names:
        for c, l in low.items():
            if c in exclude or re.search(r"\b(id|guid|rowid)\b", l) and n not in ("chat id", "thread id", "conversation id", "sender id"):
                continue
            if re.search(r"\b" + re.escape(n) + r"\b", l):
                return c
    return None


def mapping(meta: dict) -> dict:
    cols = meta["columns"]
    body = _pick(cols, BODY)
    time = (meta.get("time_cols") or [None])[0] or _pick(cols, ["timestamp", "date", "time", "sent", "received", "created"])
    thread = _pick(cols, THREAD, exclude=(body,))
    direction = _pick(cols, DIRECTION, exclude=(body, thread))
    sender = _pick(cols, SENDER, exclude=(body, thread, direction))
    party = _pick(cols, PARTY, exclude=(body, thread, direction, sender))
    media = list(meta.get("media_cols") or []) + [c for c in cols if re.search(r"attach|media|file ?path|image", c, re.I)
                                                   and c not in (meta.get("media_cols") or []) and c != body][:2]
    return {"body": body, "time": time, "thread": thread or party or sender, "direction": direction, "sender": sender,
            "party": party, "media": media, "usable": bool(body)}


def _outgoing(m, vals) -> bool | None:
    if m["direction"]:
        v = vals.get(m["direction"])
        if v is None or v == "":
            return None
        s = str(v).strip()
        if OUT_WORDS.fullmatch(s) or re.search(r"(sent|outgoing|outbound|from me)", s, re.I):
            return True
        if IN_WORDS.fullmatch(s) or re.search(r"(received|incoming|inbound)", s, re.I):
            return False
        return None
    if m["sender"]:
        s = str(vals.get(m["sender"]) or "").strip().lower()
        if s in ("me", "self", "owner", "local user", "device owner", "", "none"):
            return True if s else None
        return False
    return None


def threads(store, tid: int, q: str = "") -> dict:
    meta = store.table_meta(tid)
    m = mapping(meta)
    if not m["usable"]:
        return {"mapping": m, "threads": []}
    cols = meta["columns"]
    with store.lock:
        rows = store.db.execute(f'SELECT * FROM "{meta["tbl"]}" LIMIT 200000').fetchall()
    th: dict = {}
    for r in rows:
        vals = dict(zip(cols, list(r)[1:]))
        key = str(vals.get(m["thread"]) if m["thread"] else "All messages")
        if q and q.lower() not in " ".join(str(v) for v in vals.values() if v is not None).lower():
            continue
        t = th.setdefault(key, {"thread": key, "count": 0, "last": "", "preview": "", "parties": set()})
        t["count"] += 1
        tm = str(vals.get(m["time"]) or "")
        if tm >= t["last"]:
            t["last"], t["preview"] = tm, str(vals.get(m["body"]) or "")[:90]
        for c in (m["party"], m["sender"]):
            if c and vals.get(c) not in (None, ""):
                t["parties"].add(str(vals[c])[:60])
    out = sorted(th.values(), key=lambda t: t["last"], reverse=True)
    for t in out:
        t["parties"] = sorted(t["parties"])[:6]
    return {"mapping": m, "threads": out[:2000]}


def messages(store, tid: int, thread: str, limit=5000) -> dict:
    meta = store.table_meta(tid)
    m = mapping(meta)
    cols = meta["columns"]
    with store.lock:
        allrows = store.db.execute(f'SELECT * FROM "{meta["tbl"]}" LIMIT 200000').fetchall()
        tags = {r[0] for r in store.db.execute("SELECT rid FROM tags WHERE tid=?", (tid,))}
    if m["thread"]:
        rows = [r for r in allrows if str(dict(zip(cols, list(r)[1:])).get(m["thread"])) == thread][:limit]
    else:
        rows = allrows[:limit]
    msgs = []
    for r in rows:
        vals = dict(zip(cols, list(r)[1:]))
        msgs.append({"rid": r[0], "time": str(vals.get(m["time"]) or ""), "body": vals.get(m["body"]),
                     "out": _outgoing(m, vals), "sender": vals.get(m["sender"]) if m["sender"] else None,
                     "media": [vals.get(c) for c in m["media"] if vals.get(c)], "tagged": r[0] in tags})
    msgs.sort(key=lambda x: x["time"])
    return {"mapping": m, "messages": msgs}
