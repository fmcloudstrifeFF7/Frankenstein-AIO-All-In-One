"""Messaging-app registry — the apps AXIOM/LEAPP parse as 'Communication'.

Each entry gives Igor a display name + icon, the real message database(s) to
look for (across data/data, data/user/<N>, iOS Data/Application and iOS
AppGroup containers), and a column mapping so conversations parse correctly
instead of relying only on heuristics. This is what lets Igor replicate the
messaging results and show each app by name + icon on the left.
"""
from __future__ import annotations
import os
import re

# icon: a short glyph shown on the left rail; color: accent hex.
# match: (platform, path_substrings, db_basenames) — a file matches when any
#   substring is in its lowercased path AND its basename (minus -wal/-shm/-journal)
#   equals one of db_basenames.
# roles: optional column mapping {table,text,time,sender,thread,from_me,time_unit}
REGISTRY = [
    # ---------------- Android ----------------
    dict(key="whatsapp_a", name="WhatsApp", icon="🟢", color="#25D366", platform="android",
         package="com.whatsapp", dbs=["msgstore.db", "wa.db"], parser="whatsapp_a",
         roles=dict(table="message", text="text_data", time="timestamp", thread="chat_row_id",
                    sender="sender_jid_row_id", from_me="from_me", time_unit="ms"),
         alt_roles=dict(table="messages", text="data", time="timestamp", sender="key_remote_jid",
                        thread="key_remote_jid", from_me="key_from_me", time_unit="ms")),
    dict(key="signal_a", name="Signal", icon="🔵", color="#3A76F0", platform="android",
         package="org.thoughtcrime.securesms", dbs=["signal.db", "signal-plaintext.db", "messages.db"],
         parser="signal", encrypted="sqlcipher",
         roles=dict(table="message", text="body", time="date_received", thread="thread_id", time_unit="ms")),
    dict(key="snapchat_a", name="Snapchat", icon="👻", color="#FFFC00", platform="android",
         package="com.snapchat.android", dbs=["arroyo.db"], parser="blob",
         roles=dict(table="conversation_message", text="message_content", time="creation_timestamp",
                    sender="sender_id", thread="client_conversation_id", time_unit="ms")),
    dict(key="telegram_a", name="Telegram", icon="✈️", color="#2AABEE", platform="android",
         package="org.telegram.messenger", dbs=["cache4.db"], parser="blob",
         roles=dict(table="messages_v2", text="data", time="date", thread="dialog_id", time_unit="s")),
    dict(key="samsung_msg", name="Samsung Messages", icon="💬", color="#1428A0", platform="android",
         package="com.samsung.android.messaging", dbs=["message_content.db"], parser="parts_join",
         roles=dict(msg_table="messages", parts_table="parts", join="message_id", text="text",
                    time="created_timestamp", thread="conversation_id", from_me="message_box_type",
                    sender="recipients", from_me_sent=2, time_unit="ms")),
    dict(key="android_sms", name="Android SMS/MMS", icon="📱", color="#8ab4f8", platform="android",
         package="com.android.providers.telephony", dbs=["mmssms.db"],
         roles=dict(table="sms", text="body", time="date", sender="address", thread="thread_id",
                    from_me="type", from_me_sent=2, time_unit="ms")),
    dict(key="android_msgs", name="Android Messages (RCS)", icon="💬", color="#1A73E8", platform="android",
         package="com.google.android.apps.messaging", dbs=["bugle_db"], parser="parts_join",
         roles=dict(msg_table="messages", parts_table="parts", join="message_id", text="text",
                    time="received_timestamp", thread="conversation_id", from_me="sender_id",
                    time_unit="us")),
    dict(key="teleguard_a", name="TeleGuard", icon="🛡️", color="#0AA5A5", platform="android",
         package="teleguardapp", dbs=["teleguard_database.db"]),
    dict(key="instagram_a", name="Instagram Direct", icon="📷", color="#E1306C", platform="android",
         package="com.instagram.android", dbs=["direct.db"], parser="instagram",
         roles=dict(table="messages", text="text", time="timestamp", sender="user_id",
                    thread="thread_id", time_unit="us")),
    dict(key="messenger_a", name="Facebook Messenger", icon="💬", color="#0084FF", platform="android",
         package="com.facebook.orca", dbs=["threads_db2", "threads_db"], parser="fb_messenger"),
    dict(key="discord_a", name="Discord", icon="🎮", color="#5865F2", platform="android",
         package="com.discord", dbs=["RKStorage"], parser="discord"),
    # ---------------- iOS ----------------
    dict(key="whatsapp_i", name="WhatsApp", icon="🟢", color="#25D366", platform="ios",
         bundle="net.whatsapp.WhatsApp", dbs=["chatstorage.sqlite"], by_filename=True,
         parser="whatsapp_i",
         roles=dict(table="ZWAMESSAGE", text="ZTEXT", time="ZMESSAGEDATE", sender="ZFROMJID",
                    thread="ZCHATSESSION", from_me="ZISFROMME", time_unit="cocoa")),
    dict(key="signal_i", name="Signal", icon="🔵", color="#3A76F0", platform="ios",
         bundle="org.whispersystems.signal", dbs=["signal.sqlite"], by_filename=True,
         parser="signal", encrypted="sqlcipher"),
    dict(key="snapchat_i", name="Snapchat", icon="👻", color="#FFFC00", platform="ios",
         bundle="com.toyopagroup.picaboo", dbs=["arroyo.db"], by_filename=True,
         roles=dict(table="conversation_message", text="message_content", time="creation_timestamp",
                    sender="sender_id", thread="client_conversation_id", time_unit="ms")),
    dict(key="telegram_i", name="Telegram", icon="✈️", color="#2AABEE", platform="ios",
         bundle="telegram-data", dbs=["db_sqlite"], path_contains="telegram-data/",
         parser="telegram_ios"),
    dict(key="imessage_i", name="iMessage / SMS", icon="💬", color="#34DA50", platform="ios",
         bundle="/library/sms/", dbs=["sms.db"], by_filename=False, parser="imessage",
         roles=dict(table="message", text="text", time="date", thread="handle_id",
                    from_me="is_from_me", time_unit="cocoa_ns")),
    dict(key="instagram_i", name="Instagram Direct", icon="📷", color="#E1306C", platform="ios",
         bundle="com.burbn.instagram", dbs=["direct.db"], parser="instagram",
         roles=dict(table="messages", text="text", time="timestamp", sender="user_id",
                    thread="thread_id", time_unit="us")),
    dict(key="messenger_i", name="Facebook Messenger", icon="💬", color="#0084FF", platform="ios",
         bundle="com.facebook.Messenger", dbs=["threads_db2", "threads_db"], by_filename=True,
         parser="fb_messenger"),
    dict(key="discord_i", name="Discord", icon="🎮", color="#5865F2", platform="ios",
         bundle="com.hammerandchisel.discord", dbs=["RKStorage"], by_filename=True, parser="discord"),
]

# paths that are mirrors/backups/caches, not the live artifact — de-prioritized
_NOISE = ("data_mirror/", "/backup/", "/snapshots/", "/.magisk/", "sec_", "/cache/backup")


def _strip(basename: str) -> str:
    b = basename.lower()
    for suf in ("-wal", "-shm", "-journal", ".db-wal", ".db-shm"):
        if b.endswith(suf):
            b = b[: -len(suf)]
    return b


def match(relpath_lower: str, platform: str):
    """Return the registry entry a file path belongs to, or None.
    relpath_lower is the file's full path inside the extraction, lowercased, posix.
    Entries flagged by_filename match on the DB name alone (needed for iOS AppGroup
    containers, which carry a GUID and no bundle id in the path)."""
    base = _strip(relpath_lower.rsplit("/", 1)[-1])
    for e in REGISTRY:
        if e["platform"] != platform:
            continue
        name_hit = any(base == _strip(db.rsplit("/", 1)[-1]) for db in e["dbs"])
        if not name_hit:
            continue
        if e.get("by_filename"):
            return e                      # distinctive filename — bundle not required
        key = (e.get("package") or e.get("bundle") or "").lower()
        if not key or key in relpath_lower:
            return e
    return None


def is_wanted_db(relpath_lower: str, platform: str) -> bool:
    return match(relpath_lower, platform) is not None


# =========================== conversation parsing ===========================
import sqlite3, datetime, re as _re2

def _conn(fp):
    """Open a throwaway extracted copy normally so WAL is applied (AXIOM-equivalent)."""
    try:
        c = sqlite3.connect(fp)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA query_only=1")
        return c
    except sqlite3.Error:
        return None


def _tables(c):
    try:
        return {r[0] for r in c.execute("select name from sqlite_master where type='table'")}
    except sqlite3.Error:
        return set()


def _cols(c, t):
    try:
        return [d[1] for d in c.execute(f'PRAGMA table_info("{t}")')]
    except sqlite3.Error:
        return []


def _fmt(v, unit):
    if v in (None, "", 0):
        return ""
    try:
        n = float(v)
    except (TypeError, ValueError):
        return str(v)
    try:
        if unit == "ms": n /= 1000.0
        elif unit == "us": n /= 1_000_000.0
        elif unit == "s": pass
        elif unit == "cocoa": n += 978307200
        elif unit == "cocoa_ns": n = n / 1e9 + 978307200
        if n > 1e12: n /= 1000.0
        if 9.4e8 < n < 2.1e9:
            return datetime.datetime.utcfromtimestamp(n).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        pass
    return str(v)


def _printable(b):
    if isinstance(b, str):
        return b
    if not isinstance(b, (bytes, bytearray)):
        return str(b)
    # best-effort: pull readable runs out of a protobuf/blob
    runs = _re2.findall(rb"[\x20-\x7e\xc2-\xf4][\x20-\x7e\x80-\xbf]{3,}", bytes(b))
    out = []
    for r in runs:
        try:
            s = r.decode("utf-8", "ignore").strip()
        except Exception:
            continue
        if len(s) >= 4 and not s.startswith(("http", "{", "com.", "type.")):
            out.append(s)
    return " ".join(out[:6])


def _thread_list(threads, limit_msgs=4000):
    out = []
    for k, msgs in threads.items():
        out.append({"id": str(k), "count": len(msgs), "messages": msgs[:limit_msgs]})
    out.sort(key=lambda t: -t["count"])
    return out


def build(entry, db_file, limit=8000):
    """Return {'roles':..., 'threads':[{id,count,messages:[{text,time,sender,me}]}]} for one DB."""
    c = _conn(db_file)
    if not c:
        return {"error": "cannot open database", "threads": []}
    tabs = _tables(c)
    roles = entry.get("roles") or {}
    parser = entry.get("parser")
    try:
        # wa.db is WhatsApp's contact store (used by _wa_android for names) — not a message DB
        if os.path.basename(str(db_file)).lower() == "wa.db":
            return {"roles": {}, "threads": []}
        if parser == "whatsapp_i" and "ZWAMESSAGE" in tabs:
            return {"roles": roles, "threads": _wa_ios(c, db_file, limit)}
        if parser == "imessage" and "message" in tabs:
            return {"roles": roles, "threads": _imessage(c, limit)}
        if parser == "telegram_ios" and "t7" in tabs:
            return {"roles": roles, "threads": _telegram_ios(c, limit)}
        if parser == "instagram" and roles.get("table") in tabs:
            return {"roles": roles, "threads": _instagram(c, roles, limit)}
        if parser == "signal":
            return {"roles": roles, "threads": _signal(c, limit)}
        if parser == "fb_messenger":
            return {"roles": roles, "threads": _fb_messenger(c, limit)}
        if parser == "discord":
            return {"roles": roles, "threads": _discord(c, limit)}
        if parser == "whatsapp_a" and "message" in tabs:
            return {"roles": roles, "threads": _wa_android(c, db_file, limit)}
        if parser == "parts_join" and roles.get("msg_table") in tabs and roles.get("parts_table") in tabs:
            return {"roles": roles, "threads": _parts_join(c, roles, limit)}
        if parser == "blob" and roles.get("table") in tabs:
            return {"roles": roles, "threads": _blob_table(c, roles, limit)}
        # generic roles
        if roles.get("table") in tabs:
            return {"roles": roles, "threads": _generic(c, roles, limit)}
        # fallback: pick the richest message-like table heuristically
        return {"roles": {"auto": True}, "threads": _auto(c, limit)}
    except sqlite3.Error as e:
        return {"error": str(e), "threads": []}
    finally:
        c.close()


def _phone(rawjid):
    return (rawjid or "").split("@", 1)[0]


def _wa_contacts(db_file):
    """Load WhatsApp contact names from the sibling wa.db (jid -> name, number), AXIOM-style."""
    wa = os.path.join(os.path.dirname(str(db_file)), "wa.db")
    names = {}
    if not os.path.exists(wa):
        return names
    cc = _conn(wa)
    if not cc:
        return names
    try:
        if "wa_contacts" in _tables(cc):
            cols = _cols(cc, "wa_contacts")
            dn = "display_name" if "display_name" in cols else None
            wn = "wa_name" if "wa_name" in cols else None
            num = "number" if "number" in cols else None
            for r in cc.execute("select * from wa_contacts"):
                d = dict(r)
                nm = (d.get(dn) or d.get(wn) or "").strip() if (dn or wn) else ""
                names[d.get("jid")] = {"name": nm, "number": (d.get(num) or "").strip() if num else ""}
    except sqlite3.Error:
        pass
    finally:
        cc.close()
    return names


def _wa_android(c, db_file, limit):
    jidraw = {}      # _id -> raw jid (user@server)
    if "jid" in _tables(c):
        for r in c.execute("select _id, user, server from jid"):
            jidraw[r["_id"]] = (r["user"] or "") + ("@" + r["server"] if r["server"] else "")
    contacts = _wa_contacts(db_file)

    def label(jid_id):
        raw = jidraw.get(jid_id)
        if raw is None:
            return str(jid_id) if jid_id is not None else ""
        ci = contacts.get(raw)
        if ci and ci["name"]:
            return ci["name"]
        if ci and ci["number"]:
            return ci["number"]
        return _phone(raw) or str(jid_id)

    chat_jidid = {}
    if "chat" in _tables(c) and "jid_row_id" in _cols(c, "chat"):
        for r in c.execute("select _id, jid_row_id from chat"):
            chat_jidid[r["_id"]] = r["jid_row_id"]
    threads = {}
    q = ("select chat_row_id, from_me, sender_jid_row_id, timestamp, text_data from message "
         "where text_data is not null and text_data<>'' order by timestamp limit ?")
    for r in c.execute(q, (limit,)):
        tid = label(chat_jidid.get(r["chat_row_id"])) if r["chat_row_id"] in chat_jidid else str(r["chat_row_id"])
        me = bool(r["from_me"])
        snd = "Me" if me else label(r["sender_jid_row_id"])
        threads.setdefault(tid or "(chat)", []).append(
            {"text": r["text_data"], "time": _fmt(r["timestamp"], "ms"), "sender": snd, "me": me})
    return _thread_list(threads, limit)


def _wa_ios(c, db_file, limit):
    tabs = _tables(c)
    # chat session -> partner name / jid
    sess = {}
    if "ZWACHATSESSION" in tabs:
        cols = _cols(c, "ZWACHATSESSION")
        pn = "ZPARTNERNAME" if "ZPARTNERNAME" in cols else None
        cj = "ZCONTACTJID" if "ZCONTACTJID" in cols else None
        for r in c.execute("select * from ZWACHATSESSION"):
            d = dict(r)
            sess[d.get("Z_PK")] = {"name": (d.get(pn) or "").strip() if pn else "",
                                   "jid": d.get(cj) if cj else ""}
    # group member -> name / jid
    gm = {}
    if "ZWAGROUPMEMBER" in tabs:
        cols = _cols(c, "ZWAGROUPMEMBER")
        cn = "ZCONTACTNAME" if "ZCONTACTNAME" in cols else None
        mj = "ZMEMBERJID" if "ZMEMBERJID" in cols else None
        for r in c.execute("select * from ZWAGROUPMEMBER"):
            d = dict(r)
            gm[d.get("Z_PK")] = {"name": (d.get(cn) or "").strip() if cn else "",
                                 "jid": d.get(mj) if mj else ""}
    mcols = _cols(c, "ZWAMESSAGE")
    has_gmember = "ZGROUPMEMBER" in mcols
    threads = {}
    q = "select * from ZWAMESSAGE where ZTEXT is not null and ZTEXT<>'' order by ZMESSAGEDATE limit ?"
    for r in c.execute(q, (limit,)):
        d = dict(r)
        s = sess.get(d.get("ZCHATSESSION"), {})
        tid = s.get("name") or _phone(s.get("jid")) or str(d.get("ZCHATSESSION"))
        me = bool(d.get("ZISFROMME"))
        if me:
            snd = "Me"
        else:
            member = gm.get(d.get("ZGROUPMEMBER")) if has_gmember else None
            if member and (member["name"] or member["jid"]):
                snd = member["name"] or _phone(member["jid"])
            else:
                snd = s.get("name") or _phone(s.get("jid")) or _phone(d.get("ZFROMJID"))
        threads.setdefault(tid or "(chat)", []).append(
            {"text": d.get("ZTEXT"), "time": _fmt(d.get("ZMESSAGEDATE"), "cocoa"), "sender": snd, "me": me})
    return _thread_list(threads, limit)


def _imessage(c, limit):
    """Apple iMessage/SMS sms.db — resolve handle_id -> phone/email, chat -> label."""
    tabs = _tables(c)
    handle = {}
    if "handle" in tabs:
        for r in c.execute("select ROWID, id from handle"):
            handle[r["ROWID"]] = r["id"]
    chat_of = {}
    if "chat_message_join" in tabs and "chat" in tabs:
        ccols = _cols(c, "chat")
        dn = "display_name" if "display_name" in ccols else None
        ci = "chat_identifier" if "chat_identifier" in ccols else None
        clabel = {}
        for r in c.execute("select * from chat"):
            d = dict(r)
            clabel[d.get("ROWID")] = ((d.get(dn) or "").strip() if dn else "") or (d.get(ci) if ci else "") or str(d.get("ROWID"))
        for r in c.execute("select chat_id, message_id from chat_message_join"):
            chat_of[r["message_id"]] = clabel.get(r["chat_id"])
    mcols = _cols(c, "message")
    datecol = "date" if "date" in mcols else None
    threads = {}
    q = ("select ROWID, text, handle_id, is_from_me" + (", date" if datecol else "") +
         " from message where text is not null and text<>'' order by " + (datecol or "ROWID") + " limit ?")
    for r in c.execute(q, (limit,)):
        d = dict(r)
        me = bool(d.get("is_from_me"))
        peer = handle.get(d.get("handle_id"), str(d.get("handle_id")) if d.get("handle_id") else "")
        snd = "Me" if me else peer
        tid = chat_of.get(d.get("ROWID")) or peer or "(chat)"
        threads.setdefault(tid, []).append(
            {"text": d.get("text"), "time": _fmt(d.get("date"), "cocoa_ns") if datecol else "",
             "sender": snd, "me": me})
    return _thread_list(threads, limit)


def _telegram_ios(c, limit):
    """Telegram iOS postbox db_sqlite: t7 = messages, t2 = contacts.
    t7 key BLOB: bytes 0-7 = peer account id (big-endian u64), bytes 12-15 = Unix seconds (u32).
    t7 value BLOB holds the message text; t2 maps account id -> contact name/phone."""
    import struct as _st
    tabs = _tables(c)
    names = {}
    if "t2" in tabs:
        try:
            for r in c.execute("select key, value from t2"):
                k, v = r["key"], r["value"]
                acct = k if isinstance(k, int) else (_st.unpack(">Q", bytes(k[:8]))[0]
                                                     if isinstance(k, (bytes, bytearray)) and len(k) >= 8 else None)
                nm = _printable(v)
                if acct is not None and nm:
                    names[acct] = nm.split("  ")[0][:48]
        except sqlite3.Error:
            pass
    threads = {}
    for r in c.execute("select key, value from t7 limit ?", (limit,)):
        k, v = r["key"], r["value"]
        if not isinstance(k, (bytes, bytearray)) or len(k) < 16:
            continue
        try:
            peer = _st.unpack(">Q", bytes(k[0:8]))[0]
            ts = _st.unpack(">I", bytes(k[12:16]))[0]
        except _st.error:
            continue
        body = _printable(v)
        if not body:
            continue
        tid = names.get(peer) or str(peer)
        threads.setdefault(tid, []).append(
            {"text": body, "time": _fmt(ts, "s"), "sender": tid, "me": None})
    return _thread_list(threads, limit)


def _instagram(c, roles, limit):
    """Instagram Direct direct.db: messages table (text, user_id sender, timestamp µs),
    grouped into threads. Resolves the local user so direction can be shown."""
    t = roles["table"]
    cols = _cols(c, t)
    txt = roles["text"] if roles["text"] in cols else next((x for x in _TEXTCOLS if x in cols), None)
    if not txt:
        return _auto(c, limit)
    tm = roles["time"] if roles["time"] in cols else next((x for x in ("timestamp", "message_date") if x in cols), None)
    snd = roles["sender"] if roles["sender"] in cols else ("user_id" if "user_id" in cols else None)
    thr = "thread_id" if "thread_id" in cols else ("thread_key" if "thread_key" in cols else
          ("recipient_ids" if "recipient_ids" in cols else None))
    # local user = the most frequent sender across the DB (the device owner sends in every thread)
    local = None
    if snd:
        try:
            local = c.execute(f'select "{snd}" as s, count(*) n from "{t}" group by "{snd}" order by n desc limit 1').fetchone()
            local = local["s"] if local else None
        except sqlite3.Error:
            local = None
    threads = {}
    order = f' order by "{tm}"' if tm else ""
    for r in c.execute(f'select * from "{t}" where "{txt}" is not null and "{txt}"<>""{order} limit ?', (limit,)):
        d = dict(r)
        body = d.get(txt)
        if isinstance(body, (bytes, bytearray)):
            body = _printable(body)
        if not body:
            continue
        me = (snd is not None and local is not None and d.get(snd) == local)
        tid = str(d.get(thr)) if thr else "(conversation)"
        threads.setdefault(tid, []).append(
            {"text": str(body), "time": _fmt(d.get(tm), roles.get("time_unit", "us")) if tm else "",
             "sender": "Me" if me else (str(d.get(snd)) if snd and d.get(snd) is not None else ""), "me": me})
    return _thread_list(threads, limit)


def _signal(c, limit):
    """Signal (decrypted signal.db / signal.sqlite). Modern schema: a single
    `message` table (from_recipient_id / to_recipient_id, thread_id, body, date_*)
    with `recipient` names and `thread.recipient_id` as the other party. Falls
    back to the legacy sms/mms schema. Direction: from_recipient != thread party."""
    tabs = _tables(c)
    if "message" not in tabs or "recipient" not in tabs:
        # legacy Signal (sms + mms, address = recipient _id)
        return _generic(c, {"table": "sms", "text": "body", "time": "date",
                            "thread": "thread_id", "time_unit": "ms"}, limit) if "sms" in tabs else _auto(c, limit)
    rcols = _cols(c, "recipient")

    def _rname(d):
        for k in ("system_joined_name", "nickname_joined_name", "profile_joined_name"):
            if d.get(k):
                return str(d[k]).strip()
        gf = " ".join(x for x in (d.get("system_given_name"), d.get("system_family_name")) if x).strip()
        if gf:
            return gf
        pf = " ".join(x for x in (d.get("profile_given_name"), d.get("profile_family_name")) if x).strip()
        if pf:
            return pf
        return (d.get("username") or d.get("e164") or "").strip()

    names, e164 = {}, {}
    for r in c.execute("select * from recipient"):
        d = dict(r)
        names[d["_id"]] = _rname(d)
        e164[d["_id"]] = (d.get("e164") or "").strip()
    thread_party = {}      # thread_id -> remote recipient _id
    if "thread" in tabs:
        tc = _cols(c, "thread")
        rid = "recipient_id" if "recipient_id" in tc else ("thread_recipient_id" if "thread_recipient_id" in tc else None)
        if rid:
            for r in c.execute(f"select _id,{rid} as rid from thread"):
                thread_party[r["_id"]] = r["rid"]

    mcols = _cols(c, "message")
    has = lambda x: x in mcols  # noqa: E731
    time_col = "date_received" if has("date_received") else ("date_sent" if has("date_sent") else "date")
    threads = {}
    q = (f'select _id, thread_id, from_recipient_id, to_recipient_id, {time_col} as t, body, type '
         f'from message where body is not null and body<>"" order by {time_col} limit ?')
    try:
        rows = c.execute(q, (limit,))
    except sqlite3.Error:
        return _auto(c, limit)
    for r in rows:
        d = dict(r)
        tid = d.get("thread_id")
        remote = thread_party.get(tid)
        frm = d.get("from_recipient_id")
        me = (remote is not None and frm is not None and frm != remote)
        label = names.get(remote) or e164.get(remote) or (str(remote) if remote is not None else "(conversation)")
        sender = "Me" if me else (names.get(frm) or e164.get(frm) or (str(frm) if frm is not None else ""))
        threads.setdefault(f"{tid}", {"label": label, "msgs": []})["msgs"].append(
            {"text": str(d.get("body")), "time": _fmt(d.get("t"), "ms"),
             "sender": sender, "me": me})
    out = []
    for k, v in threads.items():
        out.append({"id": v["label"] or k, "count": len(v["msgs"]), "messages": v["msgs"][:limit]})
    out.sort(key=lambda t: -t["count"])
    return out


def _fb_messenger(c, limit):
    """Facebook Messenger (com.facebook.orca) threads_db2 / threads_db.
    `messages` holds text, thread_key, timestamp_ms, and a `sender` JSON blob
    ({"user_key":"FACEBOOK:<id>","name":"..."}). Thread names come from
    thread_summaries/threads. Newer MSYS 'lightspeed' DBs are opaque → fall back.
    Pending validation against a real Messenger dataset."""
    tabs = _tables(c)
    if "messages" not in tabs:
        return _auto(c, limit)
    mcols = _cols(c, "messages")
    txt = next((x for x in ("text", "body", "snippet") if x in mcols), None)
    if not txt:
        return _auto(c, limit)
    tcol = next((x for x in ("timestamp_ms", "timestamp", "sent_timestamp_ms") if x in mcols), None)
    thr = next((x for x in ("thread_key", "thread_id", "conversation_id") if x in mcols), None)
    sndc = next((x for x in ("sender", "sender_id", "user_key") if x in mcols), None)
    # thread display names
    tname = {}
    for tt in ("thread_summaries", "threads"):
        if tt in tabs:
            tc = _cols(c, tt)
            kcol = next((x for x in ("thread_key", "thread_id", "_id") if x in tc), None)
            ncol = next((x for x in ("name", "thread_name", "display_name") if x in tc), None)
            if kcol and ncol:
                try:
                    for r in c.execute(f'select "{kcol}" k, "{ncol}" n from "{tt}"'):
                        if r["n"]:
                            tname[str(r["k"])] = str(r["n"])
                except sqlite3.Error:
                    pass
            break

    def _sender_name(v):
        if v is None:
            return ""
        s = str(v)
        m = _re2.search(rb'"name"\s*:\s*"([^"]+)"', s.encode("utf-8", "ignore"))
        if m:
            return m.group(1).decode("utf-8", "ignore")
        m2 = _re2.search(r'FACEBOOK:(\d+)', s)
        return ("FB:" + m2.group(1)) if m2 else s[:40]

    # local user = most frequent sender (device owner appears in every thread)
    local = None
    if sndc:
        try:
            rows = c.execute(f'select "{sndc}" s, count(*) n from "messages" group by "{sndc}" order by n desc limit 1').fetchone()
            local = rows["s"] if rows else None
        except sqlite3.Error:
            local = None
    threads = {}
    order = f' order by "{tcol}"' if tcol else ""
    for r in c.execute(f'select * from "messages" where "{txt}" is not null and "{txt}"<>""{order} limit ?', (limit,)):
        d = dict(r)
        body = d.get(txt)
        if isinstance(body, (bytes, bytearray)):
            body = _printable(body)
        if not body:
            continue
        me = (sndc is not None and local is not None and d.get(sndc) == local)
        tk = str(d.get(thr)) if thr else "(conversation)"
        threads.setdefault(tname.get(tk, tk), []).append(
            {"text": str(body), "time": _fmt(d.get(tcol), "ms") if tcol else "",
             "sender": "Me" if me else _sender_name(d.get(sndc)) if sndc else "", "me": me})
    return _thread_list(threads, limit)


def _discord(c, limit):
    """Discord (com.discord) React-Native AsyncStorage: databases/RKStorage, table
    `catalystLocalStorage` (key/value JSON). Discord caches little chat history on
    device; Igor surfaces the stored account/session and any cached message JSON
    found in the key/value store. Pending validation against a real Discord dataset."""
    tabs = _tables(c)
    if "catalystLocalStorage" not in tabs:
        return _auto(c, limit)
    out = {}
    try:
        rows = c.execute('select key, value from catalystLocalStorage').fetchall()
    except sqlite3.Error:
        return _auto(c, limit)
    acct = []
    for r in rows:
        k = str(r["key"]); v = r["value"]
        vs = v.decode("utf-8", "ignore") if isinstance(v, (bytes, bytearray)) else str(v or "")
        low = k.lower()
        if any(t in low for t in ("user", "email", "token", "account", "settings")):
            em = _re2.search(r'[\w.+-]+@[\w-]+\.[\w.-]+', vs)
            uid = _re2.search(r'"id"\s*:\s*"?(\d{5,})"?', vs)
            label = k
            detail = []
            if em:
                detail.append(em.group(0))
            if uid:
                detail.append("user id " + uid.group(1))
            if detail:
                acct.append({"text": f"{label}: " + ", ".join(detail), "time": "", "sender": "", "me": None})
        # cached messages, if any, appear as JSON arrays with "content"
        for mm in _re2.finditer(r'"content"\s*:\s*"([^"]{1,500})"', vs):
            content = mm.group(1)
            if content.strip():
                out.setdefault(k, []).append({"text": content, "time": "", "sender": "", "me": None})
    res = []
    if acct:
        res.append({"id": "Account / session", "count": len(acct), "messages": acct[:limit]})
    for k, msgs in out.items():
        res.append({"id": k, "count": len(msgs), "messages": msgs[:limit]})
    res.sort(key=lambda t: -t["count"])
    return res


def _parts_join(c, roles, limit):
    mt, pt, j = roles["msg_table"], roles["parts_table"], roles["join"]
    mcols, pcols = _cols(c, mt), _cols(c, pt)
    tcol = roles["text"] if roles["text"] in pcols else ("text" if "text" in pcols else None)
    timecol = roles["time"] if roles["time"] in mcols else next((x for x in ("created_timestamp","received_timestamp","sent_timestamp","date") if x in mcols), None)
    thr = roles["thread"] if roles["thread"] in mcols else ("conversation_id" if "conversation_id" in mcols else None)
    fm = roles.get("from_me") if roles.get("from_me") in mcols else None
    # sender/author: a phone/address column on the message row (e.g. Samsung 'recipients')
    sndc = roles.get("sender") if roles.get("sender") in mcols else \
        next((x for x in ("recipients", "address", "remote_resource", "sender", "author") if x in mcols), None)
    sent_val = roles.get("from_me_sent", 2)
    # Android Messages (bugle): resolve sender_id -> participants phone/name
    part = {}
    if "sender_id" in mcols and "participants" in _tables(c):
        pc = _cols(c, "participants")
        pid = "_id" if "_id" in pc else None
        pnum = next((x for x in ("normalized_destination", "send_destination", "display_destination", "full_name") if x in pc), None)
        if pid and pnum:
            for r in c.execute(f'select "{pid}" as i, "{pnum}" as n from participants'):
                part[r["i"]] = r["n"]
    use_sender_id = bool(part) and "sender_id" in mcols
    threads = {}
    sel_t = f'm."{timecol}"' if timecol else "NULL"
    sel_thr = f'm."{thr}"' if thr else "''"
    sel_fm = f'm."{fm}"' if fm else "NULL"
    sel_snd = f'm."sender_id"' if use_sender_id else (f'm."{sndc}"' if sndc else "NULL")
    q = f'select p."{tcol}" as body, {sel_t} as t, {sel_thr} as thr, {sel_fm} as fm, {sel_snd} as snd ' \
        f'from "{pt}" p join "{mt}" m on p."{j}"=m._id where p."{tcol}" is not null and p."{tcol}"<>"" ' \
        f'order by t limit ?'
    for r in c.execute(q, (limit,)):
        me = (r["fm"] == sent_val) if r["fm"] is not None else None
        if me:
            snd = "Me"
        elif use_sender_id:
            snd = part.get(r["snd"], str(r["snd"]) if r["snd"] is not None else "")
        else:
            snd = str(r["snd"]) if r["snd"] not in (None, "") else ""
        threads.setdefault(str(r["thr"]), []).append(
            {"text": r["body"], "time": _fmt(r["t"], roles.get("time_unit", "ms")),
             "sender": snd, "me": me})
    return _thread_list(threads, limit)


def _blob_table(c, roles, limit):
    t, txt = roles["table"], roles["text"]
    cols = _cols(c, t)
    if txt not in cols:
        return _auto(c, limit)
    thr = roles.get("thread") if roles.get("thread") in cols else None
    tm = roles.get("time") if roles.get("time") in cols else None
    threads = {}
    q = f'select "{txt}" as c{(", "+chr(34)+thr+chr(34)+" as thr") if thr else ""}{(", "+chr(34)+tm+chr(34)+" as t") if tm else ""} from "{t}" limit ?'
    for r in c.execute(q, (limit,)):
        body = _printable(r["c"])
        if not body:
            continue
        tid = str(r["thr"]) if thr else "(conversation)"
        threads.setdefault(tid, []).append({"text": body,
                                            "time": _fmt(r["t"], roles.get("time_unit","ms")) if tm else "",
                                            "sender": "", "me": None})
    return _thread_list(threads, limit)


_TEXTCOLS = ("text","body","message","content","snippet","caption","data")
_TIMECOLS = ("date","time","timestamp","created","sent","received")


def _generic(c, roles, limit):
    t = roles["table"]
    cols = _cols(c, t)
    txt = roles.get("text") if roles.get("text") in cols else next((x for x in _TEXTCOLS if x in cols), None)
    if not txt:
        return _auto(c, limit)
    tm = roles.get("time") if roles.get("time") in cols else next((x for x in cols if any(k in x.lower() for k in _TIMECOLS)), None)
    thr = roles.get("thread") if roles.get("thread") in cols else None
    snd = roles.get("sender") if roles.get("sender") in cols else None
    fm = roles.get("from_me") if roles.get("from_me") in cols else None
    sent_val = roles.get("from_me_sent", 2)
    threads = {}
    order = f' order by "{tm}"' if tm else ""
    for r in c.execute(f'select * from "{t}" where "{txt}" is not null and "{txt}"<>""{order} limit ?', (limit,)):
        d = dict(r)
        body = d.get(txt)
        if isinstance(body, (bytes, bytearray)):
            body = _printable(body)
        if not body:
            continue
        me = (d.get(fm) == sent_val) if fm else None
        threads.setdefault(str(d.get(thr)) if thr else "(conversation)", []).append(
            {"text": str(body), "time": _fmt(d.get(tm), roles.get("time_unit","ms")) if tm else "",
             "sender": ("Me" if me else (str(d.get(snd)) if snd and d.get(snd) is not None else "")), "me": me})
    return _thread_list(threads, limit)


def _auto(c, limit):
    best, bestn = None, 0
    for t in _tables(c):
        cols = _cols(c, t)
        if not any(x in [col.lower() for col in cols] for x in _TEXTCOLS):
            continue
        try:
            n = c.execute(f'select count(*) from "{t}"').fetchone()[0]
        except sqlite3.Error:
            continue
        if n > bestn:
            best, bestn = t, n
    if not best:
        return []
    cols = _cols(c, best)
    txt = next((x for x in cols if x.lower() in _TEXTCOLS), None)
    return _generic(c, {"table": best, "text": txt}, limit)
