"""Minimal hexdump shim (only hexdump(..., result="return") is used by python-evtx)."""


def hexdump(data, result="print"):
    if isinstance(data, str):
        data = data.encode("latin-1", "replace")
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hexs = " ".join(f"{b:02x}" for b in chunk)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{i:08x}: {hexs:<47}  {text}")
    out = "\n".join(lines)
    if result == "return":
        return out
    print(out)
    return None
