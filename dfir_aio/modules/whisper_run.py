"""Transcribe audio and video with Whisper large-v3-turbo (faster-whisper / CTranslate2).

Outputs (in --out): transcripts.jsonl, transcripts.txt, srt/<n>.srt, summary.json
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from common import AUDIO_EXT, VIDEO_EXT, Progress, base_parser, entries, materialize, sniff, write_json


def srt_time(t: float) -> str:
    h, rem = divmod(t, 3600)
    m, s = divmod(rem, 60)
    return f"{int(h):02d}:{int(m):02d}:{int(s):02d},{int((s % 1) * 1000):03d}"


def load_model(device_pref: str):
    import ai_models
    tries = []
    if device_pref in ("auto", "cuda"):
        tries.append(("cuda", "float16"))
    tries.append(("cpu", "int8"))
    last = None
    for dev, ct in tries:
        try:
            m = ai_models.whisper_model(dev, ct)
            print(f"Whisper large-v3-turbo loaded on {dev} ({ct})", flush=True)
            return m, dev
        except Exception as e:
            last = e
            print(f"[info] {dev} not available for Whisper: {e}", flush=True)
    raise RuntimeError(f"Could not load Whisper: {last}")


def main():
    ap = base_parser("whisper transcription")
    ap.add_argument("--cache", required=True)
    ap.add_argument("--language", default="")
    ap.add_argument("--min-seconds", type=float, default=1.0)
    ap.add_argument("--device", default="auto")
    args = ap.parse_args()
    out = Path(args.out)
    (out / "srt").mkdir(parents=True, exist_ok=True)
    cache = Path(args.cache)
    model, dev = load_model(args.device)
    prog = Progress("whisper", every=1)
    done = skipped = failed = 0
    langs = {}
    with open(out / "transcripts.jsonl", "w", encoding="utf-8") as fj, \
            open(out / "transcripts.txt", "w", encoding="utf-8") as ft:
        for e in entries(args):
            ext = os.path.splitext(e.path)[1].lower()
            if ext not in AUDIO_EXT and ext not in VIDEO_EXT:
                if ext or e.size < 4096:
                    continue
                try:
                    with e.open() as f:
                        t = sniff(f.read(32))
                except Exception:
                    continue
                if t not in ("m4a", "mp4", "mov", "3gp", "mp3", "wav", "ogg", "amr", "caf", "flac"):
                    continue
            if e.size < 1500:
                continue
            prog.tick(e.path)
            try:
                p = materialize(e, cache)
                segs, info = model.transcribe(p, language=args.language or None, vad_filter=True, beam_size=5)
                if info.duration < args.min_seconds:   # segments are lazy: nothing decoded yet
                    skipped += 1
                    continue
                segments = [{"start": round(s.start, 2), "end": round(s.end, 2), "text": s.text.strip()} for s in segs]
            except Exception as ex:
                msg = str(ex)
                if "audio" in msg.lower() and "stream" in msg.lower():
                    skipped += 1
                else:
                    failed += 1
                    print(f"[warn] {e.path}: {msg[:200]}", flush=True)
                continue
            text = " ".join(s["text"] for s in segments).strip()
            n = done
            rec = {"n": n, "file": e.path, "language": info.language,
                   "language_probability": round(info.language_probability, 3),
                   "duration": round(info.duration, 2), "text": text, "segments": segments,
                   "srt": f"srt/{n}.srt"}
            fj.write(json.dumps(rec, ensure_ascii=False) + "\n")
            fj.flush()
            ft.write(f"===== {e.path}  [{info.language}, {info.duration:.1f}s]\n{text or '(no speech detected)'}\n\n")
            with open(out / "srt" / f"{n}.srt", "w", encoding="utf-8") as fs:
                for i, s in enumerate(segments, 1):
                    fs.write(f"{i}\n{srt_time(s['start'])} --> {srt_time(s['end'])}\n{s['text']}\n\n")
            langs[info.language] = langs.get(info.language, 0) + 1
            done += 1
    write_json(out / "summary.json", {"transcribed": done, "skipped": skipped, "failed": failed,
                                      "languages": langs, "device": dev, "model": "whisper large-v3-turbo"})
    prog.done(f"{done} transcribed, {skipped} skipped, {failed} failed")


if __name__ == "__main__":
    main()
