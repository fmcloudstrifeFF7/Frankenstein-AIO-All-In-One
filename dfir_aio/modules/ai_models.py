"""Model files for the AI features, stored in one known folder so they can be downloaded once,
copied in from an offline pack, or dropped in by hand.

    <AI env>/../models/
        clip-vit-l-14/open_clip_model.safetensors          (or open_clip_pytorch_model.bin)
        faster-whisper-large-v3-turbo/model.bin, config.json, preprocessor_config.json,
                                      tokenizer.json, vocabulary.json

Standard library only: this file is also run by the plain Python that builds an offline pack.

    python ai_models.py download --dest <models folder>
    python ai_models.py check    [--dest <models folder>]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HF = "https://huggingface.co"
CLIP_REPO = "timm/vit_large_patch14_clip_224.openai"           # what open_clip itself uses for ViT-L-14 'openai'
CLIP_FILES = ["open_clip_model.safetensors", "open_clip_pytorch_model.bin"]   # either one is enough
WHISPER_REPO = "mobiuslabsgmbh/faster-whisper-large-v3-turbo"  # what faster-whisper uses for 'large-v3-turbo'
WHISPER_FILES = ["config.json", "preprocessor_config.json", "tokenizer.json", "vocabulary.json", "model.bin"]
CLIP_DIR, WHISPER_DIR = "clip-vit-l-14", "faster-whisper-large-v3-turbo"


def models_dir() -> Path:
    env = os.environ.get("DFIR_AI_MODELS")
    return Path(env) if env else Path(sys.prefix).resolve().parent / "models"


def clip_file(md: Path | None = None) -> Path | None:
    d = (md or models_dir()) / CLIP_DIR
    for f in CLIP_FILES:
        if (d / f).is_file() and (d / f).stat().st_size > 100_000_000:
            return d / f
    return None


def whisper_dir(md: Path | None = None) -> Path | None:
    d = (md or models_dir()) / WHISPER_DIR
    ok = (d / "model.bin").is_file() and (d / "model.bin").stat().st_size > 100_000_000 and \
        all((d / f).is_file() for f in ("config.json", "tokenizer.json"))
    return d if ok else None


# ---------------------------------------------------------------- used inside the AI environment
def _hf_env():
    md = models_dir()
    os.environ.setdefault("HF_HOME", str(md / "hf-cache"))
    os.environ.setdefault("HF_HUB_DISABLE_SYMLINKS_WARNING", "1")
    os.environ.setdefault("HF_HUB_DISABLE_TELEMETRY", "1")


def load_clip(device: str):
    """(model, preprocess, tokenizer) for CLIP ViT-L/14 with OpenAI weights."""
    _hf_env()
    import open_clip
    f = clip_file()
    if f:
        model, _, preprocess = open_clip.create_model_and_transforms("ViT-L-14", pretrained=str(f), device=device,
                                                                     force_quick_gelu=True)
    else:
        model, _, preprocess = open_clip.create_model_and_transforms(
            "ViT-L-14", pretrained="openai", device=device, cache_dir=str(models_dir() / "hf-cache"))
    model.eval()
    return model, preprocess, open_clip.get_tokenizer("ViT-L-14")


def whisper_model(device: str, compute_type: str):
    _hf_env()
    from faster_whisper import WhisperModel
    d = whisper_dir()
    if d:
        return WhisperModel(str(d), device=device, compute_type=compute_type)
    return WhisperModel("large-v3-turbo", device=device, compute_type=compute_type,
                        download_root=str(models_dir() / "hf-cache"))


# ---------------------------------------------------------------- download (stdlib, resumable)
def _get(url: str, dest: Path, tries=6):
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    for attempt in range(1, tries + 1):
        have = part.stat().st_size if part.exists() else 0
        req = urllib.request.Request(url, headers={"User-Agent": "DFIR-AIO", **({"Range": f"bytes={have}-"} if have else {})})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                if have and r.status != 206:
                    have = 0
                total = int(r.headers.get("Content-Length") or 0) + have
                mode = "ab" if have else "wb"
                done, nxt, t0 = have, 0, time.time()
                with open(part, mode) as f:
                    while True:
                        chunk = r.read(1 << 20)
                        if not chunk:
                            break
                        f.write(chunk)
                        done += len(chunk)
                        if total and done * 100 // total >= nxt:
                            print(f"    {dest.name}: {done * 100 // total}% of {total / 1e6:.0f} MB", flush=True)
                            nxt = done * 100 // total + 10
            if total and part.stat().st_size < total:
                raise IOError("connection closed early")
            part.replace(dest)
            return
        except urllib.error.HTTPError as e:
            if e.code == 416 and part.exists():       # already complete
                part.replace(dest)
                return
            if e.code == 404:
                raise
            err = e
        except Exception as e:  # noqa: BLE001
            err = e
        print(f"    [retry {attempt}/{tries}] {dest.name}: {err}", flush=True)
        time.sleep(min(30, 3 * attempt))
    raise RuntimeError(f"Could not download {url}: {err}\n"
                       "If this network blocks huggingface.co, build an offline AI pack on another PC "
                       "(Tools → AI models → Create offline pack) and install from it here.")


def download(md: Path):
    print(f"Model folder: {md}", flush=True)
    if not clip_file(md):
        print("Downloading CLIP ViT-L/14 (OpenAI weights, ~1.7 GB) ...", flush=True)
        for f in CLIP_FILES:
            try:
                _get(f"{HF}/{CLIP_REPO}/resolve/main/{f}", md / CLIP_DIR / f)
                break
            except urllib.error.HTTPError as e:
                print(f"    {f}: HTTP {e.code}, trying the next format", flush=True)
    else:
        print("CLIP ViT-L/14 already present.", flush=True)
    if not whisper_dir(md):
        print("Downloading Whisper large-v3-turbo (CTranslate2, ~1.6 GB) ...", flush=True)
        for f in WHISPER_FILES:
            if not (md / WHISPER_DIR / f).is_file():
                _get(f"{HF}/{WHISPER_REPO}/resolve/main/{f}", md / WHISPER_DIR / f)
    else:
        print("Whisper large-v3-turbo already present.", flush=True)
    (md / "SOURCES.txt").write_text(
        f"CLIP ViT-L/14 OpenAI weights: {HF}/{CLIP_REPO} (MIT CLIP release)\n"
        f"Whisper large-v3-turbo (CTranslate2): {HF}/{WHISPER_REPO} (MIT)\n", "utf-8")
    ok = check(md, quiet=True)
    if not ok:
        sys.exit(1)


def check(md: Path, quiet=False) -> bool:
    c, w = clip_file(md), whisper_dir(md)
    print(f"CLIP ViT-L/14 weights:  {'OK  ' + str(c) if c else 'MISSING (' + str(md / CLIP_DIR) + ')'}", flush=True)
    print(f"Whisper large-v3-turbo: {'OK  ' + str(w) if w else 'MISSING (' + str(md / WHISPER_DIR) + ')'}", flush=True)
    return bool(c and w)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["download", "check"])
    ap.add_argument("--dest", default="")
    a = ap.parse_args()
    md = Path(a.dest) if a.dest else models_dir()
    if a.cmd == "download":
        download(md)
    else:
        sys.exit(0 if check(md) else 1)
