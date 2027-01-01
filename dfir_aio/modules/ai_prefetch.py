"""Download (if needed) and test-load the AI models so analysis can run offline later.

    python ai_prefetch.py            download missing model files, then load each model once
    python ai_prefetch.py --test     only test: packages, GPU, model files, loading
"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ai_models  # noqa: E402

test_only = "--test" in sys.argv
md = ai_models.models_dir()
print(f"Python {sys.version.split()[0]} at {sys.executable}", flush=True)
if not test_only:
    ai_models.download(md)
ai_models.check(md)

fail = []
try:
    import torch
    print(f"PyTorch {torch.__version__}; CUDA available: {torch.cuda.is_available()}"
          + (f" ({torch.cuda.get_device_name(0)})" if torch.cuda.is_available() else ""), flush=True)
except Exception as e:  # noqa: BLE001
    print(f"[FAIL] PyTorch won't import: {e}\n       On Windows this is usually a missing Microsoft Visual C++ "
          "Redistributable (x64): https://aka.ms/vs/17/release/vc_redist.x64.exe", flush=True)
    sys.exit(1)

t = time.time()
try:
    model, pre, tok = ai_models.load_clip("cpu")
    with torch.no_grad():
        f = model.encode_text(tok(["a photo of a handgun"]))
    print(f"[OK] CLIP ViT-L/14 loads and runs (text embedding {tuple(f.shape)}, {time.time() - t:.0f} s)", flush=True)
    del model
except Exception as e:  # noqa: BLE001
    fail.append("CLIP")
    print(f"[FAIL] CLIP ViT-L/14: {type(e).__name__}: {e}", flush=True)

t = time.time()
try:
    m = ai_models.whisper_model("cpu", "int8")
    print(f"[OK] Whisper large-v3-turbo loads on CPU ({time.time() - t:.0f} s)", flush=True)
    del m
except Exception as e:  # noqa: BLE001
    fail.append("Whisper")
    print(f"[FAIL] Whisper large-v3-turbo: {type(e).__name__}: {e}", flush=True)

try:
    from rapidocr_onnxruntime import RapidOCR  # noqa: F401
    import pypdfium2  # noqa: F401
    print("[OK] OCR engine (RapidOCR) and PDF reader present", flush=True)
except Exception as e:  # noqa: BLE001
    print(f"[info] OCR not available yet ({e}); press Update on the AI models card to add it", flush=True)

if torch.cuda.is_available():
    try:
        m = ai_models.whisper_model("cuda", "float16")
        print("[OK] Whisper also loads on the GPU", flush=True)
        del m
    except Exception as e:  # noqa: BLE001
        print(f"[info] Whisper GPU load failed, it will use the CPU instead: {e}\n"
              "       (GPU Whisper needs NVIDIA cuBLAS + cuDNN 9 for CUDA 12; CPU works without them)", flush=True)

if fail:
    print("AI setup incomplete: " + ", ".join(fail), flush=True)
    sys.exit(1)
print("AI setup OK.", flush=True)
