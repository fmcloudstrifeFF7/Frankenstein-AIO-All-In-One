# Third-party software

Open Source DFIR All in One is a front end. It does **not** contain or redistribute the code of
the tools below (with one exception, marked ★). Each tool is downloaded from its official source
onto your own PC when you press **Install** on the Tools page, lives in its own folder under
`%LOCALAPPDATA%\DFIR-AIO\tools`, and runs as a separate program under its own license.

| Tool | License | Source | How it's used |
|---|---|---|---|
| iLEAPP | MIT | github.com/abrignoni/iLEAPP | Downloaded at install, run as a separate process |
| ALEAPP | MIT | github.com/abrignoni/ALEAPP | Downloaded at install, run as a separate process |
| GLEAPP | MIT | github.com/abrignoni/GLEAPP | Downloaded at install, run as a separate process |
| SpecTacular | No license published by the author | github.com/Proudyoungone/SpecTacular | Downloaded directly from the author's repository at install and only run; never copied into this project |
| The Sleuth Kit 4.15.0 | CPL-1.0 and IBM Public License 1.0 (license files ship in its folder) | github.com/sleuthkit/sleuthkit | Official Windows release zip downloaded at install into its own folder; tools run as separate processes |
| Crush | Apache-2.0 | github.com/kalink0/crush-forensics | Installed with winget, launched separately; the Crush engine (same repository) is also cloned into its own environment at install and its parsers are run as a separate process for the Artifact analysis window |
| UFADE 1.0.4 | GPL-3.0 | github.com/prosch88/UFADE | Official Windows release zip downloaded at install into its own folder; launched as a separate program |
| ALEX 0.6 | GPL-3.0 | github.com/prosch88/ALEX | Official Windows release zip downloaded at install into its own folder; launched as a separate program |
| TimeGlyph 0.9.5 (timeglyph, timeglyph-lens) | Apache-2.0 | github.com/SecurityRonin/timeglyph | Official Windows release zip downloaded at install; run as a separate process to decode timestamps |
| DCode | Digital Detective freeware license | digital-detective.net | Not distributed; installed with winget or by you, launched separately |
| BitLocker Key Finder | Freeware, © North Loop Consulting | northloopconsulting.com | Not distributed; you point the app at your copy and it is launched separately with administrator rights |
| Dissect (Fox-IT) | AGPL-3.0 | github.com/fox-it/dissect | Installed from PyPI into its own environment, run as separate processes |
| Volatility 3 | Volatility Software License 1.0 | github.com/volatilityfoundation/volatility3 | Installed from PyPI into its own environment, run as separate processes |
| pymobiledevice3 | GPL-3.0-or-later | github.com/doronz88/pymobiledevice3 | Installed from PyPI into its own environment, run as separate processes |
| Android platform-tools (adb) | Google Android SDK terms (binaries); Apache-2.0 (source) | developer.android.com | Not distributed; you install it, the app locates and calls it |
| FTK Imager | Exterro freeware license | exterro.com | Not distributed; you install it, the app locates and calls it |
| Chainsaw | GPL-3.0 | github.com/WithSecureLabs/chainsaw | Not distributed; you download it, the app locates and calls it |
| SigmaHQ rules | Detection Rule License 1.1 | github.com/SigmaHQ/sigma | Downloaded at install. DRL requires crediting rule authors wherever rules or matches are shown; Chainsaw's output includes the rule name, and the rule files carry their authors |
| Velociraptor | AGPL-3.0 | github.com/Velocidex/velociraptor | Not distributed; launched separately |
| VESTIGEX | Proprietary freeware | vestigex.app | Not distributed; launched separately |
| Agent Ransack | Proprietary freeware (Mythicsoft) | mythicsoft.com | Not distributed; launched separately |
| YARA / yara-python | BSD-3-Clause | github.com/VirusTotal/yara-python | Installed from PyPI into the app's environment |
| OpenCLIP | MIT | github.com/mlfoundations/open_clip | Installed from PyPI into the AI environment |
| OpenAI CLIP ViT-L/14 weights | Released by OpenAI with the MIT-licensed CLIP code; no separate weights license | github.com/openai/CLIP | Downloaded at install of the AI models |
| ★ UnivFD linear-probe weights (`dfir_aio/assets/univfd/fc_weights.pth`) | MIT, © 2025 Wisconsin AI and Vision Lab | github.com/WisconsinAIVision/UniversalFakeDetect | **Included in this project** with its license file alongside. Ojha, Li & Lee, *Towards Universal Fake Image Detectors that Generalize Across Generative Models*, CVPR 2023 |
| Whisper large-v3-turbo | MIT | huggingface.co/openai/whisper-large-v3-turbo | Downloaded (CTranslate2 conversion) at install of the AI models |
| faster-whisper | MIT | github.com/SYSTRAN/faster-whisper | Installed from PyPI into the AI environment |
| PyTorch | BSD-3-Clause | pytorch.org | Installed into the AI environment |
| Flask | BSD-3-Clause | palletsprojects.com | App environment |
| pywebview | BSD-3-Clause | pywebview.flowrl.com | App environment |
| py7zr | LGPL-2.1+ | github.com/miurahr/py7zr | App environment (used as a library, unmodified) |
| python-registry | Apache-2.0 | github.com/williballenthin/python-registry | App environment (registry hive viewer, USB & installed-program parsers) |
| python-evtx | Apache-2.0 | github.com/williballenthin/python-evtx | Bundled (dfir_aio/vendor), read-only Windows event-log parser for the user-activity timelines |
| RapidOCR (rapidocr_onnxruntime) with PaddleOCR models | Apache-2.0 | github.com/RapidAI/RapidOCR | Installed into the AI environment (OCR of pictures and scanned PDFs) |
| pypdfium2 / PDFium | Apache-2.0 / BSD-3-Clause | github.com/pypdfium2-team/pypdfium2 | Installed into the AI environment (PDF text and page rendering) |
| ONNX Runtime | MIT | github.com/microsoft/onnxruntime | Installed into the AI environment |
| HxD | Freeware (Maël Hörz) | mh-nexus.de | Not distributed; installed with winget or located by you, opened on read-only copies |
| Ollama + vision models (optional) | MIT (Ollama); each model under its own license | ollama.com | Not distributed; you install it for "Check with local AI" and AI Investigation |
| VLC media player | GPL-2.0-or-later (VideoLAN) | videolan.org | Not distributed; installed with winget or located by you, launched separately to play media |
| Pillow | MIT-CMU (HPND) | python-pillow.org | App environment (image metadata, report thumbnails) |
| pillow-heif | BSD-3-Clause (bundles libheif, LGPL-3.0) | github.com/bigcat88/pillow_heif | App environment (HEIC metadata/thumbnails, used unmodified) |

**If you ever share a modified version of this project**: copyleft terms (GPL/AGPL) only come
into play if you distribute those tools' code yourself. Because this project only downloads and
runs them as separate programs, keeping it that way keeps this project's own MIT license
straightforward. This note is not legal advice; read each project's LICENSE before redistributing.
