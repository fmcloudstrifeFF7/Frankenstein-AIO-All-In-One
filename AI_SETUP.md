# AI Setup

How to turn on Frankenstein AIO's local AI features, start to finish. Everything runs **on your computer** —
no case data leaves the machine. These features are in **Beta Testing**.

**What you get when this is done:**
- **AI Investigation** — ask plain-language questions about a case (e.g. *"any pictures taken with Ray-Ban
  Meta glasses?"*) and get a cited answer pulled from the case's own records, **including photo EXIF
  (camera make/model)**.
- **Check with local AI** — have a local vision model look at flagged photos and mark them
  *confirmed / rejected / unsure*.

You only do Parts 1-3 **once per computer**. Part 4 is per case.

---

## Part 1 - Install Ollama (the local AI engine)

1. Go to **https://ollama.com/download** in your browser.
2. Choose **Windows** and download the installer (**OllamaSetup.exe**).
3. **Run OllamaSetup.exe** and let it finish. It installs and starts automatically - you'll see a small
   **llama icon in the system tray** (bottom-right, by the clock). It quietly serves at
   http://127.0.0.1:11434.

> WARNING: **Don't type the command shown on the Ollama website yet.** Commands like `ollama run ...` only
> work *after* Ollama is installed. Before that, the Command Prompt will say `'ollama' is not recognized`.

---

## Part 2 - Download the AI model

1. **Open a *new* Command Prompt:** click Start, type **cmd**, press Enter.
   - It must be opened **after** Ollama finished installing - a window you opened earlier won't know the
     `ollama` command yet.
2. Type this and press Enter:

   ```
   ollama pull gemma3:4b
   ```

3. Wait for the download to finish (about **3.3 GB** - you'll see a progress bar).

**Why gemma3:4b?** It's the tested, recommended model because it gives:
- **Clean answers** - it replies directly instead of dumping its "thinking" (reasoning models like
  qwen3:4b / qwen3.5:4b are messier).
- **Both features** - it can "see" images, so the photo *Check with local AI* works too (a text-only model
  can't do the photo check).
- **Easy install** - anyone can pull it, and it runs **without a graphics card**.

---

## Part 3 - Point Frankenstein at the model

1. In Frankenstein, open **Settings -> Local AI**.
2. Set the model to **gemma3:4b**.
3. Save.

---

## Part 4 - Make sure the case has data to search (per case)

The AI and the File Types search read from the case's processed records. If you only ran an external parser
(iLEAPP/ALEAPP) you still need Frankenstein's own pass:

1. Open **Data Options**.
2. Confirm **"File system listing, file types by signature"** is checked (it's automatic).
3. Press **Process Evidence** and let the jobs finish.

This builds **File Types** and extracts **photo EXIF (camera make/model)** - which is what lets you search
"Ray-Ban" and lets the AI answer camera/device questions.

> If **File Types** or **Media** come up empty, this step hasn't been run yet - that's the fix.

---

## Part 5 - Use it

- **AI Investigation** -> type a question -> read the cited answer.
- **Media Analysis** -> run a scan -> **Check with local AI** for photo verdicts.
- **File Types** -> search a camera make/model (e.g. `Ray-Ban`) to find photos taken with that device.

---

## Troubleshooting (the things that trip people up)

| What you see | Why | Fix |
|---|---|---|
| `'ollama' is not recognized` in Command Prompt | Ollama isn't installed, or the window was opened before install finished | Install Ollama (Part 1), then open a **fresh** Command Prompt |
| "Ollama isn't reachable at http://127.0.0.1:11434" (WinError 10061) | Ollama isn't running | Make sure the llama tray icon is there; relaunch Ollama if needed |
| "Ollama is running but has no models" | The model isn't downloaded | Run `ollama pull gemma3:4b` |
| "'...' isn't installed in Ollama" | Settings points at a model you haven't pulled | Pull it, or set the model to gemma3:4b |
| "... does not look vision-capable; photo checks need a vision model" | A text-only model is selected | Use gemma3:4b for the photo check (text answers still work) |
| **HTTP 400 / "the prompt is longer than the context length"** | Older build | **Fixed in this build** - the context window is raised and the prompt is capped automatically |
| **File Types / Media is empty** | Evidence wasn't processed in Frankenstein | Run **Data Options -> Process Evidence** (Part 4) |

---

## Good to know

- **AI Investigation is a lead generator, not an oracle.** It finds the most relevant records and the model
  summarizes them with citations - always verify. (That's why it's labeled **Beta**.) Searching with terms
  that match the data (the actual make/model text) gives the best hits.
- **The image search (CLIP) and speech-to-text (Whisper)** features use their own built-in models and do
  **not** need Ollama.
- **Nothing leaves your computer** - the model runs locally.

---

*Tested with Frankenstein AIO v1.3.13 and gemma3:4b via Ollama.*
