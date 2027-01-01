# Frankenstein AIO

**Open-source DFIR all-in-one workbench — nicknamed "Frankenstein."**

## Why this exists

The purpose of this tool is to combine all of my favorite open-source forensic
tools into one GUI, so I can load **one extraction**, check off **which tools I
want to run** against one image or extraction, and look at **all of the results in one
place**. I no longer have to open multiple tools from shortcuts scattered all
over my PC and then sift through several separate tool reports — every tool's
report can still be viewed together under one tab.

Load an extraction once → tick the parsers that fit it → run them as background
jobs → review every result (and every tool's HTML report) in a single place.

This tool works if you already have things like UFADE, FTK Imager, iLeapp, 
Crush Forensics, etc. already installed. You are tired jumping from shortcut
to shortcut and searching through several folders for outputs and reports. 
Just to put the results side by side. Here take and axiom portable report or 
Iped results then execute dissect and reg ripper against the same data set 
or ileapp or aleapp if a mobile device. Frankenstein will look at the output
results from the open source tools and compare them to the Axiom portable case
results and show where they have similar results. Then review those actual
tool reports in Frankenstein to validate.

So if you already have these tools installed on your pc. Once you're in 
Frankenstein go to the tools section and hit locate under each tool and enter
it's path. Frankenstein will run it if selected for analyzing.

Find an artifact in the results and want to deep dive. Select that artifact
and hit the crush button. If you already have crush forensics on your pc
Crush forensics will then open up to the artifact you chose. Test it and 
check Frankenstein for yourself. I give credit where it's due I just like 
having a spot where I can review multiple results in one area.

## What's inside

A single Flask + pywebview desktop app (`dfir_aio/`) that drives a library of
bundled and locatable open-source tools:

- **Mobile:** iLEAPP / ALEAPP / RLEAPP / DLEAPP, GLEAPP media
  triage, SpecTacular, **IWMSAN** (Meta AI / Ray-Ban glasses), **DYFYK**
  (iOS keychain decryptor).
- **Computer / disk:** Sleuth Kit, Dissect, registry artifacts, encryption
  detection, Windows event logs (bundled python-evtx), BitLocker key search.
- **Memory:** Volatility 3.
- **Video / DVR:** **DFX** BETA TESTING as of now DVR Forensic Extractor (E01 carving).
- **Review in one place:** a unified artifact database per case, a global search
  across artifacts / messages / files / transcripts, a media gallery, and a
  **Tool reports** tab where every tool's HTML report opens for reference.

## Install / run

See `installer/bootstrap.ps1`. It installs for the current user only (no admin),
fetches Python 3.12 and Git if missing, creates the virtual environment and adds
shortcuts. Then open the app → **Tools → Install all open-source tools**.

The app launches with `pythonw -m dfir_aio` from its virtual environment.

## Optional: local AI (Ollama)

> **Beta:** the local-AI features are in **beta testing**.

A couple of features use a **local** language model served by **Ollama** — the
**AI Investigation** tab (ask plain-language questions about the case, with
citations) and the AI-assisted media search. These are **optional**. If Ollama
isn't running you'll see:

> Ollama isn't reachable at http://127.0.0.1:11434 ... the target machine actively refused it (WinError 10061)

That just means the model server isn't up. **Everything else works without it** —
running tools, the artifact browser, global search, **Comparison Results**, the
**IPED** and **AXIOM PORTABLE CASE** ingests, cross-tool corroboration, Tool reports and the
media gallery need no model at all.

To enable the AI features:

1. Install Ollama from <https://ollama.com> and launch it. The llama icon appears
   in the system tray and it serves on `127.0.0.1:11434`.
2. Pull the model set in **Settings -> Local AI** (default `gemma3:4b`):
   `ollama pull gemma3:4b`
3. Retry — the error clears once Ollama is running.

The model runs locally; nothing about the case leaves the machine.

## Special thanks

Frankenstein AIO only brings together other people's open-source tools. All
credit for the actual forensics belongs to their makers — Alexis Brignoni (LEAPP
suite), the Volatility Foundation, Brian Carrier (Sleuth Kit), Fox-IT (Dissect),
Willi Ballenthin (python-evtx), WithSecure (Chainsaw), SigmaHQ, Velocidex
(Velociraptor), Christian Peter prosch88 (UFADE/ALEX), Katelyn Rogers Spectacular, 
Charlie Rubisoff Bitlocker Keyfinder,and many more. Please look them up on GitHub 
and LinkedIn and support their work. Logo design by ChatGPT. See `CREDITS.md` 
for the full list.

## License

Frankenstein AIO is free, open-source software.

**Copyright (C) 2026-2027 Frank Mazzola** (github.com/fmcloudstrifeFF7)

Licensed under the **GNU General Public License v3.0** (GPL-3.0) - see `LICENSE`.
You may use, study, share and modify it freely, including for research, casework,
professional work and learning. Under the GPL, anyone who distributes this software
or a product built on it **must release their full source code under the GPL-3.0 as
well** - so it cannot be taken into closed, proprietary paid software. The author's
copyright and attribution must be preserved.

Bundled third-party components keep their own licenses (see `THIRD_PARTY_LICENSES.md`).
