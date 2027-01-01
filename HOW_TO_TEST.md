# How to test — Frankenstein AIO v2.6 (morning checklist)

Everything below is already wired and the code compiles; this is the live
run-through to confirm it on Windows.

## 0. Two copies, same features
- **Installed app** (what you already run): launch it the normal way. All the new
  features are live in it.
- **Standalone exe** (new): `standalone executable\dist\Frankenstein AIO\Frankenstein AIO.exe`.
  Same app, no Python needed. To share it: copy the whole `Frankenstein AIO` folder
  (or hand over `Frankenstein AIO v2.6 - portable (share this).zip`).

## 1. Smoke-test the standalone exe (30 seconds)
Double-click `standalone executable\_smoke_test.bat`.
- It runs the exe headless and reads `smoke_log.txt`.
- **Pass = `EXITCODE=0` and "Keychain module done."** That proves the frozen exe
  boots and the DYFYK + cryptography stack loads. (No GUI opens; no secrets written.)

## 2. Launch the GUI
Double-click `Frankenstein AIO.exe`. Confirm:
- Window title/name is **Frankenstein AIO**, the icon is the Frankenstein icon.
- The **cover banner** (Frankenstein image) shows behind the logo at the top of the
  left sidebar.
- **Tools** page lists the new tools: **IWMSAN, DYFYK, DFX (Beta), Magnet Video Hex Viewer**,
  and iLEAPP/ALEAPP/RLEAPP/DLEAPP/GLEAPP show **Installed** (pointed at your `leap folder`).

## 3. IWMSAN (Meta AI glasses)
- New case → **Evidence** → add `H:\NEW DATA\New meta Test Set` (or the UFED iPhone/Samsung).
- **Analyze** → tick **"Meta AI app — IWMSAN"** → Run.
- Check **Tool reports**: `IWMSAN_Report.html` opens, and a `IWMSAN_locations.kmz` is produced.

## 4. DYFYK keychain (Cellebrite) + GrayKey surfacing
- Add `H:\NEW DATA\iphone\UFED Apple iPhone 17 Pro ...` (Cellebrite FFS — it has
  `extra\KeychainDump\backup_keychain_v2.plist`).
- **Analyze** → tick **"Keychain — DYFYK (iOS) + GrayKey"** → Run.
- Expect: `keychain_report.html` under **Tool reports**, a **"Cellebrite decrypted
  keychain"** table under **Mobile Artifacts / Accounts & Identity**, and the
  `DYFYK_..._decrypted.txt/csv/json` outputs. (On the engine alone this already
  decrypted 1711/1711 entries from your real keychain.)
- GrayKey check: point it at `H:\NEW DATA\iphone\iphone keychain` (clear
  `*_keychain.plist` + `*_passwords.txt`) — they should surface in Mobile Artifacts.

## 5. DFX / DVR (Beta)
- Add a **DVR hard-drive E01** (or any E01 to exercise the pipeline). On the Evidence
  page set its **Type** to **"DVR hard-drive E01 copy (Beta Testing)"** (it won't
  auto-detect as DVR — an E01 auto-detects as a normal disk image).
- **Analyze** → the only tool offered is **"DFX — DVR video carving (Beta Testing)"**
  (bold Beta label) → Run.
- Check **Tool reports** for DFX's `report.html` + `carve_log.csv`.

## If anything is off
Every edited source file has a `.bak_<timestamp>` next to it, and there's a full
tarball in `...\AppData\Local\DFIR-AIO\Claude outputs\`. Nothing was deleted.
