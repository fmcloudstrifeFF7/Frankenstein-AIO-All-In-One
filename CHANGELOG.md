# Changelog

## v2.6

New tools and workflows added to the existing app (nothing removed except the
old built-in Meta AI parser, which was replaced by IWMSAN):

- **IWMSAN** is now the Meta AI / Ray-Ban Meta glasses parser. The Meta AI
  module runs IWMSAN and produces its HTML report (opens under Tool reports)
  plus the KMZ of glasses-media locations. Added to the Tools page.
- **DYFYK keychain module.** On a Cellebrite full file system / AFU extraction
  it copies the encrypted keychain (`extra/KeychainDump/backup_keychain_v2.plist`)
  and decrypts it with DYFYK; the decrypted report opens under Tool reports and a
  **"Cellebrite decrypted keychain"** entry is added to Mobile Artifacts
  (Accounts & Identity). On a GrayKey extraction the already-decrypted keychain
  plist and passwords list are surfaced the same way. DYFYK added to the Tools page.
- **DFX / DVR carving.** A new evidence type, **"DVR hard-drive E01 copy
  (Beta Testing)"**, routes DVR drive images to DFX (`carve`), whose `report.html`
  opens under Tool reports. The **(Beta Testing)** label is shown in bold in the
  GUI. DFX added to the Tools page.
- **Magnet Video Hex Viewer** added as a launchable tool (pairs with DFX).
- **LEAPP connections.** iLEAPP / ALEAPP / RLEAPP / DLEAPP / GLEAPP are pointed
  at the local portable builds; the parser step now also runs portable (frozen)
  LEAPP executables directly.
- **Branding.** The Frankenstein hero image is shown as a cover banner behind
  the sidebar logo (LinkedIn-style). App name ("Frankenstein AIO") and icon
  unchanged.
