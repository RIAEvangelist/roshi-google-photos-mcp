---
name: roshi-google-photos-mcp
description: 100% local encrypted Google Photos & evidence media Safe Vault MCP — auto-imports photos and videos as taken into an AES-256-GCM encrypted SHA-256 chain-of-custody Safe Vault surviving phone safety wipes or abuser deletions (`https://roshi.google-photos.local/`). Use when connecting Google Photos (OAuth/Picker or TWiN's Bridge), importing Google Takeout or synced DCIM watch folders, flagging remote deletions, verifying SHA-256 vault integrity, or exporting tamper-evident evidence bundles.
---

# Roshi's Google Photos MCP

100% local encrypted evidence & survivor media **Safe Vault** (`safe_vault.db` + `vault/media/*.enc` + Studio at [https://roshi.google-photos.local/](https://roshi.google-photos.local/), port `8827`).

## 1. Quick Diagnostics & Setup
- `photos_doctor()`: Inspect Safe Vault crypto backend (`AES-256-GCM` + `win32-dpapi-v1` / `posix-aesgcm-v1`), vaulted item counts, remote-deletion/safety-wipe counts, watch folders, privacy lock state, and ecosystem status.
- `open_dashboard()`: Launch Roshi's Google Photos Safe Vault Studio in chromeless app mode at [https://roshi.google-photos.local/](https://roshi.google-photos.local/).

## 2. Capture & Ingestion Modes (Auto-Import as Taken)
1. **Real-Time Watch Folder Auto-Import**:
   - `manage_watch_folders(action="add", folder_path="...", label="Phone DCIM Sync", delete_source_after_verify=False)`
   - `manage_watcher(action="run_once"|"start"|"stop"|"status")` — hashes (`sha256_original`), encrypts (`AES-256-GCM`), and logs chained custody events immediately as photos/videos arrive; optionally wipes source files ONLY after round-trip decryption + SHA-256 verification.
2. **Official Google Photos OAuth2 / Picker (`connect_account` & `sync_photos`)**:
   - Downloads full-resolution originals (`=d` / `=dv`) into the Safe Vault and calls `reconcile_remote_presence` to detect if an aggressor later trashes/deletes items remotely.
3. **TWiN's Bridge MV3 Web Session (`connect_browser_session`)**:
   - Attaches cleanly to `https://photos.google.com/` on the user's owning Chrome profile (`profile_directory` / `account_hint`).
4. **Offline Google Takeout (`import_takeout`)**:
   - Ingests `Takeout/Google Photos/` media paired with `.json` sidecars (`photoTakenTime`, `geoDataExif`, `people`, `description`).

## 3. Surviving Phone Safety Wipes & Abuser Deletion
- `mark_safety_wiped(media_id, note=...)`: Marks a vaulted item as safely removed from the phone while preserving encrypted media + EXIF + chained custody proof locally.
- `reconcile_remote_deletions(account_id, seen_provider_ids)`: Flags missing remote items (`remote_status = "deleted_remotely"`) and emits `photos.abuser_deletion_detected` to Agent Board without deleting anything locally.
- `verify_vault_integrity()`: Re-decrypts every blob in memory, checks `sha256_original`, and verifies every link in `custody_events`.
- `export_evidence_bundle(dry_run=True|False, confirm=True)`: Writes decrypted originals, `manifest.json`, `custody_chain.json`, and `evidence_index.html` (`verify-bundle` CLI verifies anytime offline).
