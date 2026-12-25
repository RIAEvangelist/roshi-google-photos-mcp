# Roshi's Google Photos MCP

<p align="center">
  <img src="assets/roshi-google-photos-mcp-header.webp" alt="Roshi's Google Photos MCP — Encrypted Safe Vault Banner" width="820" />
</p>

**100% local, AES-256-GCM encrypted Google Photos & evidence media Safe Vault MCP** (`https://roshi.google-photos.local/`). Automatically captures photos and videos as they are taken or synced — preserving EXIF/GPS metadata, original bytes, and an append-only chained SHA-256 custody ledger even if you must wipe items from a phone for personal safety or an aggressor deletes them from `photos.google.com`.

- **Documentation Site:** [Overview](site/index.html) · [Capabilities](site/capabilities.html) · [Security & Custody](site/security.html) · [Setup & CLI](site/setup.html)
- **Skill & Safety Rules:** [SKILL.md](skills/roshi-google-photos-mcp/SKILL.md) · [AGENTS.md](rules/AGENTS.md) · [MIT License](LICENSE)

---

## Key Capabilities

| Capability | Details |
|---|---|
| **AES-256-GCM Encrypted Safe Vault** | Encrypts vaulted photos and videos at rest with unique 96-bit nonces and `media_id\|sha256_original` AAD; wraps the 256-bit vault key with Windows DPAPI (`CryptProtectData`) or owner-only `0600` POSIX AES-GCM wrapping. |
| **Non-Destructive Deletion & Safety-Wipe Survival** | `strict_non_destructive_vault` is always enforced: `reconcile_remote_deletions` flags missing remote items (`deleted_remotely`) and `mark_safety_wiped` records phone cleanups (`safety_wiped_on_device`) without ever touching vaulted originals or custody proofs. |
| **4 Ingestion Modes** | Official Google Photos OAuth2/Picker (`sync_photos`), TWiN's Bridge MV3 live Chrome (`connect_browser_session`), offline Google Takeout sidecar importer (`import_takeout`), and real-time Watch Folders (`manage_watch_folders` + `manage_watcher`). |
| **Verified Auto-Wipe Option** | Optional `delete_source_after_verify=True` deletes the exposed copy ONLY after round-trip in-memory AES-256-GCM decryption and SHA-256 verification succeed. |
| **Chained Custody & Tamper-Evident Exports** | Every vault event appends to `custody_events` linked by `prev_event_sha256` -> `event_sha256`. Dry-run-first `export_evidence_bundle` writes originals + `manifest.json` + `custody_chain.json` + `evidence_index.html` (`verify-bundle` checks every hash offline). |
| **Hardened Studio, LAN QR & Opt-In `/mcp`** | Defaults strictly to `127.0.0.1:8827` (`Host` / `Origin` anti-rebinding/CSRF checks, `nosniff`, `no-store`), supports Bearer-protected Intranet QR pairing, and opt-in Streamable HTTP `/mcp` for standalone or legal-AI integration. |

---

## Quick Install & Usage

```bash
pip install -e ".[dev]"
roshi-photos-cli doctor
roshi-photos-cli import-takeout "/path/to/Takeout/Google Photos"
roshi-photos-cli watch add "/path/to/PhoneSync/Camera" --label "Phone Camera"
roshi-photos-cli verify
roshi-photos-cli export --label "case-exhibits" --confirm
```

Start the MCP server over `stdio` via `bootstrap_mcp.py` (auto-provisions isolated venv & branded OS process launcher) or run `roshi-google-photos-mcp` directly.
