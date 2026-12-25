"""Tamper-evident court, attorney, survivor, and Sentinel evidence bundle exporter."""

from __future__ import annotations

import datetime as dt
import hashlib
import html
import json
from pathlib import Path
from typing import Any

from .config import ensure_private_dir, get_default_export_dir
from .policy import PolicyViolationError, load_policy
from .vault import SafePhotosVault


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def export_evidence_bundle(
    vault: SafePhotosVault,
    *,
    media_ids: list[str] | None = None,
    account_id: str | None = None,
    remote_status: str | None = None,
    output_dir: str | Path | None = None,
    bundle_label: str = "safe-vault-evidence",
    dry_run: bool = True,
    confirm: bool = False,
) -> dict[str, Any]:
    """Export decrypted originals + SHA-256 manifest + chained custody ledger + offline HTML index."""
    pol = load_policy(vault.state_dir)
    if media_ids:
        items = [it for mid in media_ids if (it := vault.get_item(mid)) is not None]
    else:
        items = vault.list_items(account_id=account_id, remote_status=remote_status, limit=500)

    if dry_run or (pol.get("require_confirm_for_export", True) and not confirm):
        return {
            "status": "dry_run_preview",
            "item_count": len(items),
            "total_original_bytes": sum(int(i.get("byte_size") or 0) for i in items),
            "sample_filenames": [i["filename"] for i in items[:10]],
            "message": "Preview only: pass dry_run=False and confirm=True to decrypt and write the evidence bundle.",
        }

    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe_label = "".join(c if c.isalnum() or c in "-_" else "-" for c in (bundle_label or "evidence")).strip("-") or "evidence"
    base_dir = ensure_private_dir(Path(output_dir or get_default_export_dir()))
    bundle_dir = ensure_private_dir(base_dir / f"{safe_label}-{stamp}")
    media_out_dir = ensure_private_dir(bundle_dir / "media")

    manifest_items: list[dict[str, Any]] = []
    rows_html: list[str] = []
    for item in items:
        mid = str(item["media_id"])
        raw = vault.read_decrypted_bytes(mid)
        digest = hashlib.sha256(raw).hexdigest()
        out_name = f"{mid}_{Path(item['filename']).name}"
        out_path = media_out_dir / out_name
        out_path.write_bytes(raw)

        custody = vault.get_custody_chain(mid)
        manifest_entry = {
            "media_id": mid,
            "filename": item["filename"],
            "exported_rel_path": f"media/{out_name}",
            "media_kind": item["media_kind"],
            "mime_type": item["mime_type"],
            "byte_size": len(raw),
            "sha256_original": digest,
            "created_at": item["created_at"],
            "imported_at": item["imported_at"],
            "remote_status": item["remote_status"],
            "deleted_remotely_at": item["deleted_remotely_at"],
            "safety_wiped_marked_at": item["safety_wiped_marked_at"],
            "preservation_note": item["preservation_note"],
            "camera_make": item["camera_make"],
            "camera_model": item["camera_model"],
            "gps_lat": item["gps_lat"],
            "gps_lng": item["gps_lng"],
            "custody_events_count": len(custody),
        }
        manifest_items.append(manifest_entry)
        rows_html.append(
            f"<tr><td><code>{html.escape(mid)}</code></td>"
            f"<td><a href=\"media/{html.escape(out_name)}\">{html.escape(item['filename'])}</a></td>"
            f"<td>{html.escape(item['remote_status'])}</td>"
            f"<td>{html.escape(item['created_at'])}</td>"
            f"<td><code>{html.escape(digest[:16])}...</code></td></tr>"
        )

    custody_all = vault.get_custody_chain(limit=1000)
    (bundle_dir / "custody_chain.json").write_text(
        json.dumps(custody_all, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    manifest = {
        "schema": "roshi.google-photos.evidence-bundle.v1",
        "exported_at": _utc_now(),
        "item_count": len(manifest_items),
        "items": manifest_items,
    }
    manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    (bundle_dir / "manifest.json").write_bytes(manifest_bytes)
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()

    index_html = (
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>Evidence Bundle — {html.escape(safe_label)}</title>"
        "<style>body{font-family:system-ui,sans-serif;background:#08101c;color:#e6edf7;padding:24px}"
        "table{width:100%;border-collapse:collapse;margin-top:16px}th,td{border:1px solid #2b3e5b;padding:8px;text-align:left}"
        "a{color:#38bdf8}code{color:#f3d58d}</style></head><body>"
        f"<h1>Safe Vault Evidence Bundle: {html.escape(safe_label)}</h1>"
        f"<p>Exported: {_utc_now()} | Items: {len(manifest_items)} | Manifest SHA-256: <code>{manifest_sha}</code></p>"
        "<table><thead><tr><th>Media ID</th><th>Original File</th><th>Remote Status</th><th>Captured</th><th>SHA-256</th></tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody></table></body></html>\n"
    )
    (bundle_dir / "evidence_index.html").write_text(index_html, encoding="utf-8")

    return {
        "status": "exported",
        "bundle_dir": str(bundle_dir),
        "manifest_path": str(bundle_dir / "manifest.json"),
        "manifest_sha256": manifest_sha,
        "item_count": len(manifest_items),
    }


def verify_evidence_bundle(bundle_dir: str | Path) -> dict[str, Any]:
    """Independently verify an exported evidence bundle's manifest and every file SHA-256."""
    root = Path(bundle_dir).expanduser().resolve()
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file():
        return {"status": "invalid", "error": f"Missing manifest.json at {manifest_path}"}
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    failures: list[dict[str, Any]] = []
    verified = 0
    for entry in manifest.get("items") or []:
        rel = str(entry.get("exported_rel_path") or "")
        fp = (root / rel).resolve()
        if not fp.is_file():
            failures.append({"media_id": entry.get("media_id"), "reason": "missing_file"})
            continue
        actual = hashlib.sha256(fp.read_bytes()).hexdigest()
        if actual != str(entry.get("sha256_original") or ""):
            failures.append({"media_id": entry.get("media_id"), "reason": "sha256_mismatch"})
            continue
        verified += 1
    return {
        "status": "verified" if not failures else "corrupted",
        "bundle_dir": str(root),
        "verified_items": verified,
        "failures": failures,
    }
