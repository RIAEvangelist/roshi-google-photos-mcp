"""Isolated tests for EXIF parsing, Google Takeout sidecars, auto-watch wipe, and bundle export/verify."""

from __future__ import annotations

import json
from pathlib import Path

from PIL import Image

from photos_mcp.exporters import export_evidence_bundle, verify_evidence_bundle
from photos_mcp.importers import import_folder_to_vault, import_google_takeout
from photos_mcp.vault import SafePhotosVault
from photos_mcp.watcher import SafeVaultWatcher


def _create_sample_image(path: Path, color: tuple[int, int, int] = (20, 80, 160)) -> None:
    img = Image.new("RGB", (64, 48), color=color)
    exif = img.getexif()
    exif[271] = "RoshiTestCam"
    exif[272] = "Pixel-Evidence"
    exif[306] = "2026:12:25 10:15:30"
    img.save(path, format="JPEG", exif=exif)


def test_takeout_import_reads_sidecars_and_deduplicates(tmp_path: Path) -> None:
    vault = SafePhotosVault(vault_dir=tmp_path / "vault", state_dir=tmp_path / "state")
    takeout_root = tmp_path / "Takeout" / "Google Photos" / "IncidentAlbum"
    takeout_root.mkdir(parents=True)

    img_path = takeout_root / "photo_001.jpg"
    _create_sample_image(img_path)
    sidecar = {
        "title": "photo_001.jpg",
        "description": "Doorbell photo preserved before deletion",
        "photoTakenTime": {"timestamp": "1766657730"},
        "geoDataExif": {"latitude": 37.3382, "longitude": -121.8863},
        "people": [{"name": "Witness A"}],
    }
    (takeout_root / "photo_001.jpg.json").write_text(json.dumps(sidecar), encoding="utf-8")

    res1 = import_google_takeout(vault, tmp_path / "Takeout", account_id="acct-takeout")
    assert res1["vaulted_new"] == 1
    assert res1["already_vaulted"] == 0

    res2 = import_google_takeout(vault, tmp_path / "Takeout", account_id="acct-takeout")
    assert res2["vaulted_new"] == 0
    assert res2["already_vaulted"] == 1

    hits = vault.search_items("Doorbell")
    assert len(hits) == 1
    assert hits[0]["camera_make"] == "RoshiTestCam"
    assert hits[0]["gps_lat"] == 37.3382
    assert "IncidentAlbum" in hits[0]["albums"]
    assert "Witness A" in hits[0]["people"]


def test_watcher_auto_vaults_and_verifies_before_optional_source_wipe(tmp_path: Path) -> None:
    vault = SafePhotosVault(vault_dir=tmp_path / "vault", state_dir=tmp_path / "state")
    dcim = tmp_path / "PhoneSyncDCIM"
    dcim.mkdir()
    img_path = dcim / "cam_capture.jpg"
    _create_sample_image(img_path, color=(120, 30, 40))

    vault.add_watch_folder(dcim, account_id="phone-1", label="Phone Camera", delete_source_after_verify=True)
    watcher = SafeVaultWatcher(vault)
    summary = watcher.run_once()

    assert summary["vaulted_new"] == 1
    assert summary["verified_sources_wiped"] == 1
    assert not img_path.exists()

    items = vault.list_items(account_id="phone-1")
    assert len(items) == 1
    assert items[0]["remote_status"] == "safety_wiped_on_device"
    assert len(vault.read_decrypted_bytes(items[0]["media_id"])) > 100


def test_export_evidence_bundle_dry_run_and_verify(tmp_path: Path) -> None:
    vault = SafePhotosVault(vault_dir=tmp_path / "vault", state_dir=tmp_path / "state")
    src = tmp_path / "src"
    src.mkdir()
    _create_sample_image(src / "exhibit_a.jpg")
    import_folder_to_vault(vault, src)

    preview = export_evidence_bundle(vault, dry_run=True, confirm=False)
    assert preview["status"] == "dry_run_preview"
    assert preview["item_count"] == 1

    exported = export_evidence_bundle(
        vault,
        output_dir=tmp_path / "exports",
        bundle_label="hearing-pack",
        dry_run=False,
        confirm=True,
    )
    assert exported["status"] == "exported"
    assert exported["item_count"] == 1
    ver = verify_evidence_bundle(exported["bundle_dir"])
    assert ver["status"] == "verified"
    assert ver["verified_items"] == 1
