"""Isolated tests for AES-256-GCM encryption, chained custody ledger, wipe survival, and CLI-locked privacy."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from photos_mcp.policy import PolicyLockedError, load_policy, save_policy
from photos_mcp.vault import SafePhotosVault


def _make_vault(tmp_path: Path) -> SafePhotosVault:
    return SafePhotosVault(vault_dir=tmp_path / "vault", state_dir=tmp_path / "state")


def test_encrypted_vault_blob_is_not_plaintext_and_verifies(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    secret_payload = b"SENSITIVE_EVIDENCE_PHOTO_BYTES_1234567890"
    res = vault.ingest_media_bytes(
        secret_payload,
        filename="evidence_01.jpg",
        account_id="acct-1",
        source_mode="watch_folder",
        caption="Front hallway photo",
        albums=["Safety"],
    )
    assert res["status"] == "vaulted"
    assert res["encrypted"] is True

    blob_path = vault.vault_dir / res["vault_rel_path"]
    disk_bytes = blob_path.read_bytes()
    assert secret_payload not in disk_bytes
    assert disk_bytes.startswith(b"RGPV1")

    assert vault.read_decrypted_bytes(res["media_id"]) == secret_payload
    verify = vault.verify_integrity()
    assert verify["status"] == "verified"
    assert verify["verified_items"] == 1
    assert verify["custody_events_checked"] == 1


def test_survives_phone_safety_wipe_and_abuser_remote_deletion(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    p1 = vault.ingest_media_bytes(
        b"IMG_ONE_BYTES",
        filename="img1.jpg",
        account_id="user@example.test",
        source_mode="oauth",
        provider_item_id="gp-id-1",
    )
    p2 = vault.ingest_media_bytes(
        b"IMG_TWO_BYTES",
        filename="img2.mp4",
        account_id="user@example.test",
        source_mode="oauth",
        provider_item_id="gp-id-2",
    )

    # User safely wipes p1 from phone
    wiped = vault.mark_safety_wiped(p1["media_id"], note="Deleted from phone camera roll for safety")
    assert wiped["remote_status"] == "safety_wiped_on_device"
    assert vault.read_decrypted_bytes(p1["media_id"]) == b"IMG_ONE_BYTES"

    # Subsequent remote sync only returns gp-id-1 (not gp-id-2 -> deleted remotely!)
    rec = vault.reconcile_remote_presence(account_id="user@example.test", seen_provider_ids={"gp-id-1"})
    assert rec["newly_deleted_remotely_count"] == 1
    assert rec["vault_deleted_count"] == 0
    item2 = vault.get_item(p2["media_id"])
    assert item2 is not None
    assert item2["remote_status"] == "deleted_remotely"
    assert vault.read_decrypted_bytes(p2["media_id"]) == b"IMG_TWO_BYTES"

    stats = vault.get_stats()
    assert stats["preserved_after_remote_deletion"] == 1
    assert stats["preserved_after_device_safety_wipe"] == 1


def test_custody_chain_detects_tampering(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    vault.ingest_media_bytes(b"FRAME_1", filename="f1.png")
    vault.ingest_media_bytes(b"FRAME_2", filename="f2.png")
    assert vault.verify_integrity()["status"] == "verified"

    with sqlite3.connect(vault.db_path) as con:
        con.execute("UPDATE custody_events SET detail_json = '{\"tampered\":true}' WHERE seq = 1")
    res = vault.verify_integrity()
    assert res["status"] == "integrity_warning"
    assert len(res["custody_chain_errors"]) >= 1


def test_privacy_policy_lock_and_non_destructive_invariant(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    # MCP cannot turn off non-destructive retention
    pol = save_policy({"strict_non_destructive_vault": False, "ignore_albums": ["Private Medical"]}, state_dir=state_dir, from_cli=False)
    assert pol["strict_non_destructive_vault"] is True

    # Lock via CLI
    locked = save_policy({"locked": True}, state_dir=state_dir, from_cli=True)
    assert locked["locked"] is True

    with pytest.raises(PolicyLockedError):
        save_policy({"locked": False}, state_dir=state_dir, from_cli=False)
    with pytest.raises(PolicyLockedError):
        save_policy({"ignore_albums": []}, state_dir=state_dir, from_cli=False)

    # CLI can unlock
    unlocked = save_policy({"locked": False}, state_dir=state_dir, from_cli=True)
    assert unlocked["locked"] is False
    assert load_policy(state_dir)["strict_non_destructive_vault"] is True
