"""Crash-safe SQLite FTS5 + SHA-256 Safe Vault preserving media across device wipes and remote deletions."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import mimetypes
import shutil
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any

from .config import ensure_private_dir, get_default_config_dir, get_default_vault_dir
from .crypto import SafeVaultCrypto, VaultCryptoError
from .policy import is_item_ignored, load_policy, redact_preview_text


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class SafePhotosVault:
    """Encrypted SQLite FTS5 + SHA-256 chain-of-custody Safe Vault for photos and videos."""

    def __init__(
        self,
        *,
        vault_dir: Path | None = None,
        state_dir: Path | None = None,
    ) -> None:
        self.vault_dir = ensure_private_dir(Path(vault_dir or get_default_vault_dir()))
        self.state_dir = ensure_private_dir(Path(state_dir or get_default_config_dir()))
        self.media_dir = ensure_private_dir(self.vault_dir / "media")
        self.db_path = self.vault_dir / "safe_vault.db"
        self.crypto = SafeVaultCrypto(self.state_dir)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), timeout=30.0)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA foreign_keys=ON")
        return con

    def _init_db(self) -> None:
        with self._lock, self._connect() as con:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS accounts (
                    account_id TEXT PRIMARY KEY,
                    email TEXT NOT NULL DEFAULT '',
                    source_mode TEXT NOT NULL DEFAULT 'oauth',
                    profile_directory TEXT NOT NULL DEFAULT '',
                    last_synced_at TEXT NOT NULL DEFAULT '',
                    metadata_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS media_items (
                    media_id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL,
                    provider_item_id TEXT NOT NULL DEFAULT '',
                    source_mode TEXT NOT NULL,
                    source_path TEXT NOT NULL DEFAULT '',
                    filename TEXT NOT NULL,
                    mime_type TEXT NOT NULL DEFAULT 'application/octet-stream',
                    media_kind TEXT NOT NULL DEFAULT 'photo',
                    byte_size INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL DEFAULT '',
                    imported_at TEXT NOT NULL,
                    modified_at TEXT NOT NULL DEFAULT '',
                    camera_make TEXT NOT NULL DEFAULT '',
                    camera_model TEXT NOT NULL DEFAULT '',
                    width INTEGER NOT NULL DEFAULT 0,
                    height INTEGER NOT NULL DEFAULT 0,
                    duration_seconds REAL NOT NULL DEFAULT 0.0,
                    gps_lat REAL,
                    gps_lng REAL,
                    location_label TEXT NOT NULL DEFAULT '',
                    caption TEXT NOT NULL DEFAULT '',
                    albums_json TEXT NOT NULL DEFAULT '[]',
                    people_json TEXT NOT NULL DEFAULT '[]',
                    exif_json TEXT NOT NULL DEFAULT '{}',
                    sha256_original TEXT NOT NULL,
                    sha256_metadata TEXT NOT NULL,
                    sha256_vault_blob TEXT NOT NULL DEFAULT '',
                    encrypted INTEGER NOT NULL DEFAULT 1,
                    vault_rel_path TEXT NOT NULL,
                    remote_status TEXT NOT NULL DEFAULT 'present',
                    last_seen_remote_at TEXT NOT NULL DEFAULT '',
                    deleted_remotely_at TEXT NOT NULL DEFAULT '',
                    safety_wiped_marked_at TEXT NOT NULL DEFAULT '',
                    preservation_note TEXT NOT NULL DEFAULT '',
                    edit_history_json TEXT NOT NULL DEFAULT '[]'
                );

                CREATE INDEX IF NOT EXISTS idx_media_sha256 ON media_items(sha256_original);
                CREATE INDEX IF NOT EXISTS idx_media_account_remote ON media_items(account_id, remote_status);
                CREATE INDEX IF NOT EXISTS idx_media_created ON media_items(created_at DESC);

                CREATE VIRTUAL TABLE IF NOT EXISTS media_fts USING fts5(
                    media_id UNINDEXED,
                    filename,
                    caption,
                    albums,
                    people,
                    camera,
                    location_label,
                    preservation_note
                );

                CREATE TABLE IF NOT EXISTS custody_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    media_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    detail_json TEXT NOT NULL DEFAULT '{}',
                    prev_event_sha256 TEXT NOT NULL DEFAULT '',
                    event_sha256 TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_custody_media ON custody_events(media_id, seq);

                CREATE TABLE IF NOT EXISTS watch_folders (
                    folder_id TEXT PRIMARY KEY,
                    folder_path TEXT NOT NULL UNIQUE,
                    account_id TEXT NOT NULL DEFAULT 'local-device',
                    label TEXT NOT NULL DEFAULT '',
                    delete_source_after_verify INTEGER NOT NULL DEFAULT 0,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    last_scanned_at TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                """
            )

    def _append_custody_event_locked(
        self,
        con: sqlite3.Connection,
        *,
        media_id: str,
        event_type: str,
        actor: str,
        detail: dict[str, Any],
        created_at: str | None = None,
    ) -> dict[str, Any]:
        ts = created_at or _utc_now()
        event_id = f"cev-{uuid.uuid4().hex[:16]}"
        row = con.execute("SELECT event_sha256 FROM custody_events ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = str(row["event_sha256"]) if row else ("0" * 64)
        payload = {
            "event_id": event_id,
            "media_id": media_id,
            "event_type": event_type,
            "actor": actor,
            "detail": detail,
            "prev_event_sha256": prev_hash,
            "created_at": ts,
        }
        event_sha256 = _sha256_bytes(_canonical_json(payload).encode("utf-8"))
        con.execute(
            """
            INSERT INTO custody_events (event_id, media_id, event_type, actor, detail_json, prev_event_sha256, event_sha256, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (event_id, media_id, event_type, actor, _canonical_json(detail), prev_hash, event_sha256, ts),
        )
        return {**payload, "event_sha256": event_sha256}

    def upsert_account(
        self,
        *,
        account_id: str,
        email: str = "",
        source_mode: str = "oauth",
        profile_directory: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        with self._lock, self._connect() as con:
            con.execute(
                """
                INSERT INTO accounts (account_id, email, source_mode, profile_directory, last_synced_at, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(account_id) DO UPDATE SET
                    email = CASE WHEN excluded.email != '' THEN excluded.email ELSE accounts.email END,
                    source_mode = excluded.source_mode,
                    profile_directory = CASE WHEN excluded.profile_directory != '' THEN excluded.profile_directory ELSE accounts.profile_directory END,
                    metadata_json = excluded.metadata_json
                """,
                (account_id, email, source_mode, profile_directory, now, _canonical_json(metadata or {})),
            )
            row = con.execute("SELECT * FROM accounts WHERE account_id = ?", (account_id,)).fetchone()
            return dict(row) if row else {"account_id": account_id}

    def list_accounts(self) -> list[dict[str, Any]]:
        with self._connect() as con:
            rows = con.execute("SELECT * FROM accounts ORDER BY account_id").fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                try:
                    d["metadata"] = json.loads(d.pop("metadata_json") or "{}")
                except Exception:
                    d["metadata"] = {}
                out.append(d)
            return out

    def _upsert_fts_locked(
        self,
        con: sqlite3.Connection,
        *,
        media_id: str,
        filename: str,
        caption: str,
        albums: list[str],
        people: list[str],
        camera: str,
        location_label: str,
        preservation_note: str,
    ) -> None:
        con.execute("DELETE FROM media_fts WHERE media_id = ?", (media_id,))
        con.execute(
            """
            INSERT INTO media_fts (media_id, filename, caption, albums, people, camera, location_label, preservation_note)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                media_id,
                filename,
                caption,
                " ".join(albums),
                " ".join(people),
                camera,
                location_label,
                preservation_note,
            ),
        )

    def ingest_media_bytes(
        self,
        raw_bytes: bytes,
        *,
        filename: str,
        account_id: str = "local-device",
        source_mode: str = "watch_folder",
        provider_item_id: str = "",
        source_path: str = "",
        mime_type: str = "",
        media_kind: str = "",
        created_at: str = "",
        modified_at: str = "",
        camera_make: str = "",
        camera_model: str = "",
        width: int = 0,
        height: int = 0,
        duration_seconds: float = 0.0,
        gps_lat: float | None = None,
        gps_lng: float | None = None,
        location_label: str = "",
        caption: str = "",
        albums: list[str] | None = None,
        people: list[str] | None = None,
        exif: dict[str, Any] | None = None,
        preservation_note: str = "",
        encrypt_at_rest: bool | None = None,
    ) -> dict[str, Any]:
        """Store original bytes into the Safe Vault with deduplication and SHA-256 chain of custody."""
        policy = load_policy(self.state_dir)
        alb_list = [str(a) for a in (albums or []) if str(a).strip()]
        ppl_list = [str(p) for p in (people or []) if str(p).strip()]
        if is_item_ignored(account=account_id, albums=alb_list, text=f"{filename} {caption}", policy=policy):
            return {"status": "ignored_by_policy", "filename": filename, "account_id": account_id}

        sha_orig = _sha256_bytes(raw_bytes)
        safe_name = Path(filename or "evidence.bin").name
        guessed_mime = mime_type or mimetypes.guess_type(safe_name)[0] or "application/octet-stream"
        kind = media_kind or ("video" if guessed_mime.startswith("video/") else "photo")
        now = _utc_now()
        created_ts = created_at or modified_at or now
        use_enc = bool(policy.get("encrypt_vault_media_at_rest", True)) if encrypt_at_rest is None else bool(encrypt_at_rest)

        meta_canonical = {
            "filename": safe_name,
            "account_id": account_id,
            "provider_item_id": provider_item_id,
            "mime_type": guessed_mime,
            "media_kind": kind,
            "created_at": created_ts,
            "camera_make": camera_make,
            "camera_model": camera_model,
            "width": width,
            "height": height,
            "duration_seconds": duration_seconds,
            "gps_lat": gps_lat,
            "gps_lng": gps_lng,
            "sha256_original": sha_orig,
        }
        sha_meta = _sha256_bytes(_canonical_json(meta_canonical).encode("utf-8"))

        with self._lock, self._connect() as con:
            self.upsert_account_locked(con, account_id=account_id, source_mode=source_mode)
            existing = con.execute(
                "SELECT * FROM media_items WHERE sha256_original = ? AND account_id = ?",
                (sha_orig, account_id),
            ).fetchone()
            if existing:
                media_id = str(existing["media_id"])
                if provider_item_id and not existing["provider_item_id"]:
                    con.execute(
                        "UPDATE media_items SET provider_item_id = ?, last_seen_remote_at = ? WHERE media_id = ?",
                        (provider_item_id, now, media_id),
                    )
                else:
                    con.execute(
                        "UPDATE media_items SET last_seen_remote_at = ?, remote_status = CASE WHEN remote_status = 'missing_from_remote' THEN 'present' ELSE remote_status END WHERE media_id = ?",
                        (now, media_id),
                    )
                return {
                    "status": "already_vaulted",
                    "media_id": media_id,
                    "sha256_original": sha_orig,
                    "vault_rel_path": existing["vault_rel_path"],
                    "encrypted": bool(existing["encrypted"]),
                }

            media_id = f"gpv-{sha_orig[:16]}"
            if con.execute("SELECT 1 FROM media_items WHERE media_id = ?", (media_id,)).fetchone():
                media_id = f"gpv-{sha_orig[:16]}-{uuid.uuid4().hex[:6]}"

            shard_dir = ensure_private_dir(self.media_dir / sha_orig[:2] / sha_orig[2:4])
            ext = Path(safe_name).suffix.lower() or ".bin"
            target_name = f"{media_id}_{sha_orig[:12]}{ext}" + (".enc" if use_enc else "")
            target_path = shard_dir / target_name
            rel_path = target_path.relative_to(self.vault_dir).as_posix()

            if use_enc:
                aad = f"{media_id}|{sha_orig}"
                stored_bytes = self.crypto.encrypt_media_bytes(raw_bytes, aad_context=aad)
            else:
                stored_bytes = raw_bytes

            tmp_path = target_path.with_suffix(target_path.suffix + ".tmp")
            tmp_path.write_bytes(stored_bytes)
            tmp_path.replace(target_path)
            sha_blob = _sha256_bytes(stored_bytes)

            con.execute(
                """
                INSERT INTO media_items (
                    media_id, account_id, provider_item_id, source_mode, source_path, filename,
                    mime_type, media_kind, byte_size, created_at, imported_at, modified_at,
                    camera_make, camera_model, width, height, duration_seconds, gps_lat, gps_lng,
                    location_label, caption, albums_json, people_json, exif_json,
                    sha256_original, sha256_metadata, sha256_vault_blob, encrypted, vault_rel_path,
                    remote_status, last_seen_remote_at, preservation_note, edit_history_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'present', ?, ?, '[]')
                """,
                (
                    media_id,
                    account_id,
                    provider_item_id,
                    source_mode,
                    source_path,
                    safe_name,
                    guessed_mime,
                    kind,
                    len(raw_bytes),
                    created_ts,
                    now,
                    modified_at or created_ts,
                    camera_make,
                    camera_model,
                    int(width or 0),
                    int(height or 0),
                    float(duration_seconds or 0.0),
                    gps_lat,
                    gps_lng,
                    location_label,
                    caption,
                    json.dumps(alb_list, ensure_ascii=False),
                    json.dumps(ppl_list, ensure_ascii=False),
                    _canonical_json(exif or {}),
                    sha_orig,
                    sha_meta,
                    sha_blob,
                    1 if use_enc else 0,
                    rel_path,
                    now if provider_item_id or source_mode in ("oauth", "oauth_picker", "twin_bridge_web") else "",
                    preservation_note,
                ),
            )
            self._upsert_fts_locked(
                con,
                media_id=media_id,
                filename=safe_name,
                caption=caption,
                albums=alb_list,
                people=ppl_list,
                camera=f"{camera_make} {camera_model}".strip(),
                location_label=location_label,
                preservation_note=preservation_note,
            )
            event = self._append_custody_event_locked(
                con,
                media_id=media_id,
                event_type="vaulted_encrypted" if use_enc else "vaulted_plaintext",
                actor=source_mode,
                detail={
                    "filename": safe_name,
                    "byte_size": len(raw_bytes),
                    "sha256_original": sha_orig,
                    "sha256_vault_blob": sha_blob,
                    "sha256_metadata": sha_meta,
                },
                created_at=now,
            )
            return {
                "status": "vaulted",
                "media_id": media_id,
                "filename": safe_name,
                "media_kind": kind,
                "byte_size": len(raw_bytes),
                "encrypted": use_enc,
                "sha256_original": sha_orig,
                "sha256_vault_blob": sha_blob,
                "vault_rel_path": rel_path,
                "custody_event_sha256": event["event_sha256"],
            }

    @staticmethod
    def upsert_account_locked(con: sqlite3.Connection, *, account_id: str, source_mode: str) -> None:
        con.execute(
            """
            INSERT INTO accounts (account_id, source_mode, last_synced_at)
            VALUES (?, ?, ?)
            ON CONFLICT(account_id) DO NOTHING
            """,
            (account_id, source_mode, _utc_now()),
        )

    def _row_to_item(self, row: sqlite3.Row, *, policy: dict[str, Any] | None = None) -> dict[str, Any]:
        pol = policy or load_policy(self.state_dir)
        d = dict(row)
        for jkey, outkey in (("albums_json", "albums"), ("people_json", "people"), ("exif_json", "exif"), ("edit_history_json", "edit_history")):
            try:
                d[outkey] = json.loads(d.pop(jkey) or ("{}" if outkey == "exif" else "[]"))
            except Exception:
                d[outkey] = {} if outkey == "exif" else []
        d["encrypted"] = bool(d.get("encrypted"))
        d["caption"] = redact_preview_text(str(d.get("caption") or ""), policy=pol)
        if pol.get("redact_gps_in_ai_previews"):
            d["gps_lat"] = None
            d["gps_lng"] = None
            if d.get("location_label"):
                d["location_label"] = "[GPS REDACTED]"
        return d

    def get_item(self, media_id: str) -> dict[str, Any] | None:
        with self._connect() as con:
            row = con.execute("SELECT * FROM media_items WHERE media_id = ?", (media_id,)).fetchone()
            return self._row_to_item(row) if row else None

    def read_decrypted_bytes(self, media_id: str) -> bytes:
        with self._connect() as con:
            row = con.execute("SELECT * FROM media_items WHERE media_id = ?", (media_id,)).fetchone()
        if not row:
            raise FileNotFoundError(f"Unknown Safe Vault item: {media_id}")
        blob_path = (self.vault_dir / str(row["vault_rel_path"])).resolve()
        if not blob_path.is_file():
            raise FileNotFoundError(f"Vault blob missing from disk: {blob_path}")
        blob = blob_path.read_bytes()
        if bool(row["encrypted"]):
            aad = f"{row['media_id']}|{row['sha256_original']}"
            raw = self.crypto.decrypt_media_bytes(blob, aad_context=aad)
        else:
            raw = blob
        if _sha256_bytes(raw) != str(row["sha256_original"]):
            raise VaultCryptoError(f"SHA-256 verification failed on vault payload for {media_id}")
        return raw

    def mark_safety_wiped(self, media_id: str, *, note: str = "User confirmed safe wipe on source phone") -> dict[str, Any]:
        """Record that media was wiped on the origin device for safety while keeping vault intact."""
        now = _utc_now()
        with self._lock, self._connect() as con:
            row = con.execute("SELECT * FROM media_items WHERE media_id = ?", (media_id,)).fetchone()
            if not row:
                raise KeyError(f"Unknown media_id: {media_id}")
            history = json.loads(row["edit_history_json"] or "[]")
            history.append({"at": now, "field": "remote_status", "from": row["remote_status"], "to": "safety_wiped_on_device", "note": note})
            merged_note = note if not row["preservation_note"] else f"{row['preservation_note']} | {note}"
            con.execute(
                """
                UPDATE media_items
                SET remote_status = 'safety_wiped_on_device',
                    safety_wiped_marked_at = ?,
                    preservation_note = ?,
                    edit_history_json = ?
                WHERE media_id = ?
                """,
                (now, merged_note, json.dumps(history), media_id),
            )
            self._append_custody_event_locked(
                con,
                media_id=media_id,
                event_type="device_safety_wipe_recorded",
                actor="user",
                detail={"note": note, "vault_preserved": True},
                created_at=now,
            )
            updated = con.execute("SELECT * FROM media_items WHERE media_id = ?", (media_id,)).fetchone()
            return self._row_to_item(updated)

    def reconcile_remote_presence(
        self,
        *,
        account_id: str,
        seen_provider_ids: set[str],
    ) -> dict[str, Any]:
        """Detect remote deletions (possible abuser deletion) NON-DESTRUCTIVELY without removing vault media."""
        now = _utc_now()
        newly_deleted: list[dict[str, Any]] = []
        with self._lock, self._connect() as con:
            rows = con.execute(
                """
                SELECT * FROM media_items
                WHERE account_id = ? AND provider_item_id != ''
                """,
                (account_id,),
            ).fetchall()
            for r in rows:
                pid = str(r["provider_item_id"])
                mid = str(r["media_id"])
                if pid in seen_provider_ids:
                    con.execute(
                        "UPDATE media_items SET last_seen_remote_at = ? WHERE media_id = ?",
                        (now, mid),
                    )
                    continue
                if r["remote_status"] == "present":
                    history = json.loads(r["edit_history_json"] or "[]")
                    history.append(
                        {
                            "at": now,
                            "field": "remote_status",
                            "from": "present",
                            "to": "deleted_remotely",
                            "note": "No longer returned by remote Google Photos account; Safe Vault copy retained.",
                        }
                    )
                    con.execute(
                        """
                        UPDATE media_items
                        SET remote_status = 'deleted_remotely',
                            deleted_remotely_at = ?,
                            edit_history_json = ?
                        WHERE media_id = ?
                        """,
                        (now, json.dumps(history), mid),
                    )
                    self._append_custody_event_locked(
                        con,
                        media_id=mid,
                        event_type="abuser_or_remote_deletion_detected",
                        actor="reconciler",
                        detail={"provider_item_id": pid, "vault_preserved": True},
                        created_at=now,
                    )
                    newly_deleted.append({"media_id": mid, "filename": r["filename"], "provider_item_id": pid, "deleted_remotely_at": now})
        return {
            "account_id": account_id,
            "checked_remote_items": len(rows),
            "newly_deleted_remotely_count": len(newly_deleted),
            "newly_deleted_remotely": newly_deleted,
            "vault_deleted_count": 0,
        }

    def list_items(
        self,
        *,
        account_id: str | None = None,
        remote_status: str | None = None,
        media_kind: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        pol = load_policy(self.state_dir)
        sql = "SELECT * FROM media_items WHERE 1=1"
        params: list[Any] = []
        if account_id:
            sql += " AND account_id = ?"
            params.append(account_id)
        if remote_status:
            sql += " AND remote_status = ?"
            params.append(remote_status)
        if media_kind:
            sql += " AND media_kind = ?"
            params.append(media_kind)
        sql += " ORDER BY created_at DESC, imported_at DESC LIMIT ?"
        params.append(max(1, min(int(limit or 50), 500)))
        with self._connect() as con:
            rows = con.execute(sql, params).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = self._row_to_item(r, policy=pol)
            if not is_item_ignored(account=item["account_id"], albums=item["albums"], text=f"{item['filename']} {item['caption']}", policy=pol):
                out.append(item)
        return out

    def search_items(self, query: str, *, limit: int = 50) -> list[dict[str, Any]]:
        pol = load_policy(self.state_dir)
        clean = (query or "").strip()
        if not clean:
            return self.list_items(limit=limit)
        safe_q = '"' + clean.replace('"', '""') + '"'
        with self._connect() as con:
            rows = con.execute(
                """
                SELECT m.* FROM media_items m
                JOIN media_fts f ON m.media_id = f.media_id
                WHERE media_fts MATCH ?
                ORDER BY m.created_at DESC
                LIMIT ?
                """,
                (safe_q, max(1, min(int(limit or 50), 500))),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = self._row_to_item(r, policy=pol)
            if not is_item_ignored(account=item["account_id"], albums=item["albums"], text=f"{item['filename']} {item['caption']}", policy=pol):
                out.append(item)
        return out

    def get_custody_chain(self, media_id: str | None = None, *, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as con:
            if media_id:
                rows = con.execute(
                    "SELECT * FROM custody_events WHERE media_id = ? ORDER BY seq ASC LIMIT ?",
                    (media_id, max(1, min(int(limit), 1000))),
                ).fetchall()
            else:
                rows = con.execute(
                    "SELECT * FROM custody_events ORDER BY seq ASC LIMIT ?",
                    (max(1, min(int(limit), 1000)),),
                ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            try:
                d["detail"] = json.loads(d.pop("detail_json") or "{}")
            except Exception:
                d["detail"] = {}
            out.append(d)
        return out

    def verify_integrity(self) -> dict[str, Any]:
        """Re-verify every encrypted/plain vault media file and the chained custody_events ledger."""
        verified = 0
        corrupted: list[dict[str, Any]] = []
        missing: list[dict[str, Any]] = []
        with self._connect() as con:
            items = con.execute("SELECT * FROM media_items ORDER BY imported_at ASC").fetchall()
            events = con.execute("SELECT * FROM custody_events ORDER BY seq ASC").fetchall()

        for row in items:
            mid = str(row["media_id"])
            p = (self.vault_dir / str(row["vault_rel_path"])).resolve()
            if not p.is_file():
                missing.append({"media_id": mid, "path": str(p)})
                continue
            try:
                raw = self.read_decrypted_bytes(mid)
                if _sha256_bytes(raw) != str(row["sha256_original"]):
                    corrupted.append({"media_id": mid, "reason": "sha256_original_mismatch"})
                    continue
                verified += 1
            except Exception as exc:
                corrupted.append({"media_id": mid, "reason": str(exc)})

        chain_broken: list[dict[str, Any]] = []
        expected_prev = "0" * 64
        for ev in events:
            if str(ev["prev_event_sha256"]) != expected_prev:
                chain_broken.append({"seq": ev["seq"], "event_id": ev["event_id"], "reason": "prev_hash_mismatch"})
            payload = {
                "event_id": ev["event_id"],
                "media_id": ev["media_id"],
                "event_type": ev["event_type"],
                "actor": ev["actor"],
                "detail": json.loads(ev["detail_json"] or "{}"),
                "prev_event_sha256": ev["prev_event_sha256"],
                "created_at": ev["created_at"],
            }
            recomputed = _sha256_bytes(_canonical_json(payload).encode("utf-8"))
            if not hmac.compare_digest(recomputed, str(ev["event_sha256"])):
                chain_broken.append({"seq": ev["seq"], "event_id": ev["event_id"], "reason": "event_hash_mismatch"})
            expected_prev = str(ev["event_sha256"])

        all_ok = not corrupted and not missing and not chain_broken
        return {
            "status": "verified" if all_ok else "integrity_warning",
            "total_items": len(items),
            "verified_items": verified,
            "missing_items": missing,
            "corrupted_items": corrupted,
            "custody_events_checked": len(events),
            "custody_chain_errors": chain_broken,
        }

    def get_stats(self) -> dict[str, Any]:
        with self._connect() as con:
            total = con.execute("SELECT COUNT(*) FROM media_items").fetchone()[0]
            photos = con.execute("SELECT COUNT(*) FROM media_items WHERE media_kind = 'photo'").fetchone()[0]
            videos = con.execute("SELECT COUNT(*) FROM media_items WHERE media_kind = 'video'").fetchone()[0]
            encrypted = con.execute("SELECT COUNT(*) FROM media_items WHERE encrypted = 1").fetchone()[0]
            deleted_remote = con.execute("SELECT COUNT(*) FROM media_items WHERE remote_status = 'deleted_remotely'").fetchone()[0]
            safety_wiped = con.execute("SELECT COUNT(*) FROM media_items WHERE remote_status = 'safety_wiped_on_device'").fetchone()[0]
            total_bytes = con.execute("SELECT COALESCE(SUM(byte_size), 0) FROM media_items").fetchone()[0]
            custody_events = con.execute("SELECT COUNT(*) FROM custody_events").fetchone()[0]
            folders = con.execute("SELECT COUNT(*) FROM watch_folders WHERE enabled = 1").fetchone()[0]
        return {
            "total_items": int(total),
            "photos": int(photos),
            "videos": int(videos),
            "encrypted_items": int(encrypted),
            "preserved_after_remote_deletion": int(deleted_remote),
            "preserved_after_device_safety_wipe": int(safety_wiped),
            "total_original_bytes": int(total_bytes),
            "custody_events": int(custody_events),
            "active_watch_folders": int(folders),
            "vault_dir": str(self.vault_dir),
            "crypto": self.crypto.get_crypto_status(),
        }

    def add_watch_folder(
        self,
        folder_path: str | Path,
        *,
        account_id: str = "local-device",
        label: str = "",
        delete_source_after_verify: bool = False,
    ) -> dict[str, Any]:
        resolved = Path(folder_path).expanduser().resolve()
        folder_id = f"wf-{_sha256_bytes(str(resolved).encode('utf-8'))[:12]}"
        now = _utc_now()
        with self._lock, self._connect() as con:
            con.execute(
                """
                INSERT INTO watch_folders (folder_id, folder_path, account_id, label, delete_source_after_verify, enabled, created_at)
                VALUES (?, ?, ?, ?, ?, 1, ?)
                ON CONFLICT(folder_path) DO UPDATE SET
                    account_id = excluded.account_id,
                    label = CASE WHEN excluded.label != '' THEN excluded.label ELSE watch_folders.label END,
                    delete_source_after_verify = excluded.delete_source_after_verify,
                    enabled = 1
                """,
                (folder_id, str(resolved), account_id, label or resolved.name, 1 if delete_source_after_verify else 0, now),
            )
            row = con.execute("SELECT * FROM watch_folders WHERE folder_path = ?", (str(resolved),)).fetchone()
            return dict(row) if row else {"folder_id": folder_id, "folder_path": str(resolved)}

    def list_watch_folders(self) -> list[dict[str, Any]]:
        with self._connect() as con:
            return [dict(r) for r in con.execute("SELECT * FROM watch_folders ORDER BY created_at DESC").fetchall()]

    def toggle_watch_folder(self, folder_id: str, *, enabled: bool) -> dict[str, Any]:
        with self._lock, self._connect() as con:
            con.execute("UPDATE watch_folders SET enabled = ? WHERE folder_id = ?", (1 if enabled else 0, folder_id))
            row = con.execute("SELECT * FROM watch_folders WHERE folder_id = ?", (folder_id,)).fetchone()
            if not row:
                raise KeyError(f"Unknown watch_folder: {folder_id}")
            return dict(row)

    def mark_watch_folder_scanned(self, folder_id: str) -> None:
        with self._lock, self._connect() as con:
            con.execute("UPDATE watch_folders SET last_scanned_at = ? WHERE folder_id = ?", (_utc_now(), folder_id))

    def purge_local_item(self, media_id: str, *, dry_run: bool = True, confirm: bool = False) -> dict[str, Any]:
        """Dry-run-first explicit removal ONLY if human owner explicitly asks and confirms."""
        row = self.get_item(media_id)
        if not row:
            raise KeyError(f"Unknown media_id: {media_id}")
        if dry_run or not confirm:
            return {
                "status": "dry_run_preview",
                "media_id": media_id,
                "filename": row["filename"],
                "sha256_original": row["sha256_original"],
                "message": "Preview only: pass dry_run=False and confirm=True to permanently remove this vault entry.",
            }
        blob_path = (self.vault_dir / str(row["vault_rel_path"])).resolve()
        if blob_path.is_file():
            blob_path.unlink()
        with self._lock, self._connect() as con:
            con.execute("DELETE FROM media_fts WHERE media_id = ?", (media_id,))
            con.execute("DELETE FROM media_items WHERE media_id = ?", (media_id,))
            self._append_custody_event_locked(
                con,
                media_id=media_id,
                event_type="user_confirmed_local_purge",
                actor="user",
                detail={"sha256_original": row["sha256_original"], "filename": row["filename"]},
            )
        return {"status": "purged", "media_id": media_id, "filename": row["filename"]}
