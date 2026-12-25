"""Background and on-demand auto-import watcher for immediate Safe Vault capture."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any

from .importers import import_folder_to_vault
from .roshi_ecosystem import publish_agent_board_event
from .vault import SafePhotosVault


class SafeVaultWatcher:
    """Polls registered watch folders (e.g., synced phone DCIM/camera uploads) and vaults new media immediately."""

    def __init__(self, vault: SafePhotosVault) -> None:
        self.vault = vault
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._last_run_summary: dict[str, Any] = {}

    def run_once(self) -> dict[str, Any]:
        folders = [f for f in self.vault.list_watch_folders() if int(f.get("enabled") or 0) == 1]
        imported_total = 0
        wiped_total = 0
        scanned_folders: list[dict[str, Any]] = []

        for wf in folders:
            fpath = Path(str(wf["folder_path"]))
            if not fpath.is_dir():
                scanned_folders.append({"folder_id": wf["folder_id"], "status": "missing_folder", "path": str(fpath)})
                continue
            res = import_folder_to_vault(
                self.vault,
                fpath,
                account_id=str(wf.get("account_id") or "local-device"),
                source_mode="watch_folder",
                recursive=True,
                delete_source_after_verify=bool(wf.get("delete_source_after_verify")),
            )
            self.vault.mark_watch_folder_scanned(str(wf["folder_id"]))
            imported_total += int(res.get("vaulted_new") or 0)
            wiped_total += int(res.get("verified_sources_wiped") or 0)
            scanned_folders.append(
                {
                    "folder_id": wf["folder_id"],
                    "path": str(fpath),
                    "vaulted_new": res.get("vaulted_new", 0),
                    "already_vaulted": res.get("already_vaulted", 0),
                    "verified_sources_wiped": res.get("verified_sources_wiped", 0),
                }
            )

        if imported_total > 0:
            publish_agent_board_event(
                topic="photos.vaulted",
                subject=f"Auto-vaulted {imported_total} new evidence media item(s)",
                body=f"Safe Vault captured {imported_total} new item(s) across {len(scanned_folders)} watched folder(s).",
            )

        summary = {
            "status": "ok",
            "folders_checked": len(folders),
            "vaulted_new": imported_total,
            "verified_sources_wiped": wiped_total,
            "folders": scanned_folders,
        }
        with self._lock:
            self._last_run_summary = summary
        return summary

    def start(self, *, interval_seconds: float = 15.0) -> dict[str, Any]:
        with self._lock:
            if self._thread and self._thread.is_alive():
                return {"status": "already_running", "interval_seconds": interval_seconds}
            self._stop_event.clear()
            interval = max(2.0, float(interval_seconds))

            def _loop() -> None:
                while not self._stop_event.is_set():
                    try:
                        self.run_once()
                    except Exception:
                        pass
                    self._stop_event.wait(interval)

            self._thread = threading.Thread(target=_loop, daemon=True, name="roshi-photos-watcher")
            self._thread.start()
            return {"status": "started", "interval_seconds": interval}

    def stop(self) -> dict[str, Any]:
        with self._lock:
            self._stop_event.set()
            th = self._thread
            self._thread = None
        if th and th.is_alive():
            th.join(timeout=2.0)
        return {"status": "stopped"}

    def status(self) -> dict[str, Any]:
        running = bool(self._thread and self._thread.is_alive())
        return {
            "running": running,
            "watch_folders": self.vault.list_watch_folders(),
            "last_run": self._last_run_summary,
        }
