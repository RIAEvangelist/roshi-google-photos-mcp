"""Google Photos OAuth/Picker API & TWiN's Bridge Web Session connectors with non-destructive sync."""

from __future__ import annotations

import datetime as dt
import json
import secrets
import threading
import time
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import httpx

from .browser_profiles import discover_browser_profiles, resolve_profile_for_account
from .config import (
    DEFAULT_OAUTH_SCOPES,
    GOOGLE_AUTH_URL,
    GOOGLE_PHOTOS_API_BASE,
    GOOGLE_PHOTOS_WEB_URL,
    GOOGLE_PICKER_API_BASE,
    GOOGLE_TOKEN_URL,
    ensure_private_dir,
    tighten_file_permissions,
)
from .roshi_ecosystem import publish_agent_board_event, speak_alert
from .twin_bridge_client import TwinBridgeInstalledButUnavailableError, TwinBridgeUnavailableError, ensure_twin_bridge_session
from .vault import SafePhotosVault


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class GooglePhotosConnector:
    """Connects Google Photos accounts via Official OAuth2/Picker or TWiN's Bridge MV3 live Chrome."""

    def __init__(self, vault: SafePhotosVault) -> None:
        self.vault = vault
        self.tokens_dir = ensure_private_dir(self.vault.state_dir / "tokens")

    def _token_path(self, account_id: str) -> Path:
        safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in account_id)
        return self.tokens_dir / f"{safe}.enc.json"

    def oauth_client_path(self) -> Path:
        return self.vault.state_dir / "oauth_client.json"

    def load_oauth_client(self) -> dict[str, str]:
        p = self.oauth_client_path()
        if not p.is_file():
            return {}
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            block = raw.get("installed") or raw.get("web") or raw
            return {
                "client_id": str(block.get("client_id") or "").strip(),
                "client_secret": str(block.get("client_secret") or "").strip(),
            }
        except Exception:
            return {}

    def save_oauth_tokens(self, account_id: str, token_payload: dict[str, Any]) -> None:
        enc = self.vault.crypto.protect_json_secret(token_payload)
        p = self._token_path(account_id)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(enc, indent=2) + "\n", encoding="utf-8")
        tighten_file_permissions(tmp)
        tmp.replace(p)
        tighten_file_permissions(p)

    def load_oauth_tokens(self, account_id: str) -> dict[str, Any]:
        p = self._token_path(account_id)
        if not p.is_file():
            return {}
        try:
            env = json.loads(p.read_text(encoding="utf-8"))
            return self.vault.crypto.unprotect_json_secret(env)
        except Exception:
            return {}

    def connect_oauth_loopback(
        self,
        *,
        account_id: str,
        client_id: str = "",
        client_secret: str = "",
        timeout_seconds: int = 180,
    ) -> dict[str, Any]:
        """Run standard localhost OAuth2 authorization code exchange for Google Photos."""
        saved = self.load_oauth_client()
        cid = client_id.strip() or saved.get("client_id", "")
        csec = client_secret.strip() or saved.get("client_secret", "")
        if not cid:
            return {
                "status": "missing_oauth_client",
                "message": "No Google OAuth client configured. Save Desktop OAuth client JSON at state/oauth_client.json or pass client_id, or use connect_browser_session via TWiN's Bridge.",
            }

        state_tok = secrets.token_urlsafe(16)
        result_box: dict[str, str] = {}
        done_evt = threading.Event()

        class _CallbackHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlparse(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                if (qs.get("state") or [""])[0] == state_tok and qs.get("code"):
                    result_box["code"] = qs["code"][0]
                    html_ok = b"<html><body><h2>Roshi Google Photos MCP Authorized</h2><p>You may close this tab.</p></body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(html_ok)))
                    self.end_headers()
                    self.wfile.write(html_ok)
                    done_evt.set()
                else:
                    self.send_response(400)
                    self.end_headers()

        srv = HTTPServer(("127.0.0.1", 0), _CallbackHandler)
        redirect_uri = f"http://127.0.0.1:{srv.server_port}/callback"
        srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
        srv_thread.start()

        params = {
            "client_id": cid,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": " ".join(DEFAULT_OAUTH_SCOPES),
            "access_type": "offline",
            "prompt": "consent",
            "state": state_tok,
        }
        auth_url = f"{GOOGLE_AUTH_URL}?{urllib.parse.urlencode(params)}"
        webbrowser.open(auth_url)

        got = done_evt.wait(timeout=max(10, int(timeout_seconds)))
        srv.shutdown()
        srv.server_close()
        if not got or not result_box.get("code"):
            return {"status": "auth_timeout", "account_id": account_id, "auth_url": auth_url}

        resp = httpx.post(
            GOOGLE_TOKEN_URL,
            data={
                "code": result_box["code"],
                "client_id": cid,
                "client_secret": csec,
                "redirect_uri": redirect_uri,
                "grant_type": "authorization_code",
            },
            timeout=20.0,
        )
        if resp.status_code != 200:
            return {"status": "token_exchange_failed", "http_status": resp.status_code}
        tok = resp.json()
        tok["obtained_at"] = time.time()
        self.save_oauth_tokens(account_id, tok)
        self.vault.upsert_account(account_id=account_id, email=account_id, source_mode="oauth")
        return {"status": "connected", "account_id": account_id, "source_mode": "oauth"}

    def _refresh_access_token(self, account_id: str) -> str:
        tok = self.load_oauth_tokens(account_id)
        access = str(tok.get("access_token") or "")
        refresh = str(tok.get("refresh_token") or "")
        obtained = float(tok.get("obtained_at") or 0.0)
        expires_in = float(tok.get("expires_in") or 3600.0)
        if access and time.time() < obtained + max(60.0, expires_in - 120.0):
            return access
        if not refresh:
            return access
        client = self.load_oauth_client()
        if not client.get("client_id"):
            return access
        resp = httpx.post(
            GOOGLE_TOKEN_URL,
            data={
                "client_id": client["client_id"],
                "client_secret": client.get("client_secret", ""),
                "refresh_token": refresh,
                "grant_type": "refresh_token",
            },
            timeout=20.0,
        )
        if resp.status_code == 200:
            new_tok = {**tok, **resp.json(), "obtained_at": time.time()}
            self.save_oauth_tokens(account_id, new_tok)
            return str(new_tok.get("access_token") or "")
        return access

    def sync_via_oauth(
        self,
        *,
        account_id: str,
        page_size: int = 50,
        max_items: int = 200,
        reconcile_deletions: bool = True,
        client: httpx.Client | None = None,
    ) -> dict[str, Any]:
        """Pull Google Photos media items & full-resolution binaries into the encrypted Safe Vault."""
        token = self._refresh_access_token(account_id)
        if not token:
            return {
                "status": "needs_login",
                "account_id": account_id,
                "message": "No OAuth token for this account. Authenticate with connect_account or connect_browser_session.",
            }
        headers = {"Authorization": f"Bearer {token}"}
        own_client = client is None
        http = client or httpx.Client(timeout=30.0)
        seen_ids: set[str] = set()
        vaulted = 0
        already = 0
        page_token: str | None = None
        fetched = 0

        try:
            while fetched < max_items:
                params: dict[str, Any] = {"pageSize": min(100, page_size)}
                if page_token:
                    params["pageToken"] = page_token
                resp = http.get(f"{GOOGLE_PHOTOS_API_BASE}/mediaItems", headers=headers, params=params)
                if resp.status_code in (401, 403):
                    return {
                        "status": "auth_or_scope_error",
                        "http_status": resp.status_code,
                        "message": "Google Photos OAuth token unauthorized or picker scope required; use connect_account or import_takeout.",
                    }
                if resp.status_code != 200:
                    return {"status": "sync_error", "http_status": resp.status_code}
                data = resp.json()
                items = data.get("mediaItems") or []
                for item in items:
                    pid = str(item.get("id") or "")
                    if not pid:
                        continue
                    seen_ids.add(pid)
                    fetched += 1
                    base_url = str(item.get("baseUrl") or "")
                    mime = str(item.get("mimeType") or "")
                    is_video = mime.startswith("video/")
                    dl_url = f"{base_url}={'dv' if is_video else 'd'}" if base_url else ""
                    if not dl_url:
                        continue
                    media_resp = http.get(dl_url)
                    if media_resp.status_code != 200:
                        continue
                    meta = item.get("mediaMetadata") or {}
                    photo_meta = meta.get("photo") or {}
                    res = self.vault.ingest_media_bytes(
                        media_resp.content,
                        filename=str(item.get("filename") or f"{pid}.bin"),
                        account_id=account_id,
                        source_mode="oauth",
                        provider_item_id=pid,
                        mime_type=mime,
                        media_kind="video" if is_video else "photo",
                        created_at=str(meta.get("creationTime") or ""),
                        camera_make=str(photo_meta.get("cameraMake") or ""),
                        camera_model=str(photo_meta.get("cameraModel") or ""),
                        width=int(meta.get("width") or 0),
                        height=int(meta.get("height") or 0),
                        caption=str(item.get("description") or ""),
                        exif=meta,
                    )
                    if res.get("status") == "vaulted":
                        vaulted += 1
                    elif res.get("status") == "already_vaulted":
                        already += 1
                    if fetched >= max_items:
                        break
                page_token = data.get("nextPageToken")
                if not page_token:
                    break
        finally:
            if own_client:
                http.close()

        rec = (
            self.vault.reconcile_remote_presence(account_id=account_id, seen_provider_ids=seen_ids)
            if reconcile_deletions and seen_ids
            else {"newly_deleted_remotely_count": 0, "newly_deleted_remotely": [], "vault_deleted_count": 0}
        )
        if rec.get("newly_deleted_remotely_count", 0) > 0:
            publish_agent_board_event(
                topic="photos.abuser_deletion_detected",
                subject=f"Alert: {rec['newly_deleted_remotely_count']} vaulted Google Photos item(s) removed remotely",
                body=f"Account {account_id} no longer returns {rec['newly_deleted_remotely_count']} previously vaulted item(s). All Safe Vault originals & SHA-256 custody proofs remain preserved.",
                priority="high",
            )

        return {
            "status": "ok",
            "account_id": account_id,
            "fetched_remote_items": fetched,
            "vaulted_new": vaulted,
            "already_vaulted": already,
            "reconciliation": rec,
        }

    def connect_browser_session(
        self,
        *,
        account_hint: str = "",
        profile_directory: str = "",
    ) -> dict[str, Any]:
        """Attach to the signed-in Google Photos web profile strictly via TWiN's Bridge MV3 first."""
        prof_dir = profile_directory
        if not prof_dir and account_hint:
            prof = resolve_profile_for_account(account_hint)
            if prof:
                prof_dir = str(prof.get("profile_directory") or "")

        try:
            session = ensure_twin_bridge_session(
                target_url=GOOGLE_PHOTOS_WEB_URL,
                profile_directory=prof_dir or None,
                account_hint=account_hint or None,
                mcp_id="roshi-google-photos-mcp",
                raise_if_installed=True,
            )
            if not session:
                return {
                    "status": "bridge_offline",
                    "account_hint": account_hint,
                    "fallback_options": [
                        "Run `import_takeout` on a Google Takeout export",
                        "Configure `add_watch_folder` for real-time synced phone photo/video capture",
                        "Authorize via Official OAuth2 (`connect_account`)",
                    ],
                }
            acct = account_hint or prof_dir or "chrome-live"
            self.vault.upsert_account(
                account_id=acct,
                email=account_hint,
                source_mode="twin_bridge_web",
                profile_directory=prof_dir,
            )
            return {
                "status": "connected",
                "mode": "twin_bridge_web",
                "account_id": acct,
                "profile_directory": prof_dir,
                "tab_url": session.get("url") or GOOGLE_PHOTOS_WEB_URL,
                "available_profiles": [
                    {"profile_directory": p.get("profile_directory"), "email": p.get("email"), "name": p.get("display_name")}
                    for p in discover_browser_profiles()[:10]
                ],
            }
        except TwinBridgeInstalledButUnavailableError as exc:
            speak_alert(
                f"Roshi, Google Photos MCP needs Chrome open with account {account_hint or prof_dir or 'your Google profile'} for TWiN's Bridge."
            )
            return {
                "status": "twin_bridge_unavailable",
                "error": str(exc),
                "account_hint": account_hint,
                "profile_directory": prof_dir,
                "action_required": "Ensure Google Chrome is open on the owning profile with TWiN's Bridge enabled and Roshi Server Manager running.",
            }
        except TwinBridgeUnavailableError as exc:
            return {
                "status": "bridge_offline",
                "error": str(exc),
                "account_hint": account_hint,
                "fallback_options": [
                    "Run `import_takeout` on a Google Takeout export",
                    "Configure `add_watch_folder` for real-time synced phone photo/video capture",
                    "Authorize via Official OAuth2 (`connect_account`)",
                ],
            }
