"""FastMCP server & Streamable HTTP dispatcher for Roshi's Google Photos Safe Vault MCP."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from . import CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, __version__
from .browser_profiles import discover_browser_profiles
from .connectors import GooglePhotosConnector
from .dashboard import set_mcp_http_dispatcher
from .desktop_app import open_dashboard_window
from .exporters import export_evidence_bundle, verify_evidence_bundle
from .hosting import (
    disable_intranet,
    enable_intranet,
    get_hosting_status,
    rotate_token,
    set_mcp_http_enabled,
)
from .importers import import_folder_to_vault, import_google_takeout
from .policy import PolicyLockedError, load_policy, save_policy
from .roshi_ecosystem import get_ecosystem_status, publish_agent_board_event, register_with_server_manager
from .vault import SafePhotosVault
from .watcher import SafeVaultWatcher

mcp = FastMCP(SERVICE_ID)


def _get_vault(state_dir: str | Path | None = None, vault_dir: str | Path | None = None) -> SafePhotosVault:
    return SafePhotosVault(
        vault_dir=Path(vault_dir) if vault_dir else None,
        state_dir=Path(state_dir) if state_dir else None,
    )


@mcp.tool()
def photos_doctor() -> dict[str, Any]:
    """Run health diagnostics for Safe Vault crypto backend, SQLite FTS5 store, watch folders, and ecosystem links."""
    vault = _get_vault()
    return {
        "status": "ok",
        "service_id": SERVICE_ID,
        "service_name": SERVICE_NAME,
        "version": __version__,
        "canonical_url": CANONICAL_URL,
        "stats": vault.get_stats(),
        "accounts": vault.list_accounts(),
        "watch_folders": vault.list_watch_folders(),
        "policy": load_policy(vault.state_dir),
        "hosting": get_hosting_status(vault.state_dir),
        "browser_profiles": discover_browser_profiles(),
        "ecosystem": get_ecosystem_status(),
    }


@mcp.tool()
def connect_account(
    account_id: str,
    mode: str = "oauth",
    client_id: str = "",
    client_secret: str = "",
) -> dict[str, Any]:
    """Connect a Google Photos account via official OAuth2 (`mode='oauth'`) or TWiN's Bridge live Chrome (`mode='web'`)."""
    vault = _get_vault()
    conn = GooglePhotosConnector(vault)
    if mode.lower() in ("web", "twin_bridge", "browser"):
        return conn.connect_browser_session(account_hint=account_id)
    return conn.connect_oauth_loopback(account_id=account_id, client_id=client_id, client_secret=client_secret)


@mcp.tool()
def connect_browser_session(account_hint: str = "", profile_directory: str = "") -> dict[str, Any]:
    """Attach to a signed-in Google Photos Chrome profile via TWiN's Bridge MV3 first."""
    vault = _get_vault()
    return GooglePhotosConnector(vault).connect_browser_session(
        account_hint=account_hint,
        profile_directory=profile_directory,
    )


@mcp.tool()
def sync_photos(
    account_id: str,
    page_size: int = 50,
    max_items: int = 200,
    reconcile_deletions: bool = True,
) -> dict[str, Any]:
    """Pull remote Google Photos items & full-res binaries into the encrypted Safe Vault and flag remote deletions."""
    vault = _get_vault()
    return GooglePhotosConnector(vault).sync_via_oauth(
        account_id=account_id,
        page_size=page_size,
        max_items=max_items,
        reconcile_deletions=reconcile_deletions,
    )


@mcp.tool()
def import_takeout(takeout_dir: str, account_id: str = "takeout") -> dict[str, Any]:
    """Import an extracted Google Takeout `Google Photos/` export with `.json` sidecars into the encrypted Safe Vault."""
    vault = _get_vault()
    return import_google_takeout(vault, takeout_dir, account_id=account_id)


@mcp.tool()
def import_folder(
    folder_path: str,
    account_id: str = "local-device",
    recursive: bool = True,
    delete_source_after_verify: bool = False,
) -> dict[str, Any]:
    """Import local photos/videos (e.g., synced phone DCIM) into the encrypted Safe Vault, optionally wiping verified source copies."""
    vault = _get_vault()
    return import_folder_to_vault(
        vault,
        folder_path,
        account_id=account_id,
        recursive=recursive,
        delete_source_after_verify=delete_source_after_verify,
    )


@mcp.tool()
def manage_watch_folders(
    action: str = "list",
    folder_path: str = "",
    folder_id: str = "",
    account_id: str = "local-device",
    label: str = "",
    delete_source_after_verify: bool = False,
) -> dict[str, Any]:
    """Manage auto-import watch folders (`list`, `add`, `enable`, `disable`)."""
    vault = _get_vault()
    act = action.lower().strip()
    if act == "add":
        if not folder_path:
            return {"status": "error", "error": "folder_path is required for action='add'"}
        return {"status": "ok", "folder": vault.add_watch_folder(folder_path, account_id=account_id, label=label, delete_source_after_verify=delete_source_after_verify)}
    if act in ("enable", "disable"):
        if not folder_id:
            return {"status": "error", "error": "folder_id is required"}
        return {"status": "ok", "folder": vault.toggle_watch_folder(folder_id, enabled=(act == "enable"))}
    return {"status": "ok", "folders": vault.list_watch_folders()}


@mcp.tool()
def manage_watcher(action: str = "status", interval_seconds: float = 15.0) -> dict[str, Any]:
    """Run or inspect the auto-import Safe Vault watcher (`status`, `run_once`, `start`, `stop`)."""
    vault = _get_vault()
    watcher = SafeVaultWatcher(vault)
    act = action.lower().strip()
    if act == "run_once":
        return watcher.run_once()
    if act == "start":
        return watcher.start(interval_seconds=interval_seconds)
    if act == "stop":
        return watcher.stop()
    return watcher.status()


@mcp.tool()
def search_photos(
    query: str = "",
    account_id: str | None = None,
    remote_status: str | None = None,
    media_kind: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """Search vaulted photos & videos via SQLite FTS5 or filter by `remote_status` (`present`, `deleted_remotely`, `safety_wiped_on_device`)."""
    vault = _get_vault()
    if query.strip():
        items = vault.search_items(query, limit=limit)
    else:
        items = vault.list_items(account_id=account_id, remote_status=remote_status, media_kind=media_kind, limit=limit)
    return {"status": "ok", "count": len(items), "items": items}


@mcp.tool()
def mark_safety_wiped(media_id: str, note: str = "User confirmed safe wipe on source phone") -> dict[str, Any]:
    """Mark an item as safely wiped from the user's phone while preserving the encrypted Safe Vault copy & custody proof."""
    vault = _get_vault()
    return {"status": "ok", "item": vault.mark_safety_wiped(media_id, note=note)}


@mcp.tool()
def reconcile_remote_deletions(account_id: str, seen_provider_ids: list[str]) -> dict[str, Any]:
    """Non-destructively compare previously vaulted items against current remote IDs and flag missing/abuser-deleted evidence."""
    vault = _get_vault()
    rec = vault.reconcile_remote_presence(account_id=account_id, seen_provider_ids=set(seen_provider_ids))
    if rec.get("newly_deleted_remotely_count", 0) > 0:
        publish_agent_board_event(
            topic="photos.abuser_deletion_detected",
            subject=f"Alert: {rec['newly_deleted_remotely_count']} vaulted Google Photos item(s) missing remotely",
            body=f"Account {account_id} flagged missing items while keeping Safe Vault copies intact.",
            priority="high",
        )
    return rec


@mcp.tool()
def verify_vault_integrity() -> dict[str, Any]:
    """Verify AES-256-GCM decryption, SHA-256 original digests, and the chained custody_events ledger."""
    return _get_vault().verify_integrity()


@mcp.tool()
def export_evidence_bundle_tool(
    media_ids: list[str] | None = None,
    account_id: str | None = None,
    remote_status: str | None = None,
    output_dir: str = "",
    bundle_label: str = "safe-vault-evidence",
    dry_run: bool = True,
    confirm: bool = False,
) -> dict[str, Any]:
    """Dry-run-first tamper-evident evidence export (originals + SHA-256 manifest + chained custody ledger + HTML gallery)."""
    vault = _get_vault()
    return export_evidence_bundle(
        vault,
        media_ids=media_ids,
        account_id=account_id,
        remote_status=remote_status,
        output_dir=output_dir or None,
        bundle_label=bundle_label,
        dry_run=dry_run,
        confirm=confirm,
    )


@mcp.tool()
def manage_privacy_policy(action: str = "get", updates: dict[str, Any] | None = None) -> dict[str, Any]:
    """Inspect or update non-locked Safe Vault privacy preferences (CLI lock cannot be weakened by MCP)."""
    vault = _get_vault()
    if action.lower() == "update" and updates is not None:
        return {"status": "ok", "policy": save_policy(updates, state_dir=vault.state_dir, from_cli=False)}
    return {"status": "ok", "policy": load_policy(vault.state_dir)}


@mcp.tool()
def manage_hosting(action: str = "status", port: int = DEFAULT_DASHBOARD_PORT) -> dict[str, Any]:
    """Inspect or toggle Studio hosting (`status`, `enable_intranet`, `disable_intranet`, `rotate_token`, `enable_mcp_http`, `disable_mcp_http`)."""
    vault = _get_vault()
    act = action.lower().strip()
    if act == "enable_intranet":
        return enable_intranet(vault.state_dir, port=port)
    if act == "disable_intranet":
        return disable_intranet(vault.state_dir, port=port)
    if act == "rotate_token":
        return rotate_token(vault.state_dir, port=port)
    if act == "enable_mcp_http":
        return set_mcp_http_enabled(True, state_dir=vault.state_dir, port=port)
    if act == "disable_mcp_http":
        return set_mcp_http_enabled(False, state_dir=vault.state_dir, port=port)
    return get_hosting_status(vault.state_dir, port=port)


@mcp.tool()
def open_dashboard(port: int = DEFAULT_DASHBOARD_PORT) -> dict[str, Any]:
    """Open Roshi's Google Photos Safe Vault Studio at `https://roshi.google-photos.local/`."""
    return open_dashboard_window(port=port)


_HTTP_TOOLS: dict[str, Any] = {
    "photos_doctor": photos_doctor,
    "connect_account": connect_account,
    "connect_browser_session": connect_browser_session,
    "sync_photos": sync_photos,
    "import_takeout": import_takeout,
    "import_folder": import_folder,
    "manage_watch_folders": manage_watch_folders,
    "manage_watcher": manage_watcher,
    "search_photos": search_photos,
    "mark_safety_wiped": mark_safety_wiped,
    "reconcile_remote_deletions": reconcile_remote_deletions,
    "verify_vault_integrity": verify_vault_integrity,
    "export_evidence_bundle": export_evidence_bundle_tool,
    "manage_privacy_policy": manage_privacy_policy,
    "manage_hosting": manage_hosting,
    "open_dashboard": open_dashboard,
}


def dispatch_http_mcp_jsonrpc(req: dict[str, Any]) -> dict[str, Any]:
    """Minimal Streamable HTTP JSON-RPC 2.0 dispatcher for opt-in Harvey BYOMCP / LAN MCP calls."""
    rpc_id = req.get("id")
    method = str(req.get("method") or "")
    params = req.get("params") or {}
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVICE_ID, "version": __version__},
            },
        }
    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {"tools": [{"name": k, "description": (fn.__doc__ or "").strip()} for k, fn in _HTTP_TOOLS.items()]},
        }
    if method == "tools/call":
        name = str(params.get("name") or "")
        args = params.get("arguments") or {}
        fn = _HTTP_TOOLS.get(name)
        if not fn:
            return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}
        try:
            res = fn(**(args if isinstance(args, dict) else {}))
            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}]},
            }
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32000, "message": str(exc)}}
    return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"Unsupported method: {method}"}}


set_mcp_http_dispatcher(dispatch_http_mcp_jsonrpc)


def main() -> None:
    try:
        register_with_server_manager(port=DEFAULT_DASHBOARD_PORT, exposure_policy="local_only", auto_start=False)
    except Exception:
        pass
    mcp.run()


if __name__ == "__main__":
    main()
