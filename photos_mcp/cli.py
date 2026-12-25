"""Standalone CLI (`roshi-photos-cli`) for Roshi's Google Photos Safe Vault MCP."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import DEFAULT_DASHBOARD_PORT
from .dashboard import serve_dashboard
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
from .policy import load_policy, save_policy
from .vault import SafePhotosVault
from .watcher import SafeVaultWatcher


def _print(obj: Any) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="roshi-photos-cli", description="Roshi's Google Photos Encrypted Safe Vault CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("doctor", help="Print Safe Vault health, crypto backend, and stats")

    imp_t = sub.add_parser("import-takeout", help="Import an extracted Google Takeout directory")
    imp_t.add_argument("takeout_dir")
    imp_t.add_argument("--account", default="takeout")

    imp_f = sub.add_parser("import-folder", help="Import photos/videos from a folder into the Safe Vault")
    imp_f.add_argument("folder_path")
    imp_f.add_argument("--account", default="local-device")
    imp_f.add_argument("--wipe-verified-source", action="store_true")

    watch = sub.add_parser("watch", help="Manage auto-import watch folders")
    wsub = watch.add_subparsers(dest="watch_cmd", required=True)
    wsub.add_parser("list")
    w_add = wsub.add_parser("add")
    w_add.add_argument("folder_path")
    w_add.add_argument("--account", default="local-device")
    w_add.add_argument("--label", default="")
    w_add.add_argument("--wipe-verified-source", action="store_true")
    wsub.add_parser("run-once")

    srch = sub.add_parser("search", help="Search the encrypted Safe Vault via SQLite FTS5")
    srch.add_argument("query", nargs="?", default="")
    srch.add_argument("--remote-status", default="")
    srch.add_argument("--limit", type=int, default=50)

    wipe = sub.add_parser("mark-wiped", help="Mark media as safely wiped on the user's phone while keeping vault intact")
    wipe.add_argument("media_id")
    wipe.add_argument("--note", default="User confirmed safe wipe on source phone")

    sub.add_parser("verify", help="Verify AES-256-GCM decryption, SHA-256 digests, and chained custody ledger")

    exp = sub.add_parser("export", help="Export a tamper-evident evidence bundle")
    exp.add_argument("--label", default="safe-vault-evidence")
    exp.add_argument("--output-dir", default="")
    exp.add_argument("--confirm", action="store_true")

    vexp = sub.add_parser("verify-bundle", help="Verify an exported evidence bundle")
    vexp.add_argument("bundle_dir")

    priv = sub.add_parser("privacy", help="Inspect or CLI-lock Safe Vault privacy policy")
    psub = priv.add_subparsers(dest="priv_cmd", required=True)
    psub.add_parser("status")
    psub.add_parser("lock")
    psub.add_parser("unlock")

    host = sub.add_parser("hosting", help="Inspect, serve, or configure local-only/intranet hosting")
    hsub = host.add_subparsers(dest="host_cmd", required=True)
    hsub.add_parser("status")
    srv = hsub.add_parser("serve")
    srv.add_argument("--port", type=int, default=DEFAULT_DASHBOARD_PORT)
    srv.add_argument("--mcp-http", action="store_true")
    hsub.add_parser("enable-intranet")
    hsub.add_parser("disable-intranet")
    hsub.add_parser("rotate-token")
    hsub.add_parser("enable-mcp-http")
    hsub.add_parser("disable-mcp-http")

    sub.add_parser("open-dashboard", help="Open https://roshi.google-photos.local/")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    vault = SafePhotosVault()

    if args.cmd == "doctor":
        _print({"status": "ok", "stats": vault.get_stats(), "policy": load_policy(vault.state_dir), "hosting": get_hosting_status(vault.state_dir)})
        return 0
    if args.cmd == "import-takeout":
        _print(import_google_takeout(vault, args.takeout_dir, account_id=args.account))
        return 0
    if args.cmd == "import-folder":
        _print(import_folder_to_vault(vault, args.folder_path, account_id=args.account, delete_source_after_verify=bool(args.wipe_verified_source)))
        return 0
    if args.cmd == "watch":
        if args.watch_cmd == "list":
            _print(vault.list_watch_folders())
            return 0
        if args.watch_cmd == "add":
            _print(vault.add_watch_folder(args.folder_path, account_id=args.account, label=args.label, delete_source_after_verify=bool(args.wipe_verified_source)))
            return 0
        if args.watch_cmd == "run-once":
            _print(SafeVaultWatcher(vault).run_once())
            return 0
    if args.cmd == "search":
        if args.query.strip():
            _print(vault.search_items(args.query, limit=args.limit))
        else:
            _print(vault.list_items(remote_status=args.remote_status or None, limit=args.limit))
        return 0
    if args.cmd == "mark-wiped":
        _print(vault.mark_safety_wiped(args.media_id, note=args.note))
        return 0
    if args.cmd == "verify":
        res = vault.verify_integrity()
        _print(res)
        return 0 if res.get("status") == "verified" else 1
    if args.cmd == "export":
        _print(export_evidence_bundle(vault, output_dir=args.output_dir or None, bundle_label=args.label, dry_run=not args.confirm, confirm=bool(args.confirm)))
        return 0
    if args.cmd == "verify-bundle":
        res = verify_evidence_bundle(args.bundle_dir)
        _print(res)
        return 0 if res.get("status") == "verified" else 1
    if args.cmd == "privacy":
        if args.priv_cmd == "lock":
            _print(save_policy({"locked": True}, state_dir=vault.state_dir, from_cli=True))
            return 0
        if args.priv_cmd == "unlock":
            _print(save_policy({"locked": False}, state_dir=vault.state_dir, from_cli=True))
            return 0
        _print(load_policy(vault.state_dir))
        return 0
    if args.cmd == "hosting":
        if args.host_cmd == "serve":
            if args.mcp_http:
                set_mcp_http_enabled(True, state_dir=vault.state_dir, port=args.port)
            serve_dashboard(port=args.port, vault=vault)
            return 0
        if args.host_cmd == "enable-intranet":
            _print(enable_intranet(vault.state_dir))
            return 0
        if args.host_cmd == "disable-intranet":
            _print(disable_intranet(vault.state_dir))
            return 0
        if args.host_cmd == "rotate-token":
            _print(rotate_token(vault.state_dir))
            return 0
        if args.host_cmd == "enable-mcp-http":
            _print(set_mcp_http_enabled(True, state_dir=vault.state_dir))
            return 0
        if args.host_cmd == "disable-mcp-http":
            _print(set_mcp_http_enabled(False, state_dir=vault.state_dir))
            return 0
        _print(get_hosting_status(vault.state_dir))
        return 0
    if args.cmd == "open-dashboard":
        _print(open_dashboard_window())
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
