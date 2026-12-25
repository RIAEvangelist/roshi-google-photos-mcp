"""CLI-lockable Safe Vault privacy policy, non-destructive preservation lock, and redaction helpers.

Safety invariants:
  - `strict_non_destructive_vault` is ALWAYS True and cannot be turned off by MCP tools:
    remote deletions in Google Photos or device safety-wipes NEVER erase vaulted originals or custody proof.
  - CLI-lockable (`roshi-photos-cli privacy lock`): once locked, MCP callers cannot unlock or weaken rules.
  - Local decryption/export bundles and hard local-vault purges require explicit confirmation.
"""

from __future__ import annotations

import copy
import datetime as dt
import json
import re
from pathlib import Path
from typing import Any

from .config import ensure_private_dir, get_default_config_dir, tighten_file_permissions


class PolicyLockedError(PermissionError):
    """Raised when an MCP caller tries to modify or weaken a CLI-locked Safe Vault privacy policy."""


class PolicyViolationError(PermissionError):
    """Raised when an action violates Safe Vault preservation, ignore-list, or confirmation rules."""


DEFAULT_POLICY: dict[str, Any] = {
    "version": 1,
    "locked": False,
    "strict_non_destructive_vault": True,
    "encrypt_vault_media_at_rest": True,
    "require_confirm_for_export": True,
    "require_confirm_for_local_delete": True,
    "decoy_hide_vault_previews": False,
    "redact_gps_in_ai_previews": False,
    "ignore_albums": [],
    "ignore_accounts": [],
    "ignore_keywords": [],
    "redaction_patterns": [],
    "updated_at": "",
}


def policy_path(state_dir: Path | None = None) -> Path:
    base = ensure_private_dir(Path(state_dir or get_default_config_dir()))
    return base / "privacy_policy.json"


def load_policy(state_dir: Path | None = None) -> dict[str, Any]:
    path = policy_path(state_dir)
    pol = copy.deepcopy(DEFAULT_POLICY)
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                pol.update(raw)
        except Exception:
            pass
    # Hard preservation invariant: never allow MCP policy updates to disable Safe Vault retention.
    pol["strict_non_destructive_vault"] = True
    pol["require_confirm_for_local_delete"] = True
    return pol


def save_policy(
    updates: dict[str, Any],
    *,
    state_dir: Path | None = None,
    from_cli: bool = False,
) -> dict[str, Any]:
    cur = load_policy(state_dir)
    if cur.get("locked") and not from_cli:
        raise PolicyLockedError(
            "Safe Vault privacy policy is CLI-locked. Unlock locally via `roshi-photos-cli privacy unlock`."
        )
    merged = dict(cur)
    for k, v in (updates or {}).items():
        if k in ("strict_non_destructive_vault", "require_confirm_for_local_delete"):
            merged[k] = True
            continue
        if k == "locked" and not from_cli:
            if bool(v) is False:
                raise PolicyLockedError("Only the local CLI may unlock a locked Safe Vault privacy policy.")
            merged["locked"] = True
            continue
        if k in DEFAULT_POLICY:
            merged[k] = v
    merged["strict_non_destructive_vault"] = True
    merged["require_confirm_for_local_delete"] = True
    merged["updated_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
    path = policy_path(state_dir)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")
    tighten_file_permissions(tmp)
    tmp.replace(path)
    tighten_file_permissions(path)
    return merged


def is_item_ignored(
    *,
    account: str = "",
    albums: list[str] | None = None,
    text: str = "",
    policy: dict[str, Any] | None = None,
) -> bool:
    pol = policy or DEFAULT_POLICY
    if account and account.lower() in {str(x).lower() for x in pol.get("ignore_accounts") or []}:
        return True
    ignored_albums = {str(x).strip().lower() for x in pol.get("ignore_albums") or [] if str(x).strip()}
    for alb in albums or []:
        if str(alb).strip().lower() in ignored_albums:
            return True
    lowered = (text or "").lower()
    for kw in pol.get("ignore_keywords") or []:
        clean = str(kw).strip().lower()
        if clean and clean in lowered:
            return True
    return False


def redact_preview_text(text: str, *, policy: dict[str, Any] | None = None) -> str:
    out = text or ""
    pol = policy or DEFAULT_POLICY
    for pattern in pol.get("redaction_patterns") or []:
        pat = str(pattern or "").strip()
        if not pat:
            continue
        try:
            out = re.sub(pat, "[REDACTED]", out)
        except re.error:
            out = out.replace(pat, "[REDACTED]")
    return out
