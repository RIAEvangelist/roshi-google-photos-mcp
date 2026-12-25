"""Unified OS-native TWiN/Roshi-MCP storage paths and media/API constants."""

from __future__ import annotations

import os
import sys
from pathlib import Path

GOOGLE_PHOTOS_WEB_URL = "https://photos.google.com/"
GOOGLE_PHOTOS_TRASH_URL = "https://photos.google.com/trash"
GOOGLE_PHOTOS_API_BASE = "https://photoslibrary.googleapis.com/v1"
GOOGLE_PICKER_API_BASE = "https://photospicker.googleapis.com/v1"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"

DEFAULT_OAUTH_SCOPES: tuple[str, ...] = (
    "https://www.googleapis.com/auth/photospicker.mediaitems.readonly",
    "https://www.googleapis.com/auth/photoslibrary.readonly",
    "https://www.googleapis.com/auth/userinfo.email",
)

SUPPORTED_PHOTO_EXTENSIONS: frozenset[str] = frozenset(
    {".jpg", ".jpeg", ".png", ".webp", ".heic", ".heif", ".gif", ".tif", ".tiff", ".dng", ".bmp"}
)
SUPPORTED_VIDEO_EXTENSIONS: frozenset[str] = frozenset(
    {".mp4", ".mov", ".m4v", ".webm", ".3gp", ".avi", ".mkv", ".mts"}
)
SUPPORTED_MEDIA_EXTENSIONS: frozenset[str] = SUPPORTED_PHOTO_EXTENSIONS | SUPPORTED_VIDEO_EXTENSIONS


def ensure_private_dir(path: Path) -> Path:
    path = path.expanduser()
    path.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
    return path


def tighten_file_permissions(path: Path) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def get_twin_roshi_root() -> Path:
    override = os.environ.get("TWIN_ROSHI_HOME", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return (Path(local_app) / "TWiN" / "Roshi-MCP").resolve()
    if sys.platform == "darwin":
        return (Path.home() / "Library" / "Application Support" / "TWiN" / "Roshi-MCP").resolve()
    xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return (Path(xdg) / "TWiN" / "Roshi-MCP").resolve()


def get_shared_dir() -> Path:
    return ensure_private_dir(get_twin_roshi_root() / "shared")


def get_default_home_dir() -> Path:
    override = os.environ.get("ROSHI_GOOGLE_PHOTOS_HOME", "").strip()
    if override:
        return ensure_private_dir(Path(os.path.expanduser(override)).resolve())
    return ensure_private_dir(get_twin_roshi_root() / "google-photos")


def get_default_config_dir() -> Path:
    override = os.environ.get("ROSHI_GOOGLE_PHOTOS_STATE_DIR", "").strip()
    if override:
        return ensure_private_dir(Path(os.path.expanduser(override)).resolve())
    return ensure_private_dir(get_default_home_dir() / "state")


def get_default_vault_dir() -> Path:
    override = os.environ.get("ROSHI_GOOGLE_PHOTOS_VAULT_DIR", "").strip()
    if override:
        return ensure_private_dir(Path(os.path.expanduser(override)).resolve())
    return ensure_private_dir(get_default_home_dir() / "vault")


def get_default_export_dir() -> Path:
    override = os.environ.get("ROSHI_GOOGLE_PHOTOS_EXPORT_DIR", "").strip()
    if override:
        return ensure_private_dir(Path(os.path.expanduser(override)).resolve())
    return ensure_private_dir(get_default_home_dir() / "exports")


def get_default_logs_dir() -> Path:
    return ensure_private_dir(get_default_home_dir() / "logs")
