"""Unified Local-Only / Intranet (LAN) Hosting & HTTP security hardening for Roshi's Google Photos MCP."""

from __future__ import annotations

import datetime as dt
import hmac
import ipaddress
import json
import os
import secrets
import socket
import threading
import urllib.parse
from pathlib import Path
from typing import Any

from . import CANONICAL_HOSTNAME, CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME
from .config import ensure_private_dir, get_default_config_dir, tighten_file_permissions
from .roshi_ecosystem import register_with_server_manager

LOCAL_HOSTNAME = CANONICAL_HOSTNAME
DEFAULT_PORT = DEFAULT_DASHBOARD_PORT
TOKEN_ENV_VAR = "ROSHI_GOOGLE_PHOTOS_DAEMON_TOKEN"
MCP_HTTP_ENV_VAR = "ROSHI_GOOGLE_PHOTOS_MCP_HTTP"

_RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_LOCK = threading.Lock()


def default_state_dir() -> Path:
    return get_default_config_dir()


def hosting_config_path(state_dir: Path | None = None) -> Path:
    base = (state_dir or default_state_dir()).expanduser().resolve()
    return base / "hosting.json"


def generate_bearer_token() -> str:
    return f"rsh_{secrets.token_urlsafe(24)}"


def mask_token(token: str) -> str:
    clean = (token or "").strip()
    if not clean:
        return ""
    if len(clean) <= 8:
        return f"{clean[:4]}...****"
    return f"{clean[:4]}...{clean[-4:]}"


def is_rfc1918_ipv4(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address((ip_str or "").strip())
    except ValueError:
        return False
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return False
    return any(addr in net for net in _RFC1918_NETWORKS)


def detect_lan_ipv4_addresses() -> list[str]:
    found: list[str] = []

    def _add(cand: str) -> None:
        ip = (cand or "").strip()
        if ip and is_rfc1918_ipv4(ip) and ip not in found:
            found.append(ip)

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            _add(str(info[4][0]))
    except OSError:
        pass
    return found


def is_loopback_address(ip: str | None) -> bool:
    raw = (ip or "").strip()
    if not raw:
        return False
    if raw.lower() == "localhost":
        return True
    if raw.startswith("::ffff:"):
        raw = raw[len("::ffff:") :]
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    try:
        return ipaddress.ip_address(raw).is_loopback
    except ValueError:
        return False


def is_loopback_request(client_ip: str | None, headers: Any = None) -> bool:
    if not is_loopback_address(client_ip):
        return False
    if headers is not None:
        try:
            fwd = headers.get("X-Forwarded-For") or headers.get("x-forwarded-for") or ""
            if fwd:
                first_hop = fwd.split(",")[0].strip()
                if first_hop and not is_loopback_address(first_hop):
                    return False
        except Exception:
            pass
    return True


def _extract_hostname(host_header: str) -> str:
    raw = (host_header or "").strip().lower()
    if not raw:
        return ""
    if raw.startswith("["):
        end = raw.find("]")
        return raw[: end + 1] if end != -1 else raw
    return raw.split(":", 1)[0]


def is_trusted_host_header(host_header: str, *, allow_lan: bool = False) -> bool:
    """Prevent DNS rebinding attacks by validating the Host header against allowlisted hosts."""
    host = _extract_hostname(host_header)
    if not host:
        return True
    if host in ("127.0.0.1", "localhost", "[::1]", "::1", LOCAL_HOSTNAME.lower()):
        return True
    if allow_lan and (is_rfc1918_ipv4(host) or host.endswith(".local")):
        return True
    return False


def is_trusted_origin(origin_or_referer: str, *, allow_lan: bool = False) -> bool:
    """Prevent cross-origin CSRF / drive-by mutations by validating Origin/Referer headers."""
    raw = (origin_or_referer or "").strip()
    if not raw:
        return True
    parsed = urllib.parse.urlparse(raw)
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    if host in ("127.0.0.1", "localhost", "::1", LOCAL_HOSTNAME.lower()):
        return True
    if allow_lan and (is_rfc1918_ipv4(host) or host.endswith(".local")):
        return True
    return False


def load_hosting_config(state_dir: Path | None = None, *, port: int = DEFAULT_PORT) -> dict[str, Any]:
    path = hosting_config_path(state_dir)
    cfg: dict[str, Any] = {
        "service_id": SERVICE_ID,
        "service_name": SERVICE_NAME,
        "mode": "local_only",
        "bind_host": "127.0.0.1",
        "port": int(port),
        "hostname": LOCAL_HOSTNAME,
        "canonical_url": CANONICAL_URL,
        "require_auth": True,
        "enable_mcp_http": False,
        "bearer_token": "",
        "updated_at": "",
    }
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                cfg.update(raw)
        except Exception:
            pass
    env_tok = os.environ.get(TOKEN_ENV_VAR, "").strip()
    if env_tok:
        cfg["bearer_token"] = env_tok
    if os.environ.get(MCP_HTTP_ENV_VAR, "").strip().lower() in ("1", "true", "yes"):
        cfg["enable_mcp_http"] = True
    if cfg.get("mode") not in ("local_only", "intranet"):
        cfg["mode"] = "local_only"
    cfg["bind_host"] = "0.0.0.0" if cfg["mode"] == "intranet" else "127.0.0.1"
    cfg["port"] = int(cfg.get("port") or port)
    cfg["hostname"] = LOCAL_HOSTNAME
    cfg["canonical_url"] = CANONICAL_URL
    return cfg


def save_hosting_config(cfg: dict[str, Any], state_dir: Path | None = None) -> dict[str, Any]:
    with _LOCK:
        base = ensure_private_dir(Path(state_dir or default_state_dir()))
        path = base / "hosting.json"
        out = dict(cfg)
        out["updated_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
        tighten_file_permissions(tmp)
        tmp.replace(path)
        tighten_file_permissions(path)
        return out


def verify_bearer_token(provided: str, state_dir: Path | None = None) -> bool:
    cfg = load_hosting_config(state_dir)
    expected = str(cfg.get("bearer_token") or "").strip()
    clean = (provided or "").strip()
    if clean.lower().startswith("bearer "):
        clean = clean[7:].strip()
    if not expected or not clean:
        return False
    return hmac.compare_digest(expected, clean)


def get_hosting_status(state_dir: Path | None = None, *, port: int = DEFAULT_PORT) -> dict[str, Any]:
    cfg = load_hosting_config(state_dir, port=port)
    lan_ips = detect_lan_ipv4_addresses()
    tok = str(cfg.get("bearer_token") or "")
    return {
        "service_id": SERVICE_ID,
        "service_name": SERVICE_NAME,
        "mode": cfg["mode"],
        "exposure_policy": cfg["mode"],
        "bind_host": cfg["bind_host"],
        "port": int(cfg["port"]),
        "hostname": LOCAL_HOSTNAME,
        "canonical_url": CANONICAL_URL,
        "require_auth": bool(cfg.get("require_auth", True)),
        "enable_mcp_http": bool(cfg.get("enable_mcp_http", False)),
        "token_configured": bool(tok),
        "token_preview": mask_token(tok),
        "lan_ips": lan_ips,
        "lan_urls": [f"http://{ip}:{int(cfg['port'])}/" for ip in lan_ips] if cfg["mode"] == "intranet" else [],
        "updated_at": cfg.get("updated_at") or "",
    }


def enable_intranet(state_dir: Path | None = None, *, port: int = DEFAULT_PORT) -> dict[str, Any]:
    cfg = load_hosting_config(state_dir, port=port)
    cfg["mode"] = "intranet"
    cfg["bind_host"] = "0.0.0.0"
    cfg["require_auth"] = True
    if not str(cfg.get("bearer_token") or "").strip():
        cfg["bearer_token"] = generate_bearer_token()
    save_hosting_config(cfg, state_dir)
    register_with_server_manager(port=int(cfg["port"]), exposure_policy="intranet", auto_start=False)
    return get_hosting_status(state_dir, port=int(cfg["port"]))


def disable_intranet(state_dir: Path | None = None, *, port: int = DEFAULT_PORT) -> dict[str, Any]:
    cfg = load_hosting_config(state_dir, port=port)
    cfg["mode"] = "local_only"
    cfg["bind_host"] = "127.0.0.1"
    save_hosting_config(cfg, state_dir)
    register_with_server_manager(port=int(cfg["port"]), exposure_policy="local_only", auto_start=False)
    return get_hosting_status(state_dir, port=int(cfg["port"]))


def rotate_token(state_dir: Path | None = None, *, port: int = DEFAULT_PORT) -> dict[str, Any]:
    cfg = load_hosting_config(state_dir, port=port)
    cfg["bearer_token"] = generate_bearer_token()
    save_hosting_config(cfg, state_dir)
    return get_hosting_status(state_dir, port=int(cfg["port"]))


def set_mcp_http_enabled(enabled: bool, *, state_dir: Path | None = None, port: int = DEFAULT_PORT) -> dict[str, Any]:
    cfg = load_hosting_config(state_dir, port=port)
    cfg["enable_mcp_http"] = bool(enabled)
    save_hosting_config(cfg, state_dir)
    return get_hosting_status(state_dir, port=int(cfg["port"]))
