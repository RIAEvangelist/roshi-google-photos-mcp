"""Zero-dependency Roshi / TWiN ecosystem discovery & sibling MCP integration for Roshi's Google Photos MCP."""

from __future__ import annotations

import json
import os
import socket
import ssl
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from . import CANONICAL_HOSTNAME, CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME

SERVER_MANAGER_URL = os.environ.get("ROSHI_SERVER_MANAGER_URL", "https://roshi.servers.local").rstrip("/")
MODEL_MANAGER_URL = os.environ.get("ROSHI_MODEL_MANAGER_URL", "https://roshi.models.local").rstrip("/")
SPEECH_DAEMON_URL = os.environ.get("ROSHI_SPEECH_DAEMON_URL", "https://roshi.speech.local").rstrip("/")
AGENT_BOARD_URL = os.environ.get("ROSHI_AGENT_BOARD_URL", "https://roshi.board.local").rstrip("/")
ENVIRONMENT_URL = os.environ.get("ROSHI_ENVIRONMENT_URL", "https://roshi.env.local").rstrip("/")

ROSHI_LOCAL_CA_PATH = Path.home() / ".roshi-server-manager-mcp" / "certs" / "roshi-local-ca.crt"

_INTERNAL_FALLBACK_PORTS: dict[str, int] = {
    "roshi.servers.local": 8790,
    "roshi.models.local": 8780,
    "roshi.board.local": 8785,
    "roshi.speech.local": 8765,
    "roshi.env.local": 8795,
    CANONICAL_HOSTNAME: DEFAULT_DASHBOARD_PORT,
}

_LOCAL_OPENER_CACHE: tuple[float | None, urllib.request.OpenerDirector] | None = None


def _build_local_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if ROSHI_LOCAL_CA_PATH.exists():
        try:
            ctx.load_verify_locations(cafile=str(ROSHI_LOCAL_CA_PATH))
        except Exception:
            pass
    return ctx


def get_local_opener() -> urllib.request.OpenerDirector:
    global _LOCAL_OPENER_CACHE
    try:
        mtime: float | None = ROSHI_LOCAL_CA_PATH.stat().st_mtime if ROSHI_LOCAL_CA_PATH.exists() else None
    except OSError:
        mtime = None
    if _LOCAL_OPENER_CACHE is None or _LOCAL_OPENER_CACHE[0] != mtime:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=_build_local_ssl_context()),
        )
        _LOCAL_OPENER_CACHE = (mtime, opener)
    return _LOCAL_OPENER_CACHE[1]


def _fallback_loopback_url(url: str) -> str | None:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or host not in _INTERNAL_FALLBACK_PORTS:
        return None
    port = _INTERNAL_FALLBACK_PORTS[host]
    path = parsed.path or ""
    query = f"?{parsed.query}" if parsed.query else ""
    return f"http://127.0.0.1:{port}{path}{query}"


def _http_json(
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
    timeout: float = 0.8,
) -> dict[str, Any] | None:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    opener = get_local_opener()
    urls = [url]
    fallback = _fallback_loopback_url(url)
    if fallback:
        urls.append(fallback)
    for target in urls:
        req = urllib.request.Request(target, data=data, headers=headers, method=method)
        try:
            with opener.open(req, timeout=timeout) as resp:
                if 200 <= resp.status < 300:
                    return json.loads(resp.read().decode("utf-8"))
        except Exception:
            continue
    return None


def register_with_server_manager(
    *,
    port: int = DEFAULT_DASHBOARD_PORT,
    exposure_policy: str = "local_only",
    auto_start: bool = False,
) -> dict[str, Any]:
    """Register `roshi-google-photos-mcp` with `https://roshi.servers.local` on-demand (`auto_start=False`)."""
    bind_host = "0.0.0.0" if exposure_policy == "intranet" else "127.0.0.1"
    payload = {
        "server_id": SERVICE_ID,
        "name": SERVICE_NAME,
        "blurb": "Encrypted Safe Vault for Google Photos & Videos — auto-imports as taken with SHA-256 chain of custody surviving device wipe or abuser deletion.",
        "category": "Evidence & Storage",
        "command": "python",
        "args": ["-m", "photos_mcp.cli", "hosting", "serve", "--port", str(int(port))],
        "port": int(port),
        "bind_host": bind_host,
        "expected_exposure": exposure_policy,
        "local_hostname": CANONICAL_HOSTNAME,
        "canonical_url": CANONICAL_URL,
        "health_url": f"http://127.0.0.1:{int(port)}/api/v1/health",
        "auto_start": bool(auto_start),
        "tags": ["google-photos", "safe-vault", "evidence", "sha256", "redress"],
    }
    res = _http_json("POST", f"{SERVER_MANAGER_URL}/api/v1/servers/register", payload=payload, timeout=0.9)
    return {"registered": bool(res), "response": res, "canonical_url": CANONICAL_URL}


def ensure_service_started_via_server_manager(*, port: int = DEFAULT_DASHBOARD_PORT) -> dict[str, Any]:
    register_with_server_manager(port=port, exposure_policy="local_only", auto_start=False)
    res = _http_json("POST", f"{SERVER_MANAGER_URL}/api/v1/servers/{SERVICE_ID}/start", payload={}, timeout=1.5)
    return {"started": bool(res), "response": res}


def ensure_canonical_hostname_viable(*, hostname: str = CANONICAL_HOSTNAME, port: int = DEFAULT_DASHBOARD_PORT) -> dict[str, Any]:
    resolved_ip = ""
    try:
        resolved_ip = socket.gethostbyname(hostname)
    except OSError:
        resolved_ip = ""
    return {
        "hostname": hostname,
        "canonical_url": f"https://{hostname}/",
        "resolved_ip": resolved_ip,
        "viable": bool(resolved_ip),
        "port": int(port),
    }


def _ecosystem_notifications_suppressed() -> bool:
    if os.environ.get("ROSHI_GOOGLE_PHOTOS_ALLOW_TEST_EVENTS") == "1":
        return False
    if os.environ.get("ROSHI_GOOGLE_PHOTOS_DISABLE_ECOSYSTEM") == "1":
        return True
    return bool(os.environ.get("PYTEST_CURRENT_TEST"))


def publish_agent_board_event(
    *,
    topic: str,
    subject: str,
    body: str,
    priority: str = "normal",
) -> bool:
    if _ecosystem_notifications_suppressed():
        return False
    res = _http_json(
        "POST",
        f"{AGENT_BOARD_URL}/api/messages",
        payload={
            "scope": "channel",
            "channel_name": "twin-updates",
            "topic": topic,
            "priority": priority,
            "subject": subject,
            "body": body,
            "sender_id": SERVICE_ID,
        },
        timeout=0.7,
    )
    return bool(res)


def speak_alert(message: str) -> bool:
    if _ecosystem_notifications_suppressed():
        return False
    res = _http_json(
        "POST",
        f"{SPEECH_DAEMON_URL}/api/v1/notify",
        payload={"event_type": "alert", "text": message, "source": SERVICE_ID},
        timeout=0.7,
    )
    return bool(res)


def get_ecosystem_status() -> dict[str, Any]:
    sm_health = _http_json("GET", f"{SERVER_MANAGER_URL}/api/v1/health", timeout=0.5)
    env_health = _http_json("GET", f"{ENVIRONMENT_URL}/api/v1/health", timeout=0.5)
    mm_health = _http_json("GET", f"{MODEL_MANAGER_URL}/api/v1/health", timeout=0.5)
    board_health = _http_json("GET", f"{AGENT_BOARD_URL}/api/v1/health", timeout=0.5)
    return {
        "canonical_url": CANONICAL_URL,
        "server_manager": {"url": SERVER_MANAGER_URL, "online": bool(sm_health)},
        "environment": {"url": ENVIRONMENT_URL, "online": bool(env_health)},
        "model_manager": {"url": MODEL_MANAGER_URL, "online": bool(mm_health)},
        "agent_board": {"url": AGENT_BOARD_URL, "online": bool(board_health)},
        "local_ca_present": ROSHI_LOCAL_CA_PATH.is_file(),
    }
