"""Zero-Node hardened Studio Dashboard, REST API, and opt-in Streamable HTTP `/mcp` server."""

from __future__ import annotations

import json
import mimetypes
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from . import CANONICAL_HOSTNAME, CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, __version__
from .desktop_app import (
    SERVICE_WORKER_JS,
    build_web_manifest,
    get_app_install_status,
    mark_app_install_state,
    open_dashboard_window,
)
from .exporters import export_evidence_bundle
from .hosting import (
    disable_intranet,
    enable_intranet,
    get_hosting_status,
    is_loopback_request,
    is_trusted_host_header,
    is_trusted_origin,
    load_hosting_config,
    rotate_token,
    verify_bearer_token,
)
from .importers import import_folder_to_vault, import_google_takeout
from .lan_share import bind_http_server_with_fallback, wrap_handler_with_lan_share
from .policy import load_policy
from .roshi_ecosystem import get_ecosystem_status, register_with_server_manager
from .vault import SafePhotosVault
from .watcher import SafeVaultWatcher

ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Roshi's Google Photos Safe Vault Studio</title>
<link rel="icon" type="image/png" href="/assets/logo.png" />
<link rel="manifest" href="/manifest.webmanifest" />
<meta name="theme-color" content="#08101c" />
<style>
:root{
  --bg:#08101c; --card:#101f35; --border:rgba(212,168,83,.24); --border-cyan:rgba(56,189,248,.3);
  --gold:#d4a853; --gold-soft:#f3d58d; --cyan:#38bdf8; --ok:#34d399; --warn:#fbbf24; --danger:#f87171;
  --text:#e6edf7; --muted:#93a6c2;
}
*{box-sizing:border-box}
body{margin:0;font-family:'Segoe UI',system-ui,sans-serif;background:radial-gradient(circle at 18% 0%,#122544 0%,var(--bg) 52%);color:var(--text);min-height:100vh}
a{color:var(--cyan);text-decoration:none}
.topbar{display:flex;align-items:center;justify-content:space-between;gap:14px;padding:12px 20px;background:rgba(8,16,28,.92);border-bottom:1px solid var(--border);position:sticky;top:0;z-index:20}
.brand{display:flex;align-items:center;gap:12px}
.brand img{width:40px;height:40px;object-fit:contain;border-radius:10px}
.brand h1{margin:0;font-size:17px;color:var(--gold-soft)}
.brand small{display:block;color:var(--muted);font-size:11.5px}
.shell{display:grid;grid-template-columns:230px 1fr;min-height:calc(100vh - 66px)}
.sidebar{border-right:1px solid var(--border);background:rgba(11,22,38,.78);padding:14px 10px;display:flex;flex-direction:column;gap:4px}
.nav-btn{width:100%;text-align:left;background:transparent;border:1px solid transparent;color:var(--muted);padding:9px 12px;border-radius:10px;font-size:13px;font-weight:600;cursor:pointer;display:flex;justify-content:space-between}
.nav-btn.active{background:rgba(212,168,83,.16);border-color:var(--border);color:var(--gold-soft)}
.main{padding:20px 24px;max-width:1340px}
.hero{border:1px solid var(--border);border-radius:16px;overflow:hidden;background:var(--card);margin-bottom:18px;display:grid;grid-template-columns:1.15fr 1fr;align-items:center}
.hero-copy{padding:18px 22px}
.hero-copy h2{margin:0 0 6px;color:var(--gold-soft);font-size:20px}
.hero-copy p{margin:0 0 12px;color:var(--muted);font-size:13.5px;line-height:1.5}
.hero-art{background:#08101c;display:flex;align-items:center;justify-content:center;padding:8px}
.hero-art img{width:100%;height:auto;max-height:220px;object-fit:contain;border-radius:10px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:12px;margin-bottom:18px}
.kpi{background:var(--card);border:1px solid var(--border);border-radius:13px;padding:14px 16px}
.kpi .label{font-size:11.5px;color:var(--muted);text-transform:uppercase}
.kpi .val{font-size:25px;font-weight:700;color:var(--gold-soft);margin-top:4px}
.panel{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:16px 18px;margin-bottom:16px}
.panel h3{margin:0 0 12px;color:var(--gold-soft);font-size:15.5px}
.row{background:rgba(8,16,28,.6);border:1px solid rgba(147,166,194,.16);border-radius:10px;padding:10px 14px;display:flex;justify-content:space-between;gap:12px;margin-bottom:8px}
.btn{cursor:pointer;border:1px solid var(--border);background:#152843;color:var(--text);padding:7px 13px;border-radius:9px;font-size:12.5px;font-weight:600}
.btn.primary{background:linear-gradient(135deg,#c9973b,#d4a853);color:#08101c;border-color:#f3d58d}
.tag{font-size:11px;padding:3px 8px;border-radius:999px;border:1px solid var(--border-cyan);color:#bae6fd}
.tag.alert{border-color:rgba(248,113,113,.55);color:#fca5a5}
.tab{display:none}.tab.active{display:block}
.mokugyo-overlay{position:fixed;inset:0;background:rgba(8,16,28,.76);display:none;align-items:center;justify-content:center;z-index:60}
.mokugyo-overlay.show{display:flex}
@media(max-width:860px){.shell,.hero{grid-template-columns:1fr}}
</style>
</head>
<body>
<header class="topbar">
  <div class="brand">
    <img src="/assets/logo.webp" alt="Roshi Google Photos Safe Vault logo" />
    <div>
      <h1>Roshi's Google Photos Safe Vault Studio</h1>
      <small>AES-256-GCM Encrypted Safe Vault · SHA-256 Custody Chain · Surviving Wipe or Abuser Deletion</small>
    </div>
  </div>
  <div>
    <button class="btn" onclick="verifyIntegrity()">Verify SHA-256 Integrity</button>
    <button class="btn primary" onclick="scanWatchers()">Scan Watch Folders Now</button>
  </div>
</header>
<div class="shell">
  <nav class="sidebar" aria-label="Studio sections">
    <button class="nav-btn active" onclick="showTab('overview', this)">Overview <span id="cnt-all">0</span></button>
    <button class="nav-btn" onclick="showTab('vault', this)">Safe Vault Media</button>
    <button class="nav-btn" onclick="showTab('alerts', this)">Deletion & Wipe Proofs <span id="cnt-del">0</span></button>
    <button class="nav-btn" onclick="showTab('watch', this)">Watch Folders</button>
    <button class="nav-btn" onclick="showTab('custody', this)">Custody Chain</button>
    <button class="nav-btn" onclick="showTab('hosting', this)">Hosting & LAN QR</button>
  </nav>
  <main class="main">
    <section class="hero">
      <div class="hero-copy">
        <h2>Encrypted Capture That Survives Safety Wipes & Remote Deletion</h2>
        <p>Every imported photo and video is SHA-256 hashed, AES-256-GCM encrypted in your private OS vault, and recorded in a chained custody ledger. Delete from the phone safely or detect remote abuser deletions automatically.</p>
      </div>
      <div class="hero-art"><img src="/assets/roshi-google-photos-mcp-header.webp" alt="Cryptographic Safe Vault emblem" /></div>
    </section>
    <div id="tab-overview" class="tab active">
      <div class="grid" id="kpi-grid"></div>
      <div class="panel"><h3>Recent Vaulted Items</h3><div id="recent-list">Loading...</div></div>
    </div>
    <div id="tab-vault" class="tab"><div class="panel"><h3>Search Safe Vault</h3><input id="q" placeholder="Search filename, camera, caption, preservation note..." style="width:72%;padding:8px;border-radius:8px;border:1px solid var(--border);background:#08101c;color:#fff" /> <button class="btn primary" onclick="searchVault()">Search</button><div id="search-list" style="margin-top:12px"></div></div></div>
    <div id="tab-alerts" class="tab"><div class="panel"><h3>Preserved After Remote Deletion or Device Safety Wipe</h3><div id="alert-list"></div></div></div>
    <div id="tab-watch" class="tab"><div class="panel"><h3>Registered Watch Folders</h3><div id="watch-list"></div></div></div>
    <div id="tab-custody" class="tab"><div class="panel"><h3>Append-Only Chained SHA-256 Custody Ledger</h3><div id="custody-list"></div></div></div>
    <div id="tab-hosting" class="tab"><div class="panel"><h3>Hosting & Intranet Access</h3><pre id="hosting-pre"></pre></div><div id="hosting-share-box"></div></div>
  </main>
</div>
<div id="mokugyo-loader" class="mokugyo-overlay"><img src="/assets/mokugyo.webp" alt="Loading" width="84" /></div>
<script>
function showTab(name, btn){
  document.querySelectorAll('.tab').forEach(e=>e.classList.remove('active'));
  document.querySelectorAll('.nav-btn').forEach(e=>e.classList.remove('active'));
  document.getElementById('tab-'+name).classList.add('active');
  if(btn) btn.classList.add('active');
}
async function refresh(){
  const r = await fetch('/api/v1/overview'); const d = await r.json();
  const s = d.stats || {};
  document.getElementById('cnt-all').textContent = s.total_items || 0;
  document.getElementById('cnt-del').textContent = (s.preserved_after_remote_deletion||0) + (s.preserved_after_device_safety_wipe||0);
  document.getElementById('kpi-grid').innerHTML = `
    <div class="kpi"><div class="label">Vaulted Total</div><div class="val">${s.total_items||0}</div></div>
    <div class="kpi"><div class="label">Photos / Videos</div><div class="val">${s.photos||0} / ${s.videos||0}</div></div>
    <div class="kpi"><div class="label">Deleted Remotely (Kept)</div><div class="val">${s.preserved_after_remote_deletion||0}</div></div>
    <div class="kpi"><div class="label">Phone Safety-Wiped (Kept)</div><div class="val">${s.preserved_after_device_safety_wipe||0}</div></div>`;
  document.getElementById('recent-list').innerHTML = (d.items||[]).slice(0,25).map(it=>`<div class="row"><div><b>${it.filename}</b> <small>(${it.media_kind}, ${it.byte_size} B)</small><br/><small>SHA-256: <code>${it.sha256_original.slice(0,16)}...</code> · ${it.created_at}</small></div><span class="tag ${it.remote_status!=='present'?'alert':''}">${it.remote_status}</span></div>`).join('') || 'No media vaulted yet.';
  document.getElementById('alert-list').innerHTML = (d.items||[]).filter(it=>it.remote_status!=='present').map(it=>`<div class="row"><div><b>${it.filename}</b> — ${it.remote_status}<br/><small>${it.preservation_note || ''}</small></div><span class="tag alert">Preserved</span></div>`).join('') || 'No remote deletions or safety wipes recorded yet.';
  document.getElementById('watch-list').innerHTML = (d.watch_folders||[]).map(w=>`<div class="row"><div><b>${w.label||w.folder_path}</b><br/><small>${w.folder_path}</small></div><span class="tag">${w.enabled?'Active':'Paused'}</span></div>`).join('') || 'No watch folders registered yet.';
  document.getElementById('custody-list').innerHTML = (d.custody||[]).slice(-30).reverse().map(c=>`<div class="row"><div><b>${c.event_type}</b> · ${c.media_id}<br/><small>${c.created_at} · ${c.event_sha256.slice(0,20)}...</small></div></div>`).join('') || 'Empty ledger.';
  document.getElementById('hosting-pre').textContent = JSON.stringify(d.hosting, null, 2);
}
async function verifyIntegrity(){ const r = await fetch('/api/v1/verify',{method:'POST'}); alert(JSON.stringify(await r.json(),null,2)); }
async function scanWatchers(){ await fetch('/api/v1/watch/scan',{method:'POST'}); await refresh(); }
async function searchVault(){ const q=document.getElementById('q').value; const r=await fetch('/api/v1/search?q='+encodeURIComponent(q)); const d=await r.json(); document.getElementById('search-list').innerHTML=(d.results||[]).map(it=>`<div class="row"><div><b>${it.filename}</b> · ${it.remote_status}</div><code>${it.sha256_original.slice(0,16)}...</code></div>`).join('')||'No matches.'; }
refresh();
</script>
</body></html>
"""

_MCP_HTTP_DISPATCHER: Callable[[dict[str, Any]], dict[str, Any]] | None = None


def set_mcp_http_dispatcher(fn: Callable[[dict[str, Any]], dict[str, Any]]) -> None:
    global _MCP_HTTP_DISPATCHER
    _MCP_HTTP_DISPATCHER = fn


def _make_handler(
    vault: SafePhotosVault,
    watcher: SafeVaultWatcher,
    *,
    port: int,
) -> type[BaseHTTPRequestHandler]:
    class PhotosStudioHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _is_loopback(self) -> bool:
            return is_loopback_request(self.client_address[0] if self.client_address else "", self.headers)

        def _security_ok(self, *, is_mutation: bool) -> bool:
            cfg = load_hosting_config(vault.state_dir, port=port)
            allow_lan = cfg.get("mode") == "intranet"
            host_hdr = self.headers.get("Host") or ""
            if not is_trusted_host_header(host_hdr, allow_lan=allow_lan):
                self._send_json({"error": "Untrusted Host header blocked (DNS rebinding guard)."}, status=421)
                return False
            pna_req = (self.headers.get("Access-Control-Request-Private-Network") or "").strip().lower()
            if pna_req == "true":
                self._send_json({"error": "Private Network Access preflight blocked."}, status=403)
                return False
            if is_mutation:
                origin = self.headers.get("Origin") or self.headers.get("Referer") or ""
                if origin and not is_trusted_origin(origin, allow_lan=allow_lan):
                    self._send_json({"error": "Untrusted Origin blocked (CSRF guard)."}, status=403)
                    return False
            return True

        def _check_auth(self, *, host_only: bool = False) -> bool:
            if self._is_loopback():
                return True
            cfg = load_hosting_config(vault.state_dir, port=port)
            if cfg.get("mode") != "intranet":
                self._send_json({"error": "Local-only service; LAN access disabled."}, status=403)
                return False
            if host_only:
                self._send_json({"error": "Action is host-only (loopback required)."}, status=403)
                return False
            auth = self.headers.get("Authorization") or ""
            if verify_bearer_token(auth, vault.state_dir):
                return True
            self._send_json({"error": "Bearer token required."}, status=401)
            return False

        def _send_common_headers(self, *, cache_control: str = "no-store") -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "SAMEORIGIN")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", cache_control)

        def _send_json(self, obj: Any, status: int = 200) -> None:
            raw = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self._send_common_headers(cache_control="no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _send_bytes(self, data: bytes, content_type: str, status: int = 200, *, cache_control: str = "no-store") -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self._send_common_headers(cache_control=cache_control)
            self.end_headers()
            self.wfile.write(data)

        def _read_json_body(self) -> dict[str, Any]:
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                length = 0
            if length <= 0:
                return {}
            raw = self.rfile.read(min(length, 2_000_000))
            try:
                obj = json.loads(raw.decode("utf-8"))
                return obj if isinstance(obj, dict) else {}
            except Exception:
                return {}

        def do_OPTIONS(self) -> None:  # noqa: N802
            if not self._security_ok(is_mutation=True):
                return
            self.send_response(204)
            self._send_common_headers()
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            if not self._security_ok(is_mutation=False):
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/api/v1/health":
                self._send_json(
                    {
                        "status": "ok",
                        "service_id": SERVICE_ID,
                        "service_name": SERVICE_NAME,
                        "version": __version__,
                        "canonical_url": CANONICAL_URL,
                    }
                )
                return

            if path == "/manifest.webmanifest":
                self._send_bytes(json.dumps(build_web_manifest()).encode("utf-8"), "application/manifest+json; charset=utf-8")
                return

            if path == "/sw.js":
                self._send_bytes(SERVICE_WORKER_JS.encode("utf-8"), "application/javascript; charset=utf-8")
                return

            if path.startswith("/assets/"):
                rel = path[len("/assets/") :].strip("/")
                if ".." in rel or "/" in rel or "\\" in rel:
                    self._send_json({"error": "invalid asset"}, status=400)
                    return
                f = (ASSETS_DIR / rel).resolve()
                if not f.is_file():
                    self._send_json({"error": "not found"}, status=404)
                    return
                ctype = mimetypes.guess_type(str(f))[0] or ("image/webp" if f.suffix.lower() == ".webp" else "application/octet-stream")
                self._send_bytes(f.read_bytes(), ctype, cache_control="public, max-age=300")
                return

            if not self._check_auth():
                return

            if path in ("/", "/index.html"):
                self._send_bytes(DASHBOARD_HTML.encode("utf-8"), "text/html; charset=utf-8", cache_control="public, max-age=0, must-revalidate")
                return

            if path == "/api/v1/overview":
                self._send_json(
                    {
                        "service_id": SERVICE_ID,
                        "version": __version__,
                        "canonical_url": CANONICAL_URL,
                        "stats": vault.get_stats(),
                        "accounts": vault.list_accounts(),
                        "items": vault.list_items(limit=60),
                        "watch_folders": vault.list_watch_folders(),
                        "custody": vault.get_custody_chain(limit=50),
                        "policy": load_policy(vault.state_dir),
                        "hosting": get_hosting_status(vault.state_dir, port=port),
                        "ecosystem": get_ecosystem_status(),
                    }
                )
                return

            if path == "/api/v1/search":
                q = (qs.get("q") or [""])[0]
                self._send_json({"query": q, "results": vault.search_items(q, limit=50)})
                return

            if path == "/api/v1/hosting":
                st = get_hosting_status(vault.state_dir, port=port)
                if self._is_loopback() and (qs.get("reveal_token") or [""])[0] == "1":
                    cfg = load_hosting_config(vault.state_dir, port=port)
                    st["bearer_token"] = cfg.get("bearer_token") or ""
                self._send_json(st)
                return

            if path == "/api/v1/app/status":
                self._send_json(get_app_install_status(vault.state_dir))
                return

            self._send_json({"error": "not found"}, status=404)

        def do_POST(self) -> None:  # noqa: N802
            if not self._security_ok(is_mutation=True):
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            body = self._read_json_body()

            if path == "/mcp":
                cfg = load_hosting_config(vault.state_dir, port=port)
                if not bool(cfg.get("enable_mcp_http", False)):
                    self._send_json(
                        {"error": "Streamable HTTP /mcp endpoint is disabled by default; opt in via config or --mcp-http."},
                        status=403,
                    )
                    return
                if not self._check_auth():
                    return
                if _MCP_HTTP_DISPATCHER is None:
                    self._send_json({"error": "MCP HTTP dispatcher unavailable"}, status=503)
                    return
                self._send_json(_MCP_HTTP_DISPATCHER(body))
                return

            if not self._check_auth(host_only=True):
                return

            if path == "/api/v1/verify":
                self._send_json(vault.verify_integrity())
                return

            if path == "/api/v1/watch/scan":
                self._send_json(watcher.run_once())
                return

            if path == "/api/v1/import-takeout":
                tdir = str(body.get("takeout_dir") or "").strip()
                if not tdir:
                    self._send_json({"error": "takeout_dir required"}, status=400)
                    return
                self._send_json(import_google_takeout(vault, tdir, account_id=str(body.get("account_id") or "takeout")))
                return

            if path == "/api/v1/import-folder":
                fdir = str(body.get("folder_path") or "").strip()
                if not fdir:
                    self._send_json({"error": "folder_path required"}, status=400)
                    return
                self._send_json(import_folder_to_vault(vault, fdir, account_id=str(body.get("account_id") or "local-device")))
                return

            if path == "/api/v1/export":
                self._send_json(
                    export_evidence_bundle(
                        vault,
                        dry_run=bool(body.get("dry_run", True)),
                        confirm=bool(body.get("confirm", False)),
                        bundle_label=str(body.get("bundle_label") or "safe-vault-evidence"),
                    )
                )
                return

            if path == "/api/v1/hosting":
                act = str(body.get("action") or "status").lower()
                if act == "enable_intranet":
                    self._send_json(enable_intranet(vault.state_dir, port=port))
                elif act == "disable_intranet":
                    self._send_json(disable_intranet(vault.state_dir, port=port))
                elif act == "rotate_token":
                    self._send_json(rotate_token(vault.state_dir, port=port))
                else:
                    self._send_json(get_hosting_status(vault.state_dir, port=port))
                return

            if path == "/api/v1/app/install":
                self._send_json(mark_app_install_state(installed=True, dismissed=False, state_dir=vault.state_dir))
                return

            if path == "/api/v1/app/dismiss-install":
                self._send_json(mark_app_install_state(dismissed=True, state_dir=vault.state_dir))
                return

            if path == "/api/v1/app/open":
                self._send_json(open_dashboard_window(port=port))
                return

            self._send_json({"error": "not found"}, status=404)

    def _get_lan_state(_handler: Any) -> dict[str, Any]:
        cfg = load_hosting_config(vault.state_dir, port=port)
        return {
            "intranet_enabled": cfg.get("mode") == "intranet",
            "require_auth": bool(cfg.get("require_auth", True)),
            "bearer_token": str(cfg.get("bearer_token") or ""),
            "port": int(cfg.get("port") or port),
        }

    return wrap_handler_with_lan_share(
        PhotosStudioHandler,
        service_name=SERVICE_NAME,
        local_hostname=CANONICAL_HOSTNAME,
        get_state_fn=_get_lan_state,
    )


def start_dashboard_background(
    *,
    port: int = DEFAULT_DASHBOARD_PORT,
    vault: SafePhotosVault | None = None,
    watcher: SafeVaultWatcher | None = None,
) -> tuple[ThreadingHTTPServer, int, threading.Thread]:
    v = vault or SafePhotosVault()
    w = watcher or SafeVaultWatcher(v)
    cfg = load_hosting_config(v.state_dir, port=port)
    bind_host = str(cfg.get("bind_host") or "127.0.0.1")
    handler_cls = _make_handler(v, w, port=int(port))
    httpd, bound_port, _fell_back = bind_http_server_with_fallback(ThreadingHTTPServer, bind_host, int(port), handler_cls)
    th = threading.Thread(target=httpd.serve_forever, daemon=True, name="roshi-photos-studio")
    th.start()
    return httpd, bound_port, th


def serve_dashboard(
    *,
    port: int = DEFAULT_DASHBOARD_PORT,
    vault: SafePhotosVault | None = None,
    watcher: SafeVaultWatcher | None = None,
    register: bool = True,
) -> None:
    v = vault or SafePhotosVault()
    w = watcher or SafeVaultWatcher(v)
    cfg = load_hosting_config(v.state_dir, port=port)
    bind_host = str(cfg.get("bind_host") or "127.0.0.1")
    handler_cls = _make_handler(v, w, port=int(port))
    httpd, bound_port, _fell_back = bind_http_server_with_fallback(ThreadingHTTPServer, bind_host, int(port), handler_cls)
    if register:
        register_with_server_manager(port=bound_port, exposure_policy=str(cfg.get("mode") or "local_only"), auto_start=False)
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()
