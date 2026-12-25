"""Isolated tests for mocked OAuth sync + remote deletion reconciliation and hardened Studio HTTP."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path

import httpx

from photos_mcp.connectors import GooglePhotosConnector
from photos_mcp.dashboard import start_dashboard_background
from photos_mcp.hosting import set_mcp_http_enabled
from photos_mcp.server import dispatch_http_mcp_jsonrpc  # noqa: F401
from photos_mcp.vault import SafePhotosVault


def test_mocked_oauth_sync_downloads_media_and_detects_remote_deletion(tmp_path: Path) -> None:
    vault = SafePhotosVault(vault_dir=tmp_path / "vault", state_dir=tmp_path / "state")
    conn = GooglePhotosConnector(vault)
    conn.save_oauth_tokens("test@example.invalid", {"access_token": "tok-123", "obtained_at": 9999999999.0, "expires_in": 3600})

    call_count = {"sync": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.startswith("https://photoslibrary.googleapis.com/v1/mediaItems"):
            call_count["sync"] += 1
            if call_count["sync"] == 1:
                items = [
                    {
                        "id": "remote-1",
                        "filename": "clip1.mp4",
                        "mimeType": "video/mp4",
                        "baseUrl": "https://lh3.example.test/obj1",
                        "mediaMetadata": {"creationTime": "2026-12-25T10:00:00Z", "width": "1920", "height": "1080"},
                    },
                    {
                        "id": "remote-2",
                        "filename": "snap2.jpg",
                        "mimeType": "image/jpeg",
                        "baseUrl": "https://lh3.example.test/obj2",
                        "mediaMetadata": {"creationTime": "2026-12-25T10:01:00Z", "width": "1200", "height": "900"},
                    },
                ]
            else:
                # remote-2 was deleted by aggressor in Google Photos!
                items = [
                    {
                        "id": "remote-1",
                        "filename": "clip1.mp4",
                        "mimeType": "video/mp4",
                        "baseUrl": "https://lh3.example.test/obj1",
                        "mediaMetadata": {"creationTime": "2026-12-25T10:00:00Z"},
                    }
                ]
            return httpx.Response(200, json={"mediaItems": items})
        if url == "https://lh3.example.test/obj1=dv":
            return httpx.Response(200, content=b"MP4_VIDEO_BYTES_PRESERVED")
        if url == "https://lh3.example.test/obj2=d":
            return httpx.Response(200, content=b"JPEG_PHOTO_BYTES_PRESERVED")
        return httpx.Response(404)

    mock_client = httpx.Client(transport=httpx.MockTransport(handler))
    res1 = conn.sync_via_oauth(account_id="test@example.invalid", client=mock_client)
    assert res1["vaulted_new"] == 2

    res2 = conn.sync_via_oauth(account_id="test@example.invalid", client=mock_client)
    assert res2["reconciliation"]["newly_deleted_remotely_count"] == 1
    assert res2["reconciliation"]["vault_deleted_count"] == 0

    deleted = vault.list_items(remote_status="deleted_remotely")
    assert len(deleted) == 1
    assert deleted[0]["filename"] == "snap2.jpg"
    assert vault.read_decrypted_bytes(deleted[0]["media_id"]) == b"JPEG_PHOTO_BYTES_PRESERVED"
    mock_client.close()


def test_dashboard_http_security_headers_dns_rebinding_csrf_and_mcp_opt_in(tmp_path: Path) -> None:
    vault = SafePhotosVault(vault_dir=tmp_path / "vault", state_dir=tmp_path / "state")
    httpd, port, _th = start_dashboard_background(port=0, vault=vault)
    try:
        base = f"http://127.0.0.1:{port}"
        with urllib.request.urlopen(f"{base}/api/v1/health", timeout=3) as resp:
            assert resp.status == 200
            assert resp.headers.get("X-Content-Type-Options") == "nosniff"
            assert resp.headers.get("X-Frame-Options") == "SAMEORIGIN"
            assert resp.headers.get("Cache-Control") == "no-store"
            data = json.loads(resp.read().decode("utf-8"))
            assert data["service_id"] == "roshi-google-photos-mcp"

        # Untrusted Host blocked with canonical 421 Misdirected Request (DNS rebinding protection)
        req_host = urllib.request.Request(f"{base}/api/v1/health", headers={"Host": "evil.attacker.example"})
        try:
            urllib.request.urlopen(req_host, timeout=3)
            raise AssertionError("Expected 421 for untrusted Host header")
        except urllib.error.HTTPError as exc:
            assert exc.code == 421

        # OPTIONS with untrusted Origin or Private-Network preflight blocked (403)
        for bad_hdrs in (
            {"Origin": "https://evil.example", "Access-Control-Request-Private-Network": "true"},
            {"Origin": "https://evil.example"},
            {"Origin": f"http://127.0.0.1:{port}", "Access-Control-Request-Private-Network": "true"},
        ):
            req_opt = urllib.request.Request(f"{base}/api/v1/health", method="OPTIONS", headers=bad_hdrs)
            try:
                urllib.request.urlopen(req_opt, timeout=3)
                raise AssertionError(f"Expected 403 for OPTIONS headers={bad_hdrs}")
            except urllib.error.HTTPError as exc:
                assert exc.code == 403

        # Trusted loopback OPTIONS succeeds 204
        req_opt_ok = urllib.request.Request(
            f"{base}/api/v1/health",
            method="OPTIONS",
            headers={"Origin": f"http://127.0.0.1:{port}"},
        )
        with urllib.request.urlopen(req_opt_ok, timeout=3) as resp:
            assert resp.status == 204

        # Untrusted Origin on POST blocked (CSRF protection)
        req_csrf = urllib.request.Request(
            f"{base}/api/v1/verify",
            data=b"{}",
            method="POST",
            headers={"Origin": "https://evil.attacker.example", "Content-Type": "application/json"},
        )
        try:
            urllib.request.urlopen(req_csrf, timeout=3)
            raise AssertionError("Expected 403 for untrusted Origin header")
        except urllib.error.HTTPError as exc:
            assert exc.code == 403

        # Streamable HTTP /mcp disabled by default (403)
        req_mcp_off = urllib.request.Request(
            f"{base}/mcp",
            data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        try:
            urllib.request.urlopen(req_mcp_off, timeout=3)
            raise AssertionError("Expected 403 when /mcp is disabled")
        except urllib.error.HTTPError as exc:
            assert exc.code == 403

        # Enable /mcp opt-in and verify tools/list
        set_mcp_http_enabled(True, state_dir=vault.state_dir, port=port)
        req_mcp_on = urllib.request.Request(
            f"{base}/mcp",
            data=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req_mcp_on, timeout=3) as resp:
            assert resp.status == 200
            rpc = json.loads(resp.read().decode("utf-8"))
            names = [t["name"] for t in rpc["result"]["tools"]]
            assert "photos_doctor" in names
            assert "reconcile_remote_deletions" in names
    finally:
        httpd.shutdown()
        httpd.server_close()
