"""Isolated tests for CLI subcommands, zero-PII hygiene, README links, and WAI-ARIA + 10-locale site/."""

from __future__ import annotations

import json
import re
from pathlib import Path

from PIL import Image

from photos_mcp.cli import main as cli_main

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_cli_end_to_end_isolated(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("ROSHI_GOOGLE_PHOTOS_HOME", str(tmp_path / "gp-home"))
    monkeypatch.delenv("ROSHI_GOOGLE_PHOTOS_STATE_DIR", raising=False)
    monkeypatch.delenv("ROSHI_GOOGLE_PHOTOS_VAULT_DIR", raising=False)

    cam_dir = tmp_path / "cam"
    cam_dir.mkdir()
    Image.new("RGB", (32, 32), (10, 20, 30)).save(cam_dir / "cli_photo.jpg", format="JPEG")

    assert cli_main(["doctor"]) == 0
    assert cli_main(["watch", "add", str(cam_dir), "--label", "Phone"]) == 0
    assert cli_main(["watch", "run-once"]) == 0
    assert cli_main(["verify"]) == 0
    assert cli_main(["export", "--output-dir", str(tmp_path / "exp"), "--label", "cli-test", "--confirm"]) == 0

    out = capsys.readouterr().out
    assert "safe-vault" in out.lower() or "exported" in out.lower()
    assert cli_main(["privacy", "lock"]) == 0
    assert cli_main(["privacy", "unlock"]) == 0


def test_site_accessibility_webp_and_10_locale_i18n() -> None:
    site = REPO_ROOT / "site"
    html_files = ("index.html", "capabilities.html", "security.html", "setup.html")
    for fname in html_files:
        txt = (site / fname).read_text(encoding="utf-8")
        assert 'class="skip-link"' in txt
        assert "<header" in txt
        assert "<nav" in txt
        assert '<main id="main-content">' in txt
        assert "<footer" in txt
        assert 'id="lang-select"' in txt
        for img_match in re.findall(r'src="(assets/[^"]+)"', txt):
            assert (site / img_match).is_file(), f"Missing asset in {fname}: {img_match}"

    i18n_js = (site / "i18n.js").read_text(encoding="utf-8")
    for loc in ("en", "es", "fr", "de", "ja", "ko", "zh", "ar", "pt", "hi"):
        assert f'"{loc}"' in i18n_js or f" {loc}:" in i18n_js
    assert "ar: true" in i18n_js


def test_readme_relative_links_and_zero_pii() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "riaevangelist.github.io" not in readme.lower()
    for link in re.findall(r"\[[^\]]+\]\(([^)#]+)\)", readme):
        if link.startswith(("http://", "https://")):
            continue
        assert (REPO_ROOT / link).exists(), f"Broken relative README link: {link}"

    # Zero PII or hardcoded personal home paths in repo code/docs
    forbidden_res = (
        re.compile(r"C:\\Users\\(?:cod" + r"ex|fla" + r"sh)", re.IGNORECASE),
        re.compile(r"flash" + r"evangelist@gmail\.com", re.IGNORECASE),
        re.compile(r"roshi" + r"skit@gmail\.com", re.IGNORECASE),
    )
    for path in list((REPO_ROOT / "photos_mcp").glob("*.py")) + list((REPO_ROOT / "tests").glob("*.py")):
        txt = path.read_text(encoding="utf-8")
        for pat in forbidden_res:
            assert not pat.search(txt), f"Forbidden hardcoded local detail in {path.name}"
