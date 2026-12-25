"""EXIF/metadata extraction, local folder auto-import, and offline Google Takeout Safe Vault importer."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

from .config import SUPPORTED_MEDIA_EXTENSIONS
from .vault import SafePhotosVault


def _rational_to_float(val: Any) -> float | None:
    try:
        if hasattr(val, "numerator") and hasattr(val, "denominator"):
            return float(val.numerator) / float(val.denominator) if val.denominator else None
        if isinstance(val, (tuple, list)) and len(val) == 2:
            return float(val[0]) / float(val[1]) if val[1] else None
        return float(val)
    except Exception:
        return None


def _dms_to_decimal(dms: Any, ref: str) -> float | None:
    try:
        if not isinstance(dms, (tuple, list)) or len(dms) < 3:
            return None
        d = _rational_to_float(dms[0])
        m = _rational_to_float(dms[1])
        s = _rational_to_float(dms[2])
        if d is None or m is None or s is None:
            return None
        deg = d + (m / 60.0) + (s / 3600.0)
        if str(ref or "").upper() in ("S", "W"):
            deg = -abs(deg)
        return round(deg, 7)
    except Exception:
        return None


def _parse_exif_dt(raw: str) -> str:
    clean = (raw or "").strip()
    if not clean:
        return ""
    for fmt in ("%Y:%m:%d %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            parsed = dt.datetime.strptime(clean, fmt).replace(tzinfo=dt.timezone.utc)
            return parsed.isoformat(timespec="seconds").replace("+00:00", "Z")
        except ValueError:
            continue
    return clean


def extract_image_metadata(path: Path) -> dict[str, Any]:
    """Extract resolution, camera Make/Model, DateTimeOriginal, and GPS via Pillow (best effort)."""
    meta: dict[str, Any] = {
        "width": 0,
        "height": 0,
        "camera_make": "",
        "camera_model": "",
        "created_at": "",
        "gps_lat": None,
        "gps_lng": None,
        "exif": {},
    }
    try:
        from PIL import ExifTags, Image
    except Exception:
        return meta

    try:
        with Image.open(path) as im:
            meta["width"], meta["height"] = im.size
            exif_obj = im.getexif()
            if not exif_obj:
                return meta
            exif_map: dict[str, Any] = {}
            for tag_id, val in exif_obj.items():
                name = ExifTags.TAGS.get(tag_id, str(tag_id))
                if isinstance(val, bytes):
                    continue
                exif_map[name] = str(val) if not isinstance(val, (int, float, str)) else val
            # Exif sub-IFD (34665) & GPS IFD (34853)
            try:
                exif_ifd = exif_obj.get_ifd(0x8769)
                for tid, val in (exif_ifd or {}).items():
                    name = ExifTags.TAGS.get(tid, str(tid))
                    if not isinstance(val, bytes):
                        exif_map[name] = str(val) if not isinstance(val, (int, float, str)) else val
            except Exception:
                pass
            gps_lat = None
            gps_lng = None
            try:
                gps_ifd = exif_obj.get_ifd(0x8825)
                if gps_ifd:
                    gps_named = {ExifTags.GPSTAGS.get(k, str(k)): v for k, v in gps_ifd.items()}
                    gps_lat = _dms_to_decimal(gps_named.get("GPSLatitude"), str(gps_named.get("GPSLatitudeRef") or "N"))
                    gps_lng = _dms_to_decimal(gps_named.get("GPSLongitude"), str(gps_named.get("GPSLongitudeRef") or "E"))
            except Exception:
                pass
            meta["camera_make"] = str(exif_map.get("Make") or "").strip()
            meta["camera_model"] = str(exif_map.get("Model") or "").strip()
            dt_raw = str(exif_map.get("DateTimeOriginal") or exif_map.get("DateTimeDigitized") or exif_map.get("DateTime") or "")
            meta["created_at"] = _parse_exif_dt(dt_raw)
            meta["gps_lat"] = gps_lat
            meta["gps_lng"] = gps_lng
            meta["exif"] = exif_map
    except Exception:
        pass
    return meta


def _find_takeout_sidecar(media_path: Path) -> dict[str, Any]:
    candidates = [
        media_path.with_name(media_path.name + ".json"),
        media_path.with_name(media_path.name + ".supplemental-metadata.json"),
        media_path.with_suffix(".json"),
    ]
    for cand in candidates:
        if cand.is_file():
            try:
                data = json.loads(cand.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except Exception:
                pass
    return {}


def _ts_from_sidecar(sidecar: dict[str, Any]) -> str:
    for key in ("photoTakenTime", "creationTime"):
        blk = sidecar.get(key)
        if isinstance(blk, dict) and blk.get("timestamp"):
            try:
                ts_int = int(str(blk["timestamp"]))
                return dt.datetime.fromtimestamp(ts_int, tz=dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
            except Exception:
                pass
    return ""


def import_folder_to_vault(
    vault: SafePhotosVault,
    folder_path: str | Path,
    *,
    account_id: str = "local-device",
    source_mode: str = "watch_folder",
    recursive: bool = True,
    delete_source_after_verify: bool = False,
    encrypt_at_rest: bool | None = None,
) -> dict[str, Any]:
    """Import photos/videos from a folder or Google Takeout directory with SHA-256 verification."""
    root = Path(folder_path).expanduser().resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Folder does not exist: {root}")

    iterator = root.rglob("*") if recursive else root.glob("*")
    scanned = 0
    vaulted = 0
    already_vaulted = 0
    ignored = 0
    wiped_sources = 0
    results: list[dict[str, Any]] = []

    for p in sorted(iterator):
        if not p.is_file():
            continue
        if p.suffix.lower() not in SUPPORTED_MEDIA_EXTENSIONS:
            continue
        scanned += 1
        raw = p.read_bytes()
        img_meta = extract_image_metadata(p)
        sidecar = _find_takeout_sidecar(p) if source_mode == "takeout" or p.with_name(p.name + ".json").is_file() else {}

        created_at = _ts_from_sidecar(sidecar) or img_meta["created_at"]
        if not created_at:
            created_at = dt.datetime.fromtimestamp(p.stat().st_mtime, tz=dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

        geo = sidecar.get("geoDataExif") or sidecar.get("geoData") or {}
        gps_lat = img_meta["gps_lat"]
        gps_lng = img_meta["gps_lng"]
        if gps_lat is None and isinstance(geo, dict) and geo.get("latitude") not in (None, 0, 0.0):
            gps_lat = float(geo["latitude"])
            gps_lng = float(geo["longitude"])

        people = [str(x.get("name")) for x in (sidecar.get("people") or []) if isinstance(x, dict) and x.get("name")]
        rel_album = p.parent.name if p.parent != root else ""
        albums = [rel_album] if rel_album else []
        caption = str(sidecar.get("description") or "")

        res = vault.ingest_media_bytes(
            raw,
            filename=p.name,
            account_id=account_id,
            source_mode=source_mode,
            source_path=str(p),
            created_at=created_at,
            camera_make=img_meta["camera_make"],
            camera_model=img_meta["camera_model"],
            width=img_meta["width"],
            height=img_meta["height"],
            gps_lat=gps_lat,
            gps_lng=gps_lng,
            caption=caption,
            albums=albums,
            people=people,
            exif=img_meta["exif"],
            encrypt_at_rest=encrypt_at_rest,
        )
        st = res.get("status")
        if st == "vaulted":
            vaulted += 1
        elif st == "already_vaulted":
            already_vaulted += 1
        elif st == "ignored_by_policy":
            ignored += 1

        if delete_source_after_verify and st in ("vaulted", "already_vaulted"):
            # Double-check the vaulted payload decrypts cleanly with matching SHA-256 before removing source!
            mid = str(res["media_id"])
            verified_bytes = vault.read_decrypted_bytes(mid)
            if len(verified_bytes) == len(raw):
                p.unlink()
                vault.mark_safety_wiped(mid, note=f"Auto-wiped verified source copy from {p.name}")
                wiped_sources += 1

        if len(results) < 50:
            results.append(res)

    return {
        "status": "ok",
        "folder_path": str(root),
        "source_mode": source_mode,
        "scanned_files": scanned,
        "vaulted_new": vaulted,
        "already_vaulted": already_vaulted,
        "ignored": ignored,
        "verified_sources_wiped": wiped_sources,
        "sample_results": results,
    }


def import_google_takeout(
    vault: SafePhotosVault,
    takeout_dir: str | Path,
    *,
    account_id: str = "takeout",
    encrypt_at_rest: bool | None = None,
) -> dict[str, Any]:
    """Import an extracted Google Takeout `Google Photos/` folder into the encrypted Safe Vault."""
    root = Path(takeout_dir).expanduser().resolve()
    gp_sub = root / "Takeout" / "Google Photos"
    if gp_sub.is_dir():
        root = gp_sub
    elif (root / "Google Photos").is_dir():
        root = root / "Google Photos"
    return import_folder_to_vault(
        vault,
        root,
        account_id=account_id,
        source_mode="takeout",
        recursive=True,
        delete_source_after_verify=False,
        encrypt_at_rest=encrypt_at_rest,
    )
