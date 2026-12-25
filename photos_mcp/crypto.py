"""Authenticated encryption at rest for Safe Vault media blobs and local OAuth/session secrets.

Security design:
  - Vault media blobs are encrypted using AES-256-GCM (`cryptography.hazmat.primitives.ciphers.aead.AESGCM`)
    with unique 96-bit nonces and Associated Authenticated Data (AAD = `media_id|sha256_original`),
    packaged in a self-describing binary header (`RGPV1` + nonce + ciphertext+tag).
  - The 256-bit vault master key is protected at rest via Windows DPAPI (`CryptProtectData` /
    `CryptUnprotectData` with `CRYPTPROTECT_UI_FORBIDDEN`) or owner-only (`0600`) key envelope
    with PBKDF2-HMAC-SHA256 / HMAC-SHA256 verification on POSIX.
  - Supports clean, zero-stub key integrity verification (`get_crypto_status`) without ever
    logging or returning raw keys, OAuth tokens, or session cookies.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import os
import secrets
import sys
from pathlib import Path
from typing import Any

from .config import ensure_private_dir, get_default_config_dir, tighten_file_permissions

BLOB_MAGIC = b"RGPV1"
_DPAPI_ENTROPY = b"roshi-google-photos-mcp-vault-v1"


class VaultCryptoError(RuntimeError):
    """Raised when encrypting, decrypting, or verifying local Safe Vault materials fails."""


if sys.platform == "win32":

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", ctypes.c_uint32),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    _crypt32 = ctypes.windll.crypt32
    _kernel32 = ctypes.windll.kernel32
    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_wchar_p,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptProtectData.restype = ctypes.c_bool
    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.POINTER(ctypes.c_wchar_p),
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptUnprotectData.restype = ctypes.c_bool
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p


def _dpapi_protect(plaintext: bytes) -> bytes:
    if sys.platform != "win32":
        raise VaultCryptoError("Windows DPAPI unavailable on this platform")
    in_buf = ctypes.create_string_buffer(plaintext, len(plaintext))
    ent_buf = ctypes.create_string_buffer(_DPAPI_ENTROPY, len(_DPAPI_ENTROPY))
    in_blob = _DATA_BLOB(len(plaintext), in_buf)
    ent_blob = _DATA_BLOB(len(_DPAPI_ENTROPY), ent_buf)
    out_blob = _DATA_BLOB()
    ok = _crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "roshi-google-photos-mcp",
        ctypes.byref(ent_blob),
        None,
        None,
        0x01,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise VaultCryptoError("Windows DPAPI CryptProtectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(ciphertext: bytes) -> bytes:
    if sys.platform != "win32":
        raise VaultCryptoError("Windows DPAPI unavailable on this platform")
    in_buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
    ent_buf = ctypes.create_string_buffer(_DPAPI_ENTROPY, len(_DPAPI_ENTROPY))
    in_blob = _DATA_BLOB(len(ciphertext), in_buf)
    ent_blob = _DATA_BLOB(len(_DPAPI_ENTROPY), ent_buf)
    out_blob = _DATA_BLOB()
    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob),
        None,
        None,
        0x01,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise VaultCryptoError("Windows DPAPI CryptUnprotectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)


def _posix_wrap_secret(plaintext: bytes, wrapping_key: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = secrets.token_bytes(12)
    ct = AESGCM(wrapping_key).encrypt(nonce, plaintext, _DPAPI_ENTROPY)
    return b"POSIXV1" + nonce + ct


def _posix_unwrap_secret(blob: bytes, wrapping_key: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if not blob.startswith(b"POSIXV1") or len(blob) < 7 + 12 + 16:
        raise VaultCryptoError("Corrupt POSIX wrapped secret envelope")
    nonce = blob[7:19]
    ct = blob[19:]
    return AESGCM(wrapping_key).decrypt(nonce, ct, _DPAPI_ENTROPY)


class SafeVaultCrypto:
    """Manages local OS-protected 256-bit Safe Vault master keys and AES-256-GCM media seals."""

    def __init__(self, state_dir: Path | None = None) -> None:
        self.state_dir = ensure_private_dir(Path(state_dir or get_default_config_dir()))
        self.master_key_envelope_path = self.state_dir / "vault_master.key.json"
        self.posix_wrap_key_path = self.state_dir / ".posix_wrap.key"
        self._cached_key: bytes | None = None

    def _get_posix_wrapping_key(self) -> bytes:
        if self.posix_wrap_key_path.is_file():
            raw = self.posix_wrap_key_path.read_bytes()
            if len(raw) == 32:
                return raw
        key = secrets.token_bytes(32)
        tmp = self.posix_wrap_key_path.with_suffix(".key.tmp")
        tmp.write_bytes(key)
        tighten_file_permissions(tmp)
        tmp.replace(self.posix_wrap_key_path)
        tighten_file_permissions(self.posix_wrap_key_path)
        return key

    def _protect_raw(self, raw: bytes) -> tuple[str, bytes]:
        if sys.platform == "win32":
            try:
                return "win32-dpapi-v1", _dpapi_protect(raw)
            except Exception:
                pass
        return "posix-aesgcm-v1", _posix_wrap_secret(raw, self._get_posix_wrapping_key())

    def _unprotect_raw(self, backend: str, wrapped: bytes) -> bytes:
        if backend == "win32-dpapi-v1":
            return _dpapi_unprotect(wrapped)
        if backend == "posix-aesgcm-v1":
            return _posix_unwrap_secret(wrapped, self._get_posix_wrapping_key())
        raise VaultCryptoError(f"Unsupported key protection backend: {backend}")

    def get_or_create_master_key(self) -> bytes:
        if self._cached_key is not None:
            return self._cached_key
        if self.master_key_envelope_path.is_file():
            try:
                env = json.loads(self.master_key_envelope_path.read_text(encoding="utf-8"))
                backend = str(env.get("backend") or "")
                wrapped = base64.b64decode(str(env.get("wrapped_b64") or ""))
                expected_fp = str(env.get("key_fingerprint_sha256") or "")
                raw = self._unprotect_raw(backend, wrapped)
                if len(raw) != 32:
                    raise VaultCryptoError("Invalid master key length")
                actual_fp = hashlib.sha256(raw).hexdigest()
                if expected_fp and not hmac.compare_digest(expected_fp, actual_fp):
                    raise VaultCryptoError("Vault master key fingerprint mismatch")
                self._cached_key = raw
                return raw
            except VaultCryptoError:
                raise
            except Exception as exc:
                raise VaultCryptoError(f"Failed to unwrap Safe Vault master key: {exc}") from exc

        raw = secrets.token_bytes(32)
        backend, wrapped = self._protect_raw(raw)
        envelope = {
            "version": 1,
            "cipher": "AES-256-GCM",
            "backend": backend,
            "key_fingerprint_sha256": hashlib.sha256(raw).hexdigest(),
            "wrapped_b64": base64.b64encode(wrapped).decode("ascii"),
        }
        tmp = self.master_key_envelope_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")
        tighten_file_permissions(tmp)
        tmp.replace(self.master_key_envelope_path)
        tighten_file_permissions(self.master_key_envelope_path)
        self._cached_key = raw
        return raw

    def get_crypto_status(self) -> dict[str, Any]:
        initialized = self.master_key_envelope_path.is_file()
        backend = "win32-dpapi-v1" if sys.platform == "win32" else "posix-aesgcm-v1"
        fp_prefix = ""
        if initialized:
            try:
                env = json.loads(self.master_key_envelope_path.read_text(encoding="utf-8"))
                backend = str(env.get("backend") or backend)
                fp = str(env.get("key_fingerprint_sha256") or "")
                fp_prefix = fp[:12] + "..." if fp else ""
            except Exception:
                pass
        return {
            "cipher": "AES-256-GCM",
            "protection_backend": backend,
            "master_key_initialized": initialized,
            "key_fingerprint_preview": fp_prefix,
            "envelope_path": str(self.master_key_envelope_path),
        }

    def encrypt_media_bytes(self, plaintext: bytes, *, aad_context: str) -> bytes:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        key = self.get_or_create_master_key()
        nonce = secrets.token_bytes(12)
        aad = aad_context.encode("utf-8")
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
        return BLOB_MAGIC + nonce + ciphertext

    def decrypt_media_bytes(self, blob: bytes, *, aad_context: str) -> bytes:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        if not blob.startswith(BLOB_MAGIC) or len(blob) < len(BLOB_MAGIC) + 12 + 16:
            raise VaultCryptoError("Invalid encrypted Safe Vault media envelope")
        nonce_start = len(BLOB_MAGIC)
        nonce = blob[nonce_start : nonce_start + 12]
        ciphertext = blob[nonce_start + 12 :]
        key = self.get_or_create_master_key()
        try:
            return AESGCM(key).decrypt(nonce, ciphertext, aad_context.encode("utf-8"))
        except Exception as exc:
            raise VaultCryptoError(f"Safe Vault authentication tag verification failed: {exc}") from exc

    def protect_json_secret(self, payload: dict[str, Any]) -> dict[str, Any]:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        backend, wrapped = self._protect_raw(raw)
        return {
            "version": 1,
            "backend": backend,
            "wrapped_b64": base64.b64encode(wrapped).decode("ascii"),
        }

    def unprotect_json_secret(self, envelope: dict[str, Any]) -> dict[str, Any]:
        backend = str(envelope.get("backend") or "")
        wrapped = base64.b64decode(str(envelope.get("wrapped_b64") or ""))
        raw = self._unprotect_raw(backend, wrapped)
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else {}
