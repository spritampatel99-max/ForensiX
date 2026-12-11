"""Password-based AES-GCM vault encryption for evidence copies.

Chunked format (streaming, bounded memory):
    header: b"FXENC1" | salt(16) | iterations u32le
    chunks: nonce(12) | len u32 | ciphertext(= plaintext + 16-byte GCM tag)
Key: PBKDF2-HMAC-SHA256(password, salt, 480k iterations, 32 bytes).

Encryption always produces a *new derivative file* — originals and vault
copies are never encrypted in place by this module.
"""

from __future__ import annotations

import hashlib
import os
import struct
from pathlib import Path

MAGIC = b"FXENC1"
CHUNK = 1024 * 1024
ITERATIONS = 480_000
MIN_PASSWORD = 12


class VaultCryptoError(ValueError):
    pass


def _derive(password: str, salt: bytes) -> bytes:
    if len(password or "") < MIN_PASSWORD:
        raise VaultCryptoError(f"Password must be at least {MIN_PASSWORD} characters.")
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS, dklen=32)


def encrypt_file(source: str | Path, destination: str | Path, password: str) -> Path:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    src, dst = Path(source), Path(destination)
    if not src.is_file():
        raise VaultCryptoError("Source file not found.")
    if dst.exists():
        raise VaultCryptoError("Refusing to overwrite an existing encrypted file.")
    salt = os.urandom(16)
    aesgcm = AESGCM(_derive(password, salt))
    dst.parent.mkdir(parents=True, exist_ok=True)
    partial = dst.with_name(dst.name + ".partial")
    try:
        with src.open("rb") as fin, partial.open("wb") as fout:
            fout.write(MAGIC + salt + struct.pack("<I", ITERATIONS))
            while True:
                chunk = fin.read(CHUNK)
                if not chunk:
                    break
                nonce = os.urandom(12)
                ct = aesgcm.encrypt(nonce, chunk, MAGIC)
                fout.write(nonce + struct.pack("<I", len(ct)) + ct)
        os.replace(partial, dst)
    finally:
        if partial.exists():
            try:
                partial.unlink()
            except OSError:
                pass
    return dst


def decrypt_file(source: str | Path, destination: str | Path, password: str) -> Path:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    src, dst = Path(source), Path(destination)
    if dst.exists():
        raise VaultCryptoError("Refusing to overwrite an existing file.")
    dst.parent.mkdir(parents=True, exist_ok=True)
    partial = dst.with_name(dst.name + ".partial")
    try:
        with src.open("rb") as fin:
            header = fin.read(6 + 16 + 4)
            if len(header) < 26 or header[:6] != MAGIC:
                raise VaultCryptoError("Not a ForensiX encrypted vault file (bad header).")
            salt = header[6:22]
            aesgcm = AESGCM(_derive(password, salt))
            with partial.open("wb") as fout:
                while True:
                    nonce = fin.read(12)
                    if not nonce:
                        break
                    raw_len = fin.read(4)
                    if len(raw_len) < 4:
                        raise VaultCryptoError("Encrypted file is truncated.")
                    (length,) = struct.unpack("<I", raw_len)
                    ct = fin.read(length)
                    if len(ct) < length:
                        raise VaultCryptoError("Encrypted file is truncated.")
                    try:
                        fout.write(aesgcm.decrypt(nonce, ct, MAGIC))
                    except InvalidTag as exc:
                        raise VaultCryptoError(
                            "Decryption failed: wrong password or corrupted/tampered ciphertext."
                        ) from exc
        os.replace(partial, dst)
    finally:
        if partial.exists():
            try:
                partial.unlink()
            except OSError:
                pass
    return dst


def is_encrypted_file(path: str | Path) -> bool:
    try:
        with open(path, "rb") as handle:
            return handle.read(6) == MAGIC
    except OSError:
        return False
