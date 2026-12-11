"""HMAC signing for manifests/reports and custody-head anchoring.

Signing key resolution (in order): FORENSIX_SIGNING_KEY env var, else a local
key file under storage/ (0600 where supported).  HMAC proves the file was
produced by an installation holding the key and has not changed since — it is
not a qualified electronic signature.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any

import config
from core.timeutil import iso_utc, utcnow

KEY_FILE = config.STORAGE_DIR / ".signing_key"


def _load_or_create_key() -> bytes:
    env = os.environ.get("FORENSIX_SIGNING_KEY", "").strip()
    if env:
        return env.encode("utf-8")
    KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    if KEY_FILE.exists():
        return KEY_FILE.read_bytes().strip()
    key = base64.urlsafe_b64encode(os.urandom(32))
    KEY_FILE.write_bytes(key)
    try:
        KEY_FILE.chmod(0o600)
    except OSError:
        pass
    return key


def key_fingerprint() -> str:
    return hashlib.sha256(_load_or_create_key()).hexdigest()[:16]


def sign_bytes(data: bytes) -> str:
    return hmac.new(_load_or_create_key(), data, hashlib.sha256).hexdigest()


def verify_bytes(data: bytes, signature: str) -> bool:
    return hmac.compare_digest(sign_bytes(data), (signature or "").strip().lower())


def sign_file(path: str | Path) -> Path:
    target = Path(path)
    data = target.read_bytes()
    sig_path = target.with_name(target.name + ".sig.json")
    payload = {
        "file": target.name,
        "sha256": hashlib.sha256(data).hexdigest(),
        "hmac_sha256": sign_bytes(data),
        "key_fingerprint": key_fingerprint(),
        "signed_at_utc": iso_utc(utcnow()),
        "algorithm": "HMAC-SHA256 (local installation key; not a qualified e-signature)",
    }
    sig_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return sig_path


def verify_signed_file(path: str | Path, sig_path: str | Path | None = None) -> dict[str, Any]:
    target = Path(path)
    sig = Path(sig_path) if sig_path else target.with_name(target.name + ".sig.json")
    if not sig.exists():
        return {"valid": False, "error": "Signature sidecar not found."}
    payload = json.loads(sig.read_text(encoding="utf-8"))
    data = target.read_bytes()
    digest_ok = hashlib.sha256(data).hexdigest() == payload.get("sha256")
    mac_ok = verify_bytes(data, payload.get("hmac_sha256", ""))
    return {
        "valid": bool(digest_ok and mac_ok),
        "digest_ok": digest_ok,
        "signature_ok": mac_ok,
        "key_fingerprint": payload.get("key_fingerprint"),
        "signed_at_utc": payload.get("signed_at_utc"),
        "error": "" if (digest_ok and mac_ok) else "Digest or HMAC mismatch — file changed after signing or key differs.",
    }


def build_anchor(chain_heads: dict[str, str], note: str = "") -> dict[str, Any]:
    """Anchor = signed snapshot of custody/audit head hashes at a point in time."""
    payload_core = {"heads": chain_heads, "created_at_utc": iso_utc(utcnow()), "note": note}
    canonical = json.dumps(payload_core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        **payload_core,
        "anchor_hmac_sha256": sign_bytes(canonical),
        "key_fingerprint": key_fingerprint(),
        "app": f"{config.APP_NAME} v{config.VERSION}",
        "meaning": (
            "If this anchor is stored separately, later alteration of the local "
            "database custody/audit heads becomes detectable. It does not prevent alteration."
        ),
    }


def verify_anchor(anchor: dict[str, Any]) -> bool:
    core = {"heads": anchor.get("heads", {}), "created_at_utc": anchor.get("created_at_utc"), "note": anchor.get("note", "")}
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.compare_digest(sign_bytes(canonical), str(anchor.get("anchor_hmac_sha256", "")))
