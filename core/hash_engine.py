"""Streaming cryptographic hashing.

Forensic rules implemented here:

* files are only ever opened ``rb`` – evidence is never modified;
* reads happen in fixed-size chunks so multi-gigabyte files never fill RAM;
* size and mtime are sampled before and after hashing; a change during the
  read is reported instead of silently producing a digest;
* SHA-256 / SHA-512 are the supported integrity algorithms, MD5 / SHA-1 are
  available **only** for legacy comparison and are labelled as weak.
"""

from __future__ import annotations

import hashlib
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Sequence

import config

STRONG_ALGORITHMS = ("sha256", "sha512")
LEGACY_ALGORITHMS = ("sha1", "md5")
SUPPORTED_ALGORITHMS = STRONG_ALGORITHMS + LEGACY_ALGORITHMS

ALGORITHM_NOTES = {
    "sha256": "Recommended for evidence integrity (256-bit).",
    "sha512": "Strong 512-bit digest; larger output than SHA-256.",
    "sha1": "Legacy comparison only — collision attacks are practical. Not integrity assurance.",
    "md5": "Legacy comparison only — collisions are trivial. Not integrity assurance.",
}

ProgressCallback = Callable[[int, int], None]  # (bytes_done, total_bytes)
CancelCallback = Callable[[], bool]


@dataclass
class HashOutcome:
    path: str
    size: int = 0
    digests: dict[str, str] = field(default_factory=dict)
    duration_ms: int = 0
    status: str = "ok"  # ok | missing | inaccessible | changed | cancelled | error
    error: str = ""
    actual_size_after: int | None = None

    @property
    def ok(self) -> bool:
        return self.status == "ok"

    def digest(self, algorithm: str) -> str | None:
        return self.digests.get(algorithm.lower())

    @property
    def explained_status(self) -> str:
        return {
            "ok": "Hash calculated successfully.",
            "missing": "File does not exist at the recorded location.",
            "inaccessible": "File exists but could not be opened (permissions or lock).",
            "changed": "File size or modification time changed while hashing — digest not trustworthy.",
            "cancelled": "Hashing was cancelled by the operator.",
            "error": "Unexpected error while reading the file.",
        }.get(self.status, self.status)


def _open_hasher(algorithms: Sequence[str]) -> dict[str, "hashlib._Hash"]:  # type: ignore[name-defined]
    hashers = {}
    for name in algorithms:
        key = name.lower()
        if key not in SUPPORTED_ALGORITHMS:
            raise ValueError(f"Unsupported hash algorithm: {name}")
        hashers[key] = hashlib.new(key)
    return hashers


def hash_file(
    path: str | Path,
    algorithms: Sequence[str] = ("sha256",),
    *,
    chunk_size: int = config.HASH_CHUNK_SIZE,
    progress_cb: ProgressCallback | None = None,
    cancel_cb: CancelCallback | None = None,
) -> HashOutcome:
    """Hash a file in streaming mode with integrity and cancellation checks."""
    file_path = Path(path)
    started = time.perf_counter()
    outcome = HashOutcome(path=str(file_path))

    try:
        if not file_path.exists():
            outcome.status = "missing"
            outcome.error = "File not found."
            return outcome
        if not file_path.is_file():
            outcome.status = "inaccessible"
            outcome.error = "Path is not a regular file."
            return outcome
        stat_before = file_path.stat()
        outcome.size = stat_before.st_size
    except PermissionError as exc:
        outcome.status = "inaccessible"
        outcome.error = f"Permission denied: {exc.strerror or exc}"
        return outcome
    except OSError as exc:
        outcome.status = "error"
        outcome.error = f"Could not read file attributes: {exc}"
        return outcome

    hashers = _open_hasher(algorithms)
    read_bytes = 0
    try:
        with file_path.open("rb") as handle:
            while True:
                if cancel_cb is not None and cancel_cb():
                    outcome.status = "cancelled"
                    outcome.error = "Cancelled by operator."
                    return outcome
                chunk = handle.read(chunk_size)
                if not chunk:
                    break
                for hasher in hashers.values():
                    hasher.update(chunk)
                read_bytes += len(chunk)
                if progress_cb is not None:
                    progress_cb(read_bytes, outcome.size)
    except PermissionError as exc:
        outcome.status = "inaccessible"
        outcome.error = f"Permission denied while reading: {exc.strerror or exc}"
        return outcome
    except OSError as exc:
        outcome.status = "error"
        outcome.error = f"I/O error while reading: {exc}"
        return outcome
    finally:
        outcome.duration_ms = int((time.perf_counter() - started) * 1000)

    try:
        stat_after = file_path.stat()
        outcome.actual_size_after = stat_after.st_size
        modified = (
            stat_after.st_size != stat_before.st_size
            or stat_after.st_mtime_ns != stat_before.st_mtime_ns
            or read_bytes != stat_before.st_size
        )
    except OSError:
        modified = True

    outcome.digests = {name: hasher.hexdigest() for name, hasher in hashers.items()}
    if modified:
        outcome.status = "changed"
        outcome.error = "File changed while it was being hashed. The digest may be inconsistent."
    else:
        outcome.status = "ok"
    return outcome


def hash_bytes(data: bytes, algorithms: Sequence[str] = ("sha256",)) -> dict[str, str]:
    result = {}
    for name in algorithms:
        key = name.lower()
        if key not in SUPPORTED_ALGORITHMS:
            raise ValueError(f"Unsupported hash algorithm: {name}")
        result[key] = hashlib.new(key, data).hexdigest()
    return result


def compare_digests(first: str, second: str) -> str:
    """Return ``match``, ``mismatch`` or ``invalid`` with a plain explanation."""
    first_norm, second_norm = (first or "").strip().lower(), (second or "").strip().lower()
    if not first_norm or not second_norm:
        return "invalid"
    if len(first_norm) != len(second_norm):
        return "mismatch"
    return "match" if first_norm == second_norm else "mismatch"


def verify_file(path: str | Path, expected_sha256: str, **kwargs) -> HashOutcome:
    outcome = hash_file(path, ("sha256",), **kwargs)
    if outcome.ok and outcome.digest("sha256") != (expected_sha256 or "").lower():
        outcome.status = "changed"
        outcome.error = "SHA-256 digest does not match the recorded evidence hash."
    return outcome


def folder_manifest(
    folder: str | Path,
    algorithms: Sequence[str] = ("sha256",),
    *,
    recursive: bool = True,
    cancel_cb: CancelCallback | None = None,
    workers: int = 1,
) -> list[HashOutcome]:
    """Hash every regular file under a folder, without following symlinks.

    `workers > 1` hashes independent files in parallel; output order always
    matches the sorted input order so manifests stay reproducible.
    """
    root = Path(folder)
    if not root.is_dir():
        raise NotADirectoryError(f"Not a directory: {root}")
    walker: Iterable[Path] = root.rglob("*") if recursive else root.glob("*")
    candidates: list[Path] = []
    for candidate in sorted(walker, key=lambda p: str(p).lower()):
        if cancel_cb is not None and cancel_cb():
            break
        try:
            if candidate.is_symlink() or not candidate.is_file():
                continue
        except OSError:
            continue
        candidates.append(candidate)
    if workers and workers > 1 and len(candidates) > 1:
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=workers) as pool:
            return list(pool.map(lambda p: hash_file(p, algorithms), candidates))
    return [hash_file(c, algorithms) for c in candidates]


def manifest_text(entries: list[HashOutcome], algorithm: str = "sha256") -> str:
    """Produce a GNU-coreutils compatible ``sha256sum``-style manifest."""
    lines = []
    for entry in entries:
        digest = entry.digest(algorithm) or ""
        relative = Path(entry.path).as_posix()
        lines.append(f"{digest}  {relative}")
    return "\n".join(lines) + ("\n" if lines else "")


def file_is_readable(path: str | Path) -> bool:
    try:
        with open(path, "rb") as handle:
            handle.read(1)
        return True
    except OSError:
        return False


def sha256_of_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def quick_fingerprint(path: str | Path) -> dict[str, object]:
    """Cheap pre-import fingerprint used to detect mid-import changes."""
    stat = os.stat(path)
    return {"size": stat.st_size, "mtime_ns": stat.st_mtime_ns, "readable": file_is_readable(path)}
