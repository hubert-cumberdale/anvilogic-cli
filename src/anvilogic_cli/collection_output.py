"""Read-only export preflight and atomic publication of a complete private run."""

from __future__ import annotations

import os
import shutil
import stat
import tempfile
from collections.abc import Mapping
from pathlib import Path

COLLECTION_FILES = (
    "threat_scenarios.jsonl",
    "threat_scenario_identifiers.csv",
    "collection_findings.json",
    "collection_manifest.json",
)


def preflight_collection_output(output_dir: Path) -> None:
    """Check an output path without creating, tightening, or deleting anything."""
    if output_dir.is_symlink():
        raise ValueError("Output directory must not be a symbolic link.")
    if output_dir.exists():
        if not output_dir.is_dir():
            raise ValueError("Output path must be a new or empty directory.")
        if any(output_dir.iterdir()):
            raise ValueError("Output directory contents already exist; choose a new run directory.")
    parent = output_dir.absolute().parent
    while not parent.exists() and not parent.is_symlink():
        parent = parent.parent
    if not parent.is_dir():
        raise ValueError("Output parent must resolve to a directory.")
    if not os.access(parent, os.W_OK | os.X_OK):
        raise ValueError("Output parent must permit directory creation and publication.")


def publish_collection(output_dir: Path, artifacts: Mapping[str, bytes]) -> None:
    """Stage the complete allowlisted set, then expose it through one directory rename."""
    if set(artifacts) != set(COLLECTION_FILES):
        raise ValueError("Collection publication requires the exact four artifact names.")
    preflight_collection_output(output_dir)
    parent = output_dir.absolute().parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    staging = Path(tempfile.mkdtemp(prefix=".anvilogic-export-", dir=parent))
    published = False
    try:
        staging.chmod(stat.S_IRWXU)
        for name in COLLECTION_FILES:
            _write_private(staging / name, artifacts[name])
        preflight_collection_output(output_dir)
        # A directory rename cannot replace a populated directory, file, or symlink. The
        # kernel performs that final emptiness check atomically with publication.
        staging.rename(output_dir)
        published = True
    finally:
        if not published:
            shutil.rmtree(staging, ignore_errors=True)


def _write_private(path: Path, body: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    descriptor = os.open(path, flags, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(body)
        handle.flush()
        os.fsync(handle.fileno())
    path.chmod(stat.S_IRUSR | stat.S_IWUSR)
