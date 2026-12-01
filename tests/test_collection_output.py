from __future__ import annotations

import stat
from pathlib import Path

import pytest

from anvilogic_cli import collection_output
from anvilogic_cli.collection_output import (
    COLLECTION_FILES,
    preflight_collection_output,
    publish_collection,
)


def _artifacts() -> dict[str, bytes]:
    return {name: f"synthetic {name}".encode() for name in COLLECTION_FILES}


def test_preflight_creates_no_parent_or_run_directory(tmp_path: Path) -> None:
    preflight_collection_output(tmp_path / "missing" / "run")
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("kind", ["file", "nonempty", "symlink", "parent_file"])
def test_preflight_rejects_invalid_destinations(tmp_path: Path, kind: str) -> None:
    output = tmp_path / "run"
    if kind == "file":
        output.write_bytes(b"original")
    elif kind == "nonempty":
        output.mkdir()
        (output / "unrelated").write_bytes(b"original")
    elif kind == "symlink":
        output.symlink_to(tmp_path / "absent", target_is_directory=True)
    else:
        (tmp_path / "parent").write_bytes(b"original")
        output = tmp_path / "parent" / "run"

    with pytest.raises(ValueError):
        preflight_collection_output(output)


def test_preflight_rejects_unwritable_parent(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(collection_output.os, "access", lambda *_args: False)
    with pytest.raises(ValueError, match="permit"):
        preflight_collection_output(tmp_path / "run")


@pytest.mark.parametrize("existing", [False, True])
def test_artifacts_appear_together_with_private_permissions(
    tmp_path: Path, monkeypatch, existing: bool
) -> None:
    output = tmp_path / "run"
    if existing:
        output.mkdir()
    rename = Path.rename

    def inspect(staging: Path, destination: Path):
        assert not destination.exists() or list(destination.iterdir()) == []
        assert {path.name for path in staging.iterdir()} == set(COLLECTION_FILES)
        assert stat.S_IMODE(staging.stat().st_mode) == 0o700
        assert all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in staging.iterdir())
        return rename(staging, destination)

    monkeypatch.setattr(Path, "rename", inspect)
    publish_collection(output, _artifacts())

    assert {path.name: path.read_bytes() for path in output.iterdir()} == _artifacts()
    assert list(tmp_path.iterdir()) == [output]


@pytest.mark.parametrize("failure", [OSError, KeyboardInterrupt])
@pytest.mark.parametrize("existing", [False, True])
def test_failed_publication_leaves_no_partial_run(
    tmp_path: Path, monkeypatch, failure, existing: bool
) -> None:
    output = tmp_path / "run"
    if existing:
        output.mkdir()
    write = collection_output._write_private
    written = 0

    def fail_during_write(path: Path, body: bytes):
        nonlocal written
        write(path, body)
        written += 1
        if written == 2:
            raise failure("synthetic interrupted write")

    monkeypatch.setattr(collection_output, "_write_private", fail_during_write)
    with pytest.raises(failure):
        publish_collection(output, _artifacts())

    assert output.exists() == existing
    assert list(output.iterdir()) == [] if existing else not output.exists()
    assert list(tmp_path.iterdir()) == ([output] if existing else [])


@pytest.mark.parametrize("kind", ["directory", "file", "symlink"])
def test_atomic_rename_preserves_a_concurrent_destination(
    tmp_path: Path, monkeypatch, kind: str
) -> None:
    output = tmp_path / "run"
    rename = Path.rename

    def race(staging: Path, destination: Path):
        if kind == "directory":
            destination.mkdir()
            (destination / "other-writer").write_bytes(b"original")
        elif kind == "file":
            destination.write_bytes(b"original")
        else:
            destination.symlink_to(tmp_path / "absent", target_is_directory=True)
        return rename(staging, destination)

    monkeypatch.setattr(Path, "rename", race)
    with pytest.raises(OSError):
        publish_collection(output, _artifacts())

    if kind == "directory":
        assert (output / "other-writer").read_bytes() == b"original"
        assert {path.name for path in output.iterdir()} == {"other-writer"}
    elif kind == "file":
        assert output.read_bytes() == b"original"
    else:
        assert output.is_symlink()
    assert list(tmp_path.iterdir()) == [output]


def test_interrupt_after_atomic_rename_keeps_a_complete_run(tmp_path: Path, monkeypatch) -> None:
    output = tmp_path / "run"
    rename = Path.rename

    def committed_interrupt(staging: Path, destination: Path):
        rename(staging, destination)
        raise KeyboardInterrupt

    monkeypatch.setattr(Path, "rename", committed_interrupt)
    with pytest.raises(KeyboardInterrupt):
        publish_collection(output, _artifacts())

    assert {path.name: path.read_bytes() for path in output.iterdir()} == _artifacts()
    assert list(tmp_path.iterdir()) == [output]


def test_unsupported_atomic_publication_has_no_partial_fallback(
    tmp_path: Path, monkeypatch
) -> None:
    def unsupported(*_args):
        raise OSError("synthetic unsupported filesystem")

    monkeypatch.setattr(Path, "rename", unsupported)
    with pytest.raises(OSError, match="unsupported"):
        publish_collection(tmp_path / "run", _artifacts())
    assert list(tmp_path.iterdir()) == []
