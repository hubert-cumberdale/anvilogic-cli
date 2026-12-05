from __future__ import annotations

import stat
import tempfile

import pytest

from anvilogic_cli.io import (
    load_json_input,
    parse_headers,
    parse_pairs,
    response_bytes_and_format,
    write_output,
)


def test_json_input_is_strict() -> None:
    assert load_json_input('{"ok": true}', None) == {"ok": True}
    with pytest.raises(ValueError, match="line 1"):
        load_json_input("{", None)
    with pytest.raises(ValueError, match="non-finite"):
        load_json_input('{"score": NaN}', None)
    with pytest.raises(ValueError, match="duplicate"):
        load_json_input('{"score": 1, "score": 2}', None)


def test_parse_pairs_preserves_repeated_query_keys() -> None:
    assert parse_pairs(["tag=one", "tag=two"]) == [("tag", "one"), ("tag", "two")]


def test_parse_headers_rejects_duplicates_case_insensitively() -> None:
    with pytest.raises(ValueError, match="Duplicate"):
        parse_headers(["X-Test: one", "x-test: two"])


def test_response_json_is_pretty_and_deterministic() -> None:
    body, selected = response_bytes_and_format(b'{"b":2,"a":1}', "application/json", "auto")

    assert selected == "json"
    assert body == b'{\n  "a": 1,\n  "b": 2\n}\n'


def test_write_output_is_private_and_refuses_overwrite(tmp_path) -> None:
    path = tmp_path / "response.json"
    write_output(path, b"first")

    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    with pytest.raises(ValueError, match="already exists"):
        write_output(path, b"second")
    write_output(path, b"second", force=True)
    assert path.read_bytes() == b"second"


def test_write_output_preserves_a_concurrent_destination(tmp_path, monkeypatch) -> None:
    path = tmp_path / "response.json"
    original_mkstemp = tempfile.mkstemp

    def competing_writer(*args, **kwargs):
        path.write_bytes(b"concurrent output")
        return original_mkstemp(*args, **kwargs)

    monkeypatch.setattr("anvilogic_cli.io.tempfile.mkstemp", competing_writer)

    with pytest.raises(ValueError, match="already exists"):
        write_output(path, b"replacement")

    assert path.read_bytes() == b"concurrent output"
    assert list(tmp_path.iterdir()) == [path]


def test_failed_forced_output_preserves_existing_file(tmp_path, monkeypatch) -> None:
    path = tmp_path / "response.json"
    path.write_bytes(b"original output")

    def fail_replace(*_args, **_kwargs):
        raise OSError("synthetic publication failure")

    monkeypatch.setattr(type(path), "replace", fail_replace)

    with pytest.raises(OSError, match="publication failure"):
        write_output(path, b"replacement", force=True)

    assert path.read_bytes() == b"original output"
    assert list(tmp_path.iterdir()) == [path]


def test_write_output_refuses_dangling_symlink_without_force(tmp_path) -> None:
    path = tmp_path / "response.json"
    target = tmp_path / "missing.json"
    path.symlink_to(target)

    with pytest.raises(ValueError, match="already exists"):
        write_output(path, b"replacement")

    assert path.is_symlink()
    assert not target.exists()


def test_new_output_fails_closed_without_hard_link_support(tmp_path, monkeypatch) -> None:
    path = tmp_path / "response.json"

    def unsupported(*_args, **_kwargs):
        raise OSError("synthetic unsupported filesystem")

    monkeypatch.setattr("anvilogic_cli.io.os.link", unsupported)

    with pytest.raises(OSError, match="unsupported filesystem"):
        write_output(path, b"private output")

    assert list(tmp_path.iterdir()) == []


def test_forced_output_replaces_symlink_without_changing_its_target(tmp_path) -> None:
    path = tmp_path / "response.json"
    target = tmp_path / "original.json"
    target.write_bytes(b"original target")
    path.symlink_to(target)

    write_output(path, b"replacement", force=True)

    assert not path.is_symlink()
    assert path.read_bytes() == b"replacement"
    assert target.read_bytes() == b"original target"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
