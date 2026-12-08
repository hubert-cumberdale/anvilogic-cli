from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from anvilogic_cli import collection_verification
from anvilogic_cli.cli import app
from anvilogic_cli.collection_comparison import compare_collections
from anvilogic_cli.collection_output import COLLECTION_FILES
from anvilogic_cli.collection_verification import CollectionVerificationError
from anvilogic_cli.threat_scenarios import SCHEMA_ID, CollectionResult, write_collection

GOLDEN = Path(__file__).parent / "fixtures" / "threat_scenario_record_v1.json"
runner = CliRunner()


def _record(name: str) -> dict[str, Any]:
    record: dict[str, Any] = json.loads(GOLDEN.read_text())
    record["id"] = "synthetic-private-" + name
    record["title"] = "synthetic-private-title"
    return record


def _bundle(
    root: Path, name: str, records: list[dict[str, Any]],
    findings: list[dict[str, Any]] | None = None,
) -> Path:
    output = root / name
    write_collection(output, CollectionResult(
        records, findings or [], {"total_results": len(records)}, 1,
    ))
    return output


def _rewrite(output: Path, name: str, body: bytes) -> None:
    (output / name).write_bytes(body)
    if name != "collection_manifest.json":
        manifest_path = output / "collection_manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["artifacts"][name]["sha256"] = hashlib.sha256(body).hexdigest()
        manifest_path.write_text(json.dumps(manifest))


@pytest.mark.parametrize(
    "before_ids,after_ids,changed_ids,expected",
    [
        ((), (), (), (0, 0, 0, 0)),
        ((), ("a",), (), (1, 0, 0, 0)),
        (("a",), (), (), (0, 1, 0, 0)),
        (("a",), ("a",), (), (0, 0, 0, 1)),
        (("a",), ("b",), (), (1, 1, 0, 0)),
        (("a",), ("a",), ("a",), (0, 0, 1, 0)),
        (("a", "b", "c"), ("c", "b", "d"), ("b",), (1, 1, 1, 1)),
        (("a", "b"), ("b", "a"), (), (0, 0, 0, 2)),
    ],
)
def test_aggregate_scenario_deltas_reconcile_without_private_output(
    tmp_path: Path, before_ids: tuple[str, ...], after_ids: tuple[str, ...],
    changed_ids: tuple[str, ...], expected: tuple[int, ...],
) -> None:
    before = _bundle(tmp_path, "before", [_record(name) for name in before_ids])
    records = [_record(name) for name in after_ids]
    for name, record in zip(after_ids, records, strict=True):
        if name in changed_ids:
            record["title"] = "synthetic-private-changed-title"
    after = _bundle(tmp_path, "after", records)
    original = {
        path: (path.read_bytes(), path.stat().st_mtime_ns)
        for directory in [before, after] for path in directory.iterdir()
    }

    summary = compare_collections(before, after)

    assert summary["compared"] is True
    assert summary["record_schema"] == SCHEMA_ID
    assert summary["scope_equivalence_verified"] is False
    added, removed, changed, unchanged = expected
    assert summary["scenarios"] == {
        "added": added, "removed": removed, "changed": changed, "unchanged": unchanged,
    }
    assert summary["before"]["counts"]["scenarios"] == removed + changed + unchanged
    assert summary["after"]["counts"]["scenarios"] == added + changed + unchanged
    for label, directory in [("before", before), ("after", after)]:
        assert summary[label]["manifest_sha256"] == hashlib.sha256(
            (directory / "collection_manifest.json").read_bytes()
        ).hexdigest()
        assert summary[label]["findings_require_review"] is False
    assert "synthetic-private" not in json.dumps(summary)
    assert str(tmp_path) not in json.dumps(summary)
    assert original == {
        path: (path.read_bytes(), path.stat().st_mtime_ns)
        for directory in [before, after] for path in directory.iterdir()
    }


def test_same_bundle_compares_as_unchanged(tmp_path: Path) -> None:
    output = _bundle(tmp_path, "run", [_record("a"), _record("b")])
    summary = compare_collections(output, output)
    assert summary["scenarios"] == {"added": 0, "removed": 0, "changed": 0, "unchanged": 2}
    assert summary["before"] == summary["after"]


def test_object_key_order_is_ignored_but_array_order_is_compared(tmp_path: Path) -> None:
    record = _record("a")
    record["platforms"] = ["Windows", "Linux"]
    before = _bundle(tmp_path, "before", [record])
    reordered = dict(reversed(list(record.items())))
    after = _bundle(tmp_path, "after", [reordered])
    assert compare_collections(before, after)["scenarios"]["unchanged"] == 1

    reordered["platforms"] = ["Linux", "Windows"]
    array_changed = _bundle(tmp_path, "array-changed", [reordered])
    assert compare_collections(before, array_changed)["scenarios"]["changed"] == 1


def test_findings_are_reported_for_review_without_changing_scenario_deltas(tmp_path: Path) -> None:
    before = _bundle(tmp_path, "before", [_record("a")])
    after = _bundle(tmp_path, "after", [_record("a")], [
        {"kind": "synthetic-private-kind", "message": "synthetic-private-value"},
    ])
    summary = compare_collections(before, after)
    assert summary["scenarios"]["unchanged"] == 1
    assert summary["scenarios"]["changed"] == 0
    assert summary["before"]["findings_require_review"] is False
    assert summary["after"]["findings_require_review"] is True
    assert summary["before"]["counts"]["findings"] == 0
    assert summary["after"]["counts"]["findings"] == 1
    assert "synthetic-private" not in json.dumps(summary)


def test_comparison_reuses_the_verified_reads_and_fingerprint(tmp_path: Path, monkeypatch) -> None:
    before = _bundle(tmp_path, "before", [_record("a")])
    after = _bundle(tmp_path, "after", [_record("a")])
    original_read = collection_verification._read_artifact
    reads: set[tuple[Path, str]] = set()

    def read_once(directory: Path, name: str) -> bytes:
        key = (directory, name)
        assert key not in reads, "comparison must not reopen a verified artifact"
        reads.add(key)
        body = original_read(directory, name)
        if name in {"collection_manifest.json", "threat_scenarios.jsonl"}:
            # A later read would see different bytes and must not influence the snapshot.
            (directory / name).write_bytes(b"synthetic-private-replacement")
        return body

    expected = hashlib.sha256((before / "collection_manifest.json").read_bytes()).hexdigest()
    monkeypatch.setattr(collection_verification, "_read_artifact", read_once)
    summary = compare_collections(before, after)
    assert summary["before"]["manifest_sha256"] == expected
    assert summary["scenarios"]["unchanged"] == 1
    assert reads == {
        (directory, name) for directory in [before, after] for name in COLLECTION_FILES
    }


@pytest.mark.parametrize("side", ["before", "after"])
@pytest.mark.parametrize("failure", ["hash", "csv", "schema", "counts", "permissions"])
def test_comparison_rejects_invalid_inputs_without_partial_cli_output(
    tmp_path: Path, side: str, failure: str
) -> None:
    before = _bundle(tmp_path, "before", [_record("a")])
    after = _bundle(tmp_path, "after", [_record("a")])
    target = before if side == "before" else after
    if failure == "hash":
        (target / "collection_findings.json").write_bytes(b"synthetic-private-value")
    elif failure == "csv":
        _rewrite(target, "threat_scenario_identifiers.csv", b"synthetic-private-csv\n")
    elif failure == "schema":
        record = _record("a")
        record["title"] = ["synthetic-private-value"]
        _rewrite(target, "threat_scenarios.jsonl", json.dumps(record).encode() + b"\n")
    elif failure == "counts":
        manifest = json.loads((target / "collection_manifest.json").read_text())
        manifest["counts"]["scenarios"] = 2
        _rewrite(target, "collection_manifest.json", json.dumps(manifest).encode())
    else:
        if os.name != "posix":
            pytest.skip("POSIX permission contract")
        target.chmod(0o755)

    with pytest.raises(CollectionVerificationError):
        compare_collections(before, after)
    result = runner.invoke(app, [
        "threat-scenarios", "compare", "--before-dir", str(before), "--after-dir", str(after),
    ])
    assert result.exit_code == 6
    assert result.stdout == ""
    assert "synthetic-private" not in result.stderr


def test_comparison_cli_is_offline_and_does_not_load_config(tmp_path: Path, monkeypatch) -> None:
    before = _bundle(tmp_path, "before", [_record("a")])
    after = _bundle(tmp_path, "after", [_record("b")])

    def forbidden(*_args, **_kwargs):
        raise AssertionError("comparison must not load configuration or create transport")

    monkeypatch.setattr("anvilogic_cli.cli_threat_scenarios.load_config", forbidden)
    monkeypatch.setattr("anvilogic_cli.cli_threat_scenarios.AnvilogicClient", forbidden)
    result = runner.invoke(app, [
        "threat-scenarios", "compare", "--before-dir", str(before), "--after-dir", str(after),
    ])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == compare_collections(before, after)
    assert result.stderr == ""
