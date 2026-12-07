from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
from typing import Any

import pytest

from anvilogic_cli import collection_verification
from anvilogic_cli.collection_output import COLLECTION_FILES
from anvilogic_cli.collection_verification import CollectionVerificationError, verify_collection
from anvilogic_cli.threat_scenarios import CollectionResult, write_collection

GOLDEN = Path(__file__).parent / "fixtures" / "threat_scenario_record_v1.json"


def _bundle(tmp_path: Path, *, empty: bool = False, findings: bool = False) -> Path:
    record = json.loads(GOLDEN.read_text())
    output = tmp_path / "run"
    write_collection(output, CollectionResult(
        [] if empty else [record],
        [{"kind": "synthetic", "message": "synthetic-private-finding"}] if findings else [],
        {"total_results": 0 if empty else 1}, 1,
    ))
    return output


def _rewrite(output: Path, name: str, body: bytes) -> None:
    (output / name).write_bytes(body)
    if name != "collection_manifest.json":
        manifest = json.loads((output / "collection_manifest.json").read_text())
        manifest["artifacts"][name]["sha256"] = hashlib.sha256(body).hexdigest()
        (output / "collection_manifest.json").write_text(json.dumps(manifest))


@pytest.mark.parametrize("empty", [False, True])
@pytest.mark.parametrize("findings", [False, True])
@pytest.mark.parametrize("findings_summary", [False, True])
def test_verifies_bundles_without_modification_or_private_output(
    tmp_path: Path, empty: bool, findings: bool, findings_summary: bool
) -> None:
    output = _bundle(tmp_path, empty=empty, findings=findings)
    before = {path.name: (path.read_bytes(), path.stat().st_mtime_ns) for path in output.iterdir()}

    summary = verify_collection(output, findings_summary=findings_summary)

    assert summary["verified"] is True
    assert summary["counts"]["scenarios"] == (0 if empty else 1)
    assert summary["findings_require_review"] == findings
    assert ("findings_by_kind" in summary) == findings_summary
    if findings_summary:
        assert summary["findings_by_kind"] == {
            "non_scenario_list_item": 0,
            "unavailable_identifier": 0,
            "malformed_identifier": 0,
            "missing_stages": 0,
            "other": int(findings),
        }
    assert "synthetic-private-finding" not in json.dumps(summary)
    assert before == {
        path.name: (path.read_bytes(), path.stat().st_mtime_ns) for path in output.iterdir()
    }


def test_findings_summary_uses_fixed_categories_and_the_verified_artifact_snapshot(
    tmp_path: Path, monkeypatch
) -> None:
    findings: list[dict[str, Any]] = [
        {"kind": "non_scenario_list_item", "id": "synthetic-private-id"},
        {"kind": "unavailable_identifier", "status": 403},
        {"kind": "unavailable_identifier", "status": 404},
        {"kind": "malformed_identifier", "message": "synthetic-private-message"},
        {"kind": "missing_stages"},
        {"kind": "synthetic-private-kind"},
        {"kind": {"synthetic-private-key": "synthetic-private-value"}},
        {"kind": ["synthetic-private-kind"]},
        {"kind": None},
        {"kind": True},
        {"kind": 123},
        {},
        {"kind": "other"},
    ]
    output = tmp_path / "run"
    write_collection(output, CollectionResult(
        [json.loads(GOLDEN.read_text())], findings,
        {"total_results": 2, "detail_classification": {
            "threat_scenarios": 1, "non_scenario_items": 1,
        }}, 1,
    ))
    before = {path.name: (path.read_bytes(), path.stat().st_mtime_ns) for path in output.iterdir()}
    original_read = collection_verification._read_artifact
    reads: list[str] = []

    def read_once(directory: Path, name: str) -> bytes:
        assert name not in reads, "summary must use already verified findings"
        reads.append(name)
        return original_read(directory, name)

    monkeypatch.setattr(collection_verification, "_read_artifact", read_once)
    summary = verify_collection(output, findings_summary=True)

    assert summary["findings_by_kind"] == {
        "non_scenario_list_item": 1,
        "unavailable_identifier": 2,
        "malformed_identifier": 1,
        "missing_stages": 1,
        "other": 8,
    }
    assert sum(summary["findings_by_kind"].values()) == summary["counts"]["findings"] == 13
    assert summary["findings_require_review"] is True
    assert "synthetic-private" not in json.dumps(summary)
    assert set(reads) == set(COLLECTION_FILES)
    assert before == {
        path.name: (path.read_bytes(), path.stat().st_mtime_ns) for path in output.iterdir()
    }


@pytest.mark.parametrize("name", COLLECTION_FILES[:-1])
@pytest.mark.parametrize("findings_summary", [False, True])
def test_rejects_tampered_artifact_without_echoing_values(
    tmp_path: Path, name: str, findings_summary: bool
) -> None:
    output = _bundle(tmp_path)
    (output / name).write_bytes(b"synthetic-private-value")

    with pytest.raises(CollectionVerificationError, match="hash") as caught:
        verify_collection(output, findings_summary=findings_summary)
    assert "synthetic-private-value" not in str(caught.value)


@pytest.mark.parametrize(
    "mutation",
    [
        lambda m: m.update(schema_version=True),
        lambda m: m.update(completeness="incomplete"),
        lambda m: m.update(attempts=True),
        lambda m: m.update(attempts=3),
        lambda m: m.update(source=[]),
        lambda m: m["record_schema"].update(version=True),
        lambda m: m["record_schema"].update(sha256="0" * 64),
        lambda m: m["artifacts"].pop("collection_findings.json"),
        lambda m: m["artifacts"].update({"../outside": {}}),
        lambda m: m["artifacts"]["collection_findings.json"].update(mode="0644"),
        lambda m: m["artifacts"].update({"collection_findings.json": None}),
        lambda m: m["counts"].update(scenarios=True),
        lambda m: m["counts"].update(scenarios=10),
        lambda m: m["counts"].update(unexpected=0),
        lambda m: m["source"].update(total_results=True),
        lambda m: m["source"].update(total_results=2),
        lambda m: m["source"].update(detail_classification=None),
        lambda m: m["source"].update(detail_classification={
            "threat_scenarios": 0, "non_scenario_items": 1,
        }),
        lambda m: m["source"].update(detail_classification={
            "threat_scenarios": 1, "non_scenario_items": 1,
        }),
    ],
)
def test_rejects_inconsistent_manifests(tmp_path: Path, mutation) -> None:
    output = _bundle(tmp_path)
    manifest = json.loads((output / "collection_manifest.json").read_text())
    mutation(manifest)
    _rewrite(output, "collection_manifest.json", json.dumps(manifest).encode())

    with pytest.raises(CollectionVerificationError):
        verify_collection(output)


@pytest.mark.parametrize(
    "body",
    [
        b'{"synthetic-private-key": 1,"synthetic-private-key": 2}',
        b'{"source": 1e400}',
        b'{"source": NaN}',
        b'\xff',
    ],
)
def test_malformed_json_has_value_free_diagnostics(tmp_path: Path, body: bytes) -> None:
    output = _bundle(tmp_path)
    _rewrite(output, "collection_manifest.json", body)
    with pytest.raises(CollectionVerificationError) as caught:
        verify_collection(output)
    assert "synthetic-private" not in str(caught.value)


@pytest.mark.parametrize("kind", ["schema", "duplicate", "order", "stage", "membership"])
def test_checks_records_even_when_artifact_hash_is_consistent(tmp_path: Path, kind: str) -> None:
    output = _bundle(tmp_path)
    record = json.loads(GOLDEN.read_text())
    records = [record]
    if kind == "schema":
        record["title"] = ["synthetic-private-value"]
    elif kind == "duplicate":
        records.append(copy.deepcopy(record))
    elif kind == "order":
        record["stages"][0]["order"] = 2
    elif kind == "stage":
        stage = copy.deepcopy(record["stages"][0])
        stage["order"] = len(record["stages"]) + 1
        record["stages"].append(stage)
    else:
        stage = record["stages"][0]
        stage["identifiers"].append(copy.deepcopy(stage["identifiers"][0]))
    _rewrite(output, "threat_scenarios.jsonl", b"".join(
        json.dumps(item).encode() + b"\n" for item in records
    ))
    with pytest.raises(CollectionVerificationError) as caught:
        verify_collection(output)
    assert "synthetic-private-value" not in str(caught.value)


def test_rejects_rehashed_csv_inconsistent_with_records(tmp_path: Path) -> None:
    output = _bundle(tmp_path)
    _rewrite(output, "threat_scenario_identifiers.csv", b"wrong,view\n")
    with pytest.raises(CollectionVerificationError, match="CSV"):
        verify_collection(output)


@pytest.mark.parametrize("findings", [{"schema_version": True, "findings": []},
                                      {"schema_version": 1, "findings": ["invalid"]}])
def test_rejects_malformed_findings(tmp_path: Path, findings: dict) -> None:
    output = _bundle(tmp_path)
    _rewrite(output, "collection_findings.json", json.dumps(findings).encode())
    with pytest.raises(CollectionVerificationError, match="findings"):
        verify_collection(output)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission contract")
@pytest.mark.parametrize("directory", [False, True])
def test_rejects_public_permissions(tmp_path: Path, directory: bool) -> None:
    output = _bundle(tmp_path)
    target = output if directory else output / "threat_scenarios.jsonl"
    target.chmod(0o755 if directory else 0o644)
    with pytest.raises(CollectionVerificationError, match="permissions"):
        verify_collection(output)


@pytest.mark.parametrize("directory", [False, True])
def test_rejects_symlinks(tmp_path: Path, directory: bool) -> None:
    output = _bundle(tmp_path)
    if directory:
        link = tmp_path / "link"
        link.symlink_to(output, target_is_directory=True)
        output = link
    else:
        artifact = output / "threat_scenarios.jsonl"
        artifact.unlink()
        artifact.symlink_to(GOLDEN)
    with pytest.raises(CollectionVerificationError, match="nonsymlink"):
        verify_collection(output)


@pytest.mark.parametrize("extra", [False, True])
def test_rejects_incomplete_or_extra_artifact_sets(tmp_path: Path, extra: bool) -> None:
    output = _bundle(tmp_path)
    if extra:
        (output / ".partial").write_bytes(b"unrelated")
    else:
        (output / "collection_findings.json").unlink()
    with pytest.raises(CollectionVerificationError, match="exactly four"):
        verify_collection(output)
