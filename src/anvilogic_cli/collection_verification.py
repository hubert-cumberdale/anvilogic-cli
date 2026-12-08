"""Offline, value-free verification of one normalized private collection bundle."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from anvilogic_cli.collection_output import COLLECTION_FILES
from anvilogic_cli.errors import ModelValidationError
from anvilogic_cli.json_utils import loads_json
from anvilogic_cli.threat_scenarios import (
    SCHEMA_ID,
    SCHEMA_VERSION,
    ThreatScenarioContractError,
    collection_counts,
    threat_scenario_csv_bytes,
    threat_scenario_schema_sha256,
    validate_threat_scenario_record,
)

_FINDING_KINDS = (
    "non_scenario_list_item",
    "unavailable_identifier",
    "malformed_identifier",
    "missing_stages",
    "other",
)


class CollectionVerificationError(ModelValidationError):
    """A bundle cannot establish internal artifact consistency."""


@dataclass(frozen=True)
class _VerifiedCollection:
    records: list[dict[str, Any]] = field(repr=False)
    findings: list[dict[str, Any]] = field(repr=False)
    counts: dict[str, int]
    manifest_sha256: str


def _private_mode(info: os.stat_result, expected: int) -> None:
    if os.name == "posix" and stat.S_IMODE(info.st_mode) != expected:
        raise CollectionVerificationError("Collection permissions must be 0700/0600.")


def _read_artifact(directory: Path, name: str) -> bytes:
    path = directory / name
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise CollectionVerificationError("Collection artifacts must be regular nonsymlink files.")
    flags = (
        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    with os.fdopen(os.open(path, flags), "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or (before.st_dev, before.st_ino) != (
            info.st_dev, info.st_ino
        ):
            raise CollectionVerificationError("Collection artifact changed during verification.")
        _private_mode(info, 0o600)
        return handle.read()


def _json_object(body: bytes, label: str) -> dict[str, Any]:
    try:
        value = loads_json(body.decode("utf-8"))
        json.dumps(value, allow_nan=False)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise CollectionVerificationError(f"{label} is not valid JSON.") from exc
    if not isinstance(value, dict):
        raise CollectionVerificationError(f"{label} must be a JSON object.")
    return value


def _version_one(value: Any) -> bool:
    return type(value) is int and value == SCHEMA_VERSION


def _manifest(body: bytes) -> dict[str, Any]:
    value = _json_object(body, "Collection manifest")
    expected = {
        "schema_version", "record_schema", "completeness", "attempts", "source", "counts",
        "artifacts",
    }
    if set(value) != expected or not _version_one(value["schema_version"]):
        raise CollectionVerificationError("Unsupported collection manifest shape or version.")
    schema = value["record_schema"]
    if not isinstance(schema, dict) or schema != {
        "id": SCHEMA_ID, "version": SCHEMA_VERSION, "sha256": threat_scenario_schema_sha256()
    } or not _version_one(schema.get("version")):
        raise CollectionVerificationError("Collection record schema identity does not match v1.")
    if value["completeness"] != "complete":
        raise CollectionVerificationError("Collection manifest is not complete.")
    if type(value["attempts"]) is not int or value["attempts"] not in {1, 2}:
        raise CollectionVerificationError("Collection attempt count is invalid.")
    if not isinstance(value["source"], dict):
        raise CollectionVerificationError("Collection source metadata must be an object.")
    artifacts = value["artifacts"]
    if not isinstance(artifacts, dict) or set(artifacts) != set(COLLECTION_FILES[:-1]):
        raise CollectionVerificationError("Collection manifest has an invalid artifact set.")
    return value


def _records(body: bytes) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    ids: set[str] = set()
    for index, line in enumerate(body.splitlines(), start=1):
        record = _json_object(line, f"JSONL record {index}")
        try:
            validate_threat_scenario_record(record)
        except ThreatScenarioContractError as exc:
            raise CollectionVerificationError(f"JSONL record {index} violates v1.") from exc
        if record["id"] in ids:
            raise CollectionVerificationError("JSONL contains duplicate scenario IDs.")
        ids.add(record["id"])
        stages = record["stages"]
        if [stage["order"] for stage in stages] != list(range(1, len(stages) + 1)):
            raise CollectionVerificationError("JSONL stage order is inconsistent.")
        if len({stage["id"] for stage in stages}) != len(stages):
            raise CollectionVerificationError("JSONL contains duplicate stage IDs.")
        for stage in stages:
            members = stage["identifiers"]
            if len({member["id"] for member in members}) != len(members):
                raise CollectionVerificationError("JSONL contains duplicate stage membership.")
        records.append(record)
    return records


def verify_collection(input_dir: Path, *, findings_summary: bool = False) -> dict[str, Any]:
    """Read only local artifacts and return aggregate integrity/schema outcomes."""
    verified = _read_verified_collection(input_dir)
    summary: dict[str, Any] = {
        "verified": True,
        "record_schema": SCHEMA_ID,
        "counts": verified.counts,
        "findings_require_review": bool(verified.findings),
    }
    if findings_summary:
        summary["findings_by_kind"] = _findings_by_kind(verified.findings)
    return summary


def _read_verified_collection(input_dir: Path) -> _VerifiedCollection:
    """Return the same in-memory snapshot used for all integrity and consistency checks."""
    try:
        info = input_dir.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise CollectionVerificationError("Collection must be a real nonsymlink directory.")
        _private_mode(info, 0o700)
        if {path.name for path in input_dir.iterdir()} != set(COLLECTION_FILES):
            raise CollectionVerificationError("Collection must contain exactly four artifacts.")
        bodies = {name: _read_artifact(input_dir, name) for name in COLLECTION_FILES}
        manifest = _manifest(bodies["collection_manifest.json"])
        for name, entry in manifest["artifacts"].items():
            if not isinstance(entry, dict) or set(entry) != {"sha256", "mode"} or (
                entry["mode"] != "0600"
                or entry["sha256"] != hashlib.sha256(bodies[name]).hexdigest()
            ):
                raise CollectionVerificationError(f"Artifact hash or declaration failed: {name}.")
        findings = _json_object(bodies["collection_findings.json"], "Collection findings")
        if set(findings) != {"schema_version", "findings"} or not _version_one(
            findings["schema_version"]
        ) or not isinstance(findings["findings"], list) or not all(
            isinstance(item, dict) for item in findings["findings"]
        ):
            raise CollectionVerificationError("Collection findings document is invalid.")
        records = _records(bodies["threat_scenarios.jsonl"])
        counts = collection_counts(records, findings["findings"])
        declared = manifest["counts"]
        if not isinstance(declared, dict) or declared != counts or not all(
            type(value) is int for value in declared.values()
        ):
            raise CollectionVerificationError("Collection aggregate counts do not reconcile.")
        _source_counts(manifest["source"], counts["scenarios"], findings["findings"])
        if bodies["threat_scenario_identifiers.csv"] != threat_scenario_csv_bytes(records):
            raise CollectionVerificationError("Collection CSV does not match the JSONL records.")
        return _VerifiedCollection(
            records=records,
            findings=findings["findings"],
            counts=counts,
            manifest_sha256=hashlib.sha256(bodies["collection_manifest.json"]).hexdigest(),
        )
    except OSError as exc:
        raise CollectionVerificationError("Collection artifacts could not be read safely.") from exc


def _findings_by_kind(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = dict.fromkeys(_FINDING_KINDS, 0)
    for finding in findings:
        kind = finding.get("kind")
        bucket = kind if isinstance(kind, str) and kind in counts else "other"
        counts[bucket] += 1
    return counts


def _source_counts(source: dict[str, Any], scenarios: int, findings: list[dict[str, Any]]) -> None:
    expected_total = scenarios
    if "detail_classification" in source:
        classified = source["detail_classification"]
        if not isinstance(classified, dict) or set(classified) != {
            "threat_scenarios", "non_scenario_items"
        } or not all(type(value) is int and value >= 0 for value in classified.values()):
            raise CollectionVerificationError("Collection source classification is invalid.")
        excluded = sum(item.get("kind") == "non_scenario_list_item" for item in findings)
        if (
            classified["threat_scenarios"] != scenarios
            or classified["non_scenario_items"] != excluded
        ):
            raise CollectionVerificationError(
                "Collection source classification does not reconcile."
            )
        expected_total += excluded
    if "total_results" in source and (
        type(source["total_results"]) is not int or source["total_results"] != expected_total
    ):
        raise CollectionVerificationError("Collection source total does not reconcile.")
