"""Aggregate scenario deltas between two fully verified local collection snapshots."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from anvilogic_cli.collection_verification import _read_verified_collection
from anvilogic_cli.threat_scenarios import SCHEMA_ID


def compare_collections(before_dir: Path, after_dir: Path) -> dict[str, Any]:
    """Compare decoded scenario values without exposing identifiers or assuming equal scope."""
    before = _read_verified_collection(before_dir)
    after = _read_verified_collection(after_dir)
    before_records = {record["id"]: record for record in before.records}
    after_records = {record["id"]: record for record in after.records}
    shared = before_records.keys() & after_records.keys()
    changed = sum(before_records[key] != after_records[key] for key in shared)
    return {
        "compared": True,
        "record_schema": SCHEMA_ID,
        "before": {
            "manifest_sha256": before.manifest_sha256,
            "counts": before.counts,
            "findings_require_review": bool(before.findings),
        },
        "after": {
            "manifest_sha256": after.manifest_sha256,
            "counts": after.counts,
            "findings_require_review": bool(after.findings),
        },
        "scenarios": {
            "added": len(after_records.keys() - before_records.keys()),
            "removed": len(before_records.keys() - after_records.keys()),
            "changed": changed,
            "unchanged": len(shared) - changed,
        },
        "scope_equivalence_verified": False,
    }
