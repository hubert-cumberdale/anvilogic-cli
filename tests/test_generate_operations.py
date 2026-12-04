from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from scripts import generate_operations


def seed_registry() -> dict:
    return {
        "version": 3,
        "operations": [
            {
                "confidence": "confirmed",
                "evidence": ["distilled-private-traffic"],
                "id": "stable.get.thing",
                "last_verified": "2026-09-20",
                "method": "GET",
                "path": "/things/{thing_id}",
                "query_params": ["observed"],
                "request_body": False,
                "risk": "read",
            },
            {
                "confidence": "confirmed",
                "evidence": ["distilled-private-traffic"],
                "id": "private.only",
                "last_verified": "2026-09-20",
                "method": "POST",
                "path": "/private",
                "query_params": [],
                "request_body": True,
                "risk": "write",
            },
        ],
    }


def baseline_registry() -> dict:
    operations = [
        {**item, "request_body_required": None if item["request_body"] else False}
        for item in seed_registry()["operations"]
    ]
    operations.append(
        {
            "id": "legacy.public",
            "method": "GET",
            "path": "/legacy",
            "risk": "read",
            "confidence": "publicly-documented",
            "evidence": ["public-openapi"],
            "last_verified": "2026-09-22",
            "query_params": [],
            "request_body": False,
            "request_body_required": False,
        }
    )
    return {
        "version": 4,
        "source": {"public_openapi": {"version": "8.1.0.0"}},
        "operations": operations,
    }


def document() -> dict:
    return {
        "openapi": "3.0.0",
        "info": {
            "title": generate_operations.OPENAPI_TITLE,
            "version": generate_operations.OPENAPI_VERSION,
        },
        "paths": {
            "/things/{thing_id}": {
                "get": {
                    "parameters": [{"in": "query", "name": "documented"}],
                    "requestBody": {"required": False},
                }
            },
            "/newItems/{item_id}": {"delete": {}},
        },
    }


def test_generation_is_deterministic_and_preserves_reviewed_ids() -> None:
    first = generate_operations.build_registry(document(), seed_registry(), baseline_registry())
    second = generate_operations.build_registry(document(), seed_registry(), baseline_registry())

    assert generate_operations.render_registry(first) == generate_operations.render_registry(second)
    operations = {item["id"]: item for item in first["operations"]}
    assert operations["stable.get.thing"]["query_params"] == ["documented", "observed"]
    assert operations["stable.get.thing"]["evidence"] == [
        "public-openapi",
        "distilled-private-traffic",
    ]
    assert operations["stable.get.thing"]["request_body"] is True
    assert operations["stable.get.thing"]["request_body_required"] is False
    assert operations["delete.new-items.by-item-id"]["risk"] == "destructive"
    assert operations["private.only"]["confidence"] == "confirmed"
    assert operations["private.only"]["request_body_required"] is None


def test_generation_rejects_derived_id_collisions() -> None:
    collision: dict = {
        "paths": {
            "/fooBar": {"get": {}},
            "/foo-bar": {"get": {}},
        }
    }

    with pytest.raises(ValueError, match="collision"):
        generate_operations.build_registry(collision, seed_registry(), baseline_registry())


def test_pinned_source_verification_rejects_other_bytes() -> None:
    source = b"openapi: 3.0.0\n"
    assert hashlib.sha256(source).hexdigest() != generate_operations.OPENAPI_SHA256

    with pytest.raises(ValueError, match="SHA-256"):
        generate_operations.verify_pinned_source(source, document())


def test_private_seed_is_independently_checksum_pinned(monkeypatch) -> None:
    source = (json.dumps(seed_registry(), sort_keys=True) + "\n").encode()
    monkeypatch.setattr(
        generate_operations,
        "PRIVATE_SEED_SHA256",
        hashlib.sha256(source).hexdigest(),
    )

    assert generate_operations.load_private_seed(source) == seed_registry()
    with pytest.raises(ValueError, match="Private seed SHA-256"):
        generate_operations.load_private_seed(source.replace(b"private.only", b"private.edit"))


def test_generator_rejects_using_output_as_private_seed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "operations.json"

    result = generate_operations.main(
        [
            "--input",
            str(tmp_path / "openapi.yaml"),
            "--existing",
            str(output),
            "--baseline",
            str(tmp_path / "baseline.json"),
            "--output",
            str(output),
        ]
    )

    assert result == 2
    assert "must be different files" in capsys.readouterr().err


def test_retention_baseline_is_independently_checksum_pinned(monkeypatch) -> None:
    source = json.dumps(baseline_registry(), sort_keys=True).encode()
    monkeypatch.setattr(
        generate_operations, "RETENTION_BASELINE_SHA256", hashlib.sha256(source).hexdigest()
    )

    assert generate_operations.load_retention_baseline(source) == baseline_registry()
    with pytest.raises(ValueError, match="baseline SHA-256"):
        generate_operations.load_retention_baseline(source + b" ")


def test_public_facts_absent_from_new_source_retain_exact_identity_and_provenance() -> None:
    baseline = baseline_registry()

    generated = generate_operations.build_registry(document(), seed_registry(), baseline)
    historical = next(item for item in generated["operations"] if item["id"] == "legacy.public")

    assert historical == baseline["operations"][-1]
    source = generated["source"]["historical_public_openapi"]
    assert source["operation_ids"] == ["legacy.public"]
    assert source["registry_ref"] == "v0.3.7"
    assert source["public_openapi"] == baseline["source"]["public_openapi"]


def test_shared_public_facts_preserve_custom_baseline_ids_and_conservative_risk() -> None:
    baseline = baseline_registry()
    prior = dict(baseline["operations"][-1])
    prior.update(
        id="stable.public.delete", method="DELETE", path="/newItems/{item_id}", risk="destructive"
    )
    baseline["operations"].append(prior)

    generated = generate_operations.build_registry(document(), seed_registry(), baseline)
    operation = next(
        item for item in generated["operations"] if item["path"] == "/newItems/{item_id}"
    )

    assert operation["id"] == "stable.public.delete"
    assert operation["risk"] == "destructive"
    assert operation["last_verified"] == generate_operations.OPENAPI_RETRIEVED


def test_new_id_cannot_collide_with_retained_historical_id() -> None:
    baseline = baseline_registry()
    baseline["operations"][-1]["id"] = "delete.new-items.by-item-id"

    with pytest.raises(ValueError, match="collision"):
        generate_operations.build_registry(document(), seed_registry(), baseline)


@pytest.mark.parametrize("change", ["missing", "risk", "id"])
def test_retention_baseline_cannot_drop_or_rewrite_private_seed_facts(change: str) -> None:
    baseline = baseline_registry()
    if change == "missing":
        baseline["operations"].pop(0)
    else:
        baseline["operations"][0][change] = "changed"

    with pytest.raises(ValueError, match="preserve the private seed"):
        generate_operations.build_registry(document(), seed_registry(), baseline)


def test_new_public_contract_resolves_a_private_unknown_body_without_changing_risk() -> None:
    current = document()
    current["paths"]["/private"] = {"post": {"requestBody": {"required": False}}}

    generated = generate_operations.build_registry(current, seed_registry(), baseline_registry())
    operation = next(item for item in generated["operations"] if item["id"] == "private.only")

    assert operation["request_body"] is True
    assert operation["request_body_required"] is False
    assert operation["risk"] == "write"
    assert operation["evidence"] == ["public-openapi", "distilled-private-traffic"]


@pytest.mark.parametrize("input_name", ["input", "existing", "baseline"])
@pytest.mark.parametrize("alias_kind", ["same-path", "symlink", "hardlink"])
def test_output_cannot_alias_any_reviewed_input(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], input_name: str, alias_kind: str
) -> None:
    paths = {name: tmp_path / f"{name}.json" for name in ["input", "existing", "baseline"]}
    for path in paths.values():
        path.write_bytes(b"synthetic-input-do-not-overwrite")
    output = tmp_path / "output.json"
    if alias_kind == "same-path":
        output = paths[input_name]
    elif alias_kind == "symlink":
        output.symlink_to(paths[input_name])
    else:
        os.link(paths[input_name], output)

    result = generate_operations.main(
        [
            "--input",
            str(paths["input"]),
            "--existing",
            str(paths["existing"]),
            "--baseline",
            str(paths["baseline"]),
            "--output",
            str(output),
        ]
    )

    assert result == 2
    assert "different files" in capsys.readouterr().err
    assert all(path.read_bytes() == b"synthetic-input-do-not-overwrite" for path in paths.values())
