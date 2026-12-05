from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from anvilogic_cli.cli import app
from anvilogic_cli.collection_verification import verify_collection
from anvilogic_cli.threat_scenarios import CollectionResult, write_collection

runner = CliRunner()
PAGE = Path(__file__).parent / "fixtures" / "scenario_list_page.json"


def _arguments(output: Path, *extra: str) -> list[str]:
    return [
        "threat-scenarios", "export", "--output-dir", str(output), "--apply",
        "--base-url", "https://example.com", "--auth-scheme", "none", *extra,
    ]


def _mock_api(monkeypatch) -> list[str]:
    calls: list[str] = []

    def send(_client, plan):
        calls.append(plan.method)
        if plan.method == "POST":
            page = json.loads(PAGE.read_text())
            page["hits"] = {
                "synthetic-private-id": {
                    "use_case_id": "synthetic-private-id", "modification_time": 200,
                }
            }
            page["searchMetadata"].update({
                "pageNum": 1, "reqDocsPerPage": 100, "currPageResults": 1,
                "numPages": 1, "paginationTotal": 1, "totalResults": 1,
            })
            payload = page
        else:
            payload = {"use_case_title": "synthetic-private-title"}
        return httpx.Response(200, json=payload, request=httpx.Request(plan.method, plan.url))

    monkeypatch.setattr("anvilogic_cli.cli_threat_scenarios.AnvilogicClient.send", send)
    return calls


@pytest.mark.parametrize("kind", ["file", "nonempty", "symlink", "parent_file"])
def test_bad_output_is_rejected_before_creating_a_client(tmp_path: Path, monkeypatch, kind) -> None:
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

    def forbidden(*_args, **_kwargs):
        raise AssertionError("preflight must run before constructing transport")

    monkeypatch.setattr("anvilogic_cli.cli_threat_scenarios.AnvilogicClient", forbidden)
    result = runner.invoke(app, _arguments(output))
    assert result.exit_code == 1
    assert result.stdout == ""
    assert not isinstance(result.exception, AssertionError)


@pytest.mark.parametrize("flag", [None, "--progress", "--no-progress"])
def test_export_progress_is_aggregate_stderr_and_does_not_add_requests(
    tmp_path: Path, monkeypatch, flag
) -> None:
    calls = _mock_api(monkeypatch)
    output = tmp_path / "run"
    result = runner.invoke(app, _arguments(output, *([flag] if flag else [])))

    assert result.exit_code == 0, result.output
    assert "Complete:" in result.stdout
    assert ("Attempt 1" in result.stderr) == (flag == "--progress")
    assert "synthetic-private-id" not in result.stderr
    assert "synthetic-private-title" not in result.stderr
    assert calls == ["POST", "POST", "GET"]
    assert verify_collection(output)["verified"] is True


@pytest.mark.parametrize("output_format", ["text", "json"])
def test_preview_does_not_inspect_destination_or_emit_progress(
    tmp_path: Path, monkeypatch, output_format: str
) -> None:
    def forbidden(*_args, **_kwargs):
        raise AssertionError("preview must not inspect or send")

    monkeypatch.setattr("anvilogic_cli.cli_threat_scenarios.preflight_collection_output", forbidden)
    monkeypatch.setattr("anvilogic_cli.cli_threat_scenarios.AnvilogicClient", forbidden)
    output = tmp_path / "absent" / "run"
    result = runner.invoke(app, [
        "threat-scenarios", "export", "--output-dir", str(output), "--progress",
        "--output-format", output_format,
    ])
    assert result.exit_code == 0
    assert json.loads(result.stdout)["sent"] is False
    assert "Attempt" not in result.stderr
    assert not output.parent.exists()


@pytest.mark.parametrize("phase", ["collection", "publication"])
@pytest.mark.parametrize("output_format", ["text", "json"])
def test_interrupt_has_recovery_instruction_and_no_partial_output(
    tmp_path: Path, monkeypatch, phase: str, output_format: str
) -> None:
    if phase == "collection":
        def interrupt(*_args, **_kwargs):
            raise KeyboardInterrupt
        monkeypatch.setattr("anvilogic_cli.cli_threat_scenarios.AnvilogicClient.send", interrupt)
    else:
        _mock_api(monkeypatch)

        def interrupted_write(path: Path, body: bytes):
            path.write_bytes(body)
            raise KeyboardInterrupt
        monkeypatch.setattr("anvilogic_cli.collection_output._write_private", interrupted_write)
    output = tmp_path / "run"
    result = runner.invoke(app, _arguments(output, "--output-format", output_format))

    assert result.exit_code == 130
    assert "threat-scenarios verify" in result.stderr
    assert result.stdout == ""
    assert not output.exists()
    assert not list(tmp_path.glob(".anvilogic-export-*"))


@pytest.mark.parametrize("progress", ["--progress", "--no-progress"])
def test_json_completion_preserves_requests_artifacts_and_private_output(
    tmp_path: Path, monkeypatch, progress: str
) -> None:
    calls = _mock_api(monkeypatch)
    text_output = tmp_path / "text-run"
    text_result = runner.invoke(app, _arguments(text_output))
    assert text_result.exit_code == 0, text_result.output
    original_calls = calls.copy()
    calls.clear()

    output = tmp_path / "json-run"
    result = runner.invoke(app, _arguments(output, "--output-format", "json", progress))

    assert result.exit_code == 0, result.output
    summary = json.loads(result.stdout)
    manifest = json.loads((output / "collection_manifest.json").read_text())
    assert summary["completeness"] == "complete"
    assert summary["output_dir"] == str(output)
    assert summary["attempts"] == manifest["attempts"] == 1
    assert summary["record_schema"] == manifest["record_schema"]["id"]
    assert summary["counts"] == verify_collection(output)["counts"]
    assert summary["counts"]["scenarios"] == 0
    assert summary["counts"]["findings"] > 0
    assert summary["findings_require_review"] is True
    assert summary["verification_required"] is True
    assert "verified" not in summary
    assert ("Attempt 1" in result.stderr) == (progress == "--progress")
    assert "synthetic-private-id" not in result.output
    assert "synthetic-private-title" not in result.output
    assert calls == original_calls == ["POST", "POST", "GET"]
    assert {path.name: path.read_bytes() for path in output.iterdir()} == {
        path.name: path.read_bytes() for path in text_output.iterdir()
    }


@pytest.mark.parametrize("has_records", [False, True])
def test_json_completion_covers_empty_and_nonempty_collections(
    tmp_path: Path, monkeypatch, has_records: bool
) -> None:
    records = []
    if has_records:
        records = [json.loads((PAGE.parent / "threat_scenario_record_v1.json").read_text())]
    collection = CollectionResult(records, [], {"total_results": len(records)}, 2)
    monkeypatch.setattr(
        "anvilogic_cli.cli_threat_scenarios.ThreatScenarioCollector.collect",
        lambda _collector: collection,
    )
    output = tmp_path / "run"
    result = runner.invoke(app, _arguments(output, "--output-format", "json"))

    assert result.exit_code == 0, result.output
    summary = json.loads(result.stdout)
    verified = verify_collection(output)
    assert summary["counts"] == verified["counts"]
    assert summary["counts"]["scenarios"] == int(has_records)
    assert summary["attempts"] == 2
    assert summary["findings_require_review"] is False
    assert summary["verification_required"] is True


def test_invalid_completion_format_fails_before_config_or_filesystem(
    tmp_path: Path, monkeypatch
) -> None:
    def forbidden(*_args, **_kwargs):
        raise AssertionError("invalid format must fail before side effects")

    monkeypatch.setattr("anvilogic_cli.cli_threat_scenarios.load_config", forbidden)
    monkeypatch.setattr("anvilogic_cli.cli_threat_scenarios.preflight_collection_output", forbidden)
    monkeypatch.setattr("anvilogic_cli.cli_threat_scenarios.AnvilogicClient", forbidden)
    output = tmp_path / "run"
    result = runner.invoke(app, _arguments(output, "--output-format", "yaml"))

    assert result.exit_code == 2
    assert "output-format must be text or json" in result.stderr
    assert result.stdout == ""
    assert not output.exists()


def test_json_completion_is_not_emitted_when_publication_fails(tmp_path: Path, monkeypatch) -> None:
    _mock_api(monkeypatch)

    def fail_publication(*_args, **_kwargs):
        raise OSError("synthetic publication failure")

    monkeypatch.setattr("anvilogic_cli.collection_output.Path.rename", fail_publication)
    output = tmp_path / "run"
    result = runner.invoke(app, _arguments(output, "--output-format", "json"))

    assert result.exit_code == 1
    assert result.stdout == ""
    assert not output.exists()
    assert not list(tmp_path.glob(".anvilogic-export-*"))


def test_verification_is_offline_and_does_not_load_config(tmp_path: Path, monkeypatch) -> None:
    output = tmp_path / "run"
    write_collection(output, CollectionResult([], [], {"total_results": 0}, 1))

    def forbidden(*_args, **_kwargs):
        raise AssertionError("offline verifier must not load credentials or transport")

    monkeypatch.setattr("anvilogic_cli.cli_threat_scenarios.AnvilogicClient", forbidden)
    monkeypatch.setattr("anvilogic_cli.cli_threat_scenarios.load_config", forbidden)
    result = runner.invoke(app, ["threat-scenarios", "verify", "--input-dir", str(output)])

    assert result.exit_code == 0
    assert json.loads(result.stdout)["verified"] is True
    assert result.stderr == ""


def test_verification_failure_exits_six_without_private_diagnostics(tmp_path: Path) -> None:
    output = tmp_path / "run"
    write_collection(output, CollectionResult([], [], {"total_results": 0}, 1))
    (output / "collection_manifest.json").write_bytes(
        b'{"synthetic-private-key": 1,"synthetic-private-key": 2}'
    )
    result = runner.invoke(app, ["threat-scenarios", "verify", "--input-dir", str(output)])
    assert result.exit_code == 6
    assert result.stdout == ""
    assert "synthetic-private-key" not in result.stderr
