from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any, NoReturn

import typer
from rich.console import Console

from anvilogic_cli.client import AnvilogicClient, prepare_request
from anvilogic_cli.collection_comparison import compare_collections
from anvilogic_cli.collection_output import preflight_collection_output
from anvilogic_cli.collection_verification import verify_collection
from anvilogic_cli.config import (
    effective_api_key,
    effective_auth_scheme,
    effective_base_url,
    load_config,
    validate_timeout,
)
from anvilogic_cli.errors import AnvilogicError, ExitCode
from anvilogic_cli.operations import OperationCatalog, OperationCatalogError
from anvilogic_cli.threat_scenarios import (
    SCENARIO_DETAIL_OPERATION,
    SCENARIO_GROUP_OPERATION,
    SCENARIO_LIST_OPERATION,
    CollectionProgress,
    ThreatScenarioCollectionError,
    ThreatScenarioCollector,
    ThreatScenarioHTTPError,
    threat_scenario_schema_bytes,
    write_collection,
)

console = Console()
error_console = Console(stderr=True)

threat_scenarios_app = typer.Typer(
    no_args_is_help=True,
    help="Export and inspect normalized Anvilogic threat-scenario coverage data.",
    pretty_exceptions_show_locals=False,
)


def _fail(exc: Exception, code: ExitCode = ExitCode.ERROR) -> NoReturn:
    error_console.print(f"[red]Error:[/red] {exc}")
    if isinstance(exc, AnvilogicError):
        code = exc.exit_code
    raise typer.Exit(code=int(code))


@threat_scenarios_app.command("schema")
def show_threat_scenario_schema() -> None:
    """Print the exact bundled JSON Schema for one exported JSONL record."""

    try:
        body = threat_scenario_schema_bytes()
    except AnvilogicError as exc:
        _fail(exc)
    typer.echo(body.decode("utf-8"), nl=False)


@threat_scenarios_app.command("verify")
def verify_threat_scenarios(
    input_dir: Annotated[
        Path, typer.Option("--input-dir", help="Private collection directory to verify offline.")
    ],
    findings_summary: Annotated[
        bool,
        typer.Option(
            "--findings-summary",
            help="Include fixed aggregate findings categories after verification.",
        ),
    ] = False,
) -> None:
    """Verify local artifact hashes, record schema, topology, counts, and CSV consistency."""
    try:
        summary = verify_collection(input_dir, findings_summary=findings_summary)
    except AnvilogicError as exc:
        _fail(exc)
    typer.echo(json.dumps(summary, indent=2, sort_keys=True))


@threat_scenarios_app.command("compare")
def compare_threat_scenarios(
    before_dir: Annotated[
        Path, typer.Option("--before-dir", help="Earlier private collection directory.")
    ],
    after_dir: Annotated[
        Path, typer.Option("--after-dir", help="Later private collection directory.")
    ],
) -> None:
    """Compare scenario records from two verified local collection bundles."""
    try:
        summary = compare_collections(before_dir, after_dir)
    except AnvilogicError as exc:
        _fail(exc)
    typer.echo(json.dumps(summary, indent=2, sort_keys=True))


def _progress_reporter() -> Callable[[CollectionProgress], None]:
    labels = {
        "list_sweep_1": "scenario list sweep 1 pages",
        "list_sweep_2": "scenario list sweep 2 pages",
        "scenario_details": "list item details processed",
        "identifier_details": "identifier details processed",
        "validated": "scenario records validated",
        "restart": "restarting collection after source inconsistency",
        "publishing": "publishing collection artifacts",
    }
    last: tuple[int, str, int | None, int] | None = None

    def report(event: CollectionProgress) -> None:
        nonlocal last
        label = labels.get(event.phase)
        if label is None:
            return
        bucket = event.completed * 10 // max(event.total, 1) if event.total is not None else -1
        key = (event.attempt, event.phase, event.total, bucket)
        if key == last:
            return
        last = key
        count = f": {event.completed}/{event.total}" if event.total is not None else ""
        error_console.print(f"Attempt {event.attempt}: {label}{count}.")

    return report


@threat_scenarios_app.command("export")
def export_threat_scenarios(
    output_dir: Annotated[
        Path,
        typer.Option(
            "--output-dir",
            help="New or empty private run directory for the collection artifacts.",
        ),
    ],
    scope: Annotated[
        str,
        typer.Option("--scope", help="Collection scope; only all-visible is supported."),
    ] = "all-visible",
    page_size: Annotated[
        int,
        typer.Option("--page-size", min=1, max=100, help="Scenario list page size."),
    ] = 100,
    apply: Annotated[
        bool,
        typer.Option(
            "--apply",
            help="Send the traffic-derived POST reads and write private artifacts.",
        ),
    ] = False,
    base_url: Annotated[
        str | None,
        typer.Option("--base-url", help="Override the configured Anvilogic API base URL."),
    ] = None,
    api_key: Annotated[
        str | None,
        typer.Option(
            "--api-key",
            help="Override the API key; prefer ANVILOGIC_API_KEY for automation.",
        ),
    ] = None,
    auth_scheme: Annotated[
        str | None,
        typer.Option("--auth-scheme", help="Override bearer, x-api-key, token, or none."),
    ] = None,
    timeout: Annotated[
        float | None,
        typer.Option("--timeout", help="Override request timeout in seconds."),
    ] = None,
    insecure: Annotated[
        bool,
        typer.Option("--insecure", help="Disable TLS verification for this collection."),
    ] = False,
    progress: Annotated[
        bool | None,
        typer.Option(
            "--progress/--no-progress",
            help="Aggregate progress on stderr; enabled by default only on a terminal.",
        ),
    ] = None,
    output_format: Annotated[
        str,
        typer.Option(
            "--output-format",
            help="Applied-export completion format: text or json. Preview is always JSON.",
        ),
    ] = "text",
) -> None:
    if scope != "all-visible":
        raise typer.BadParameter("scope must be all-visible.")
    if output_format not in {"text", "json"}:
        raise typer.BadParameter("output-format must be text or json.")
    if not apply:
        typer.echo(
            json.dumps(
                {
                    "apply_required": True,
                    "operations": [
                        SCENARIO_LIST_OPERATION,
                        SCENARIO_DETAIL_OPERATION,
                        SCENARIO_GROUP_OPERATION,
                    ],
                    "output_dir": str(output_dir),
                    "page_size": page_size,
                    "scope": scope,
                    "sent": False,
                },
                indent=2,
                sort_keys=True,
            )
        )
        error_console.print("Collection preview only; pass --apply to send POST reads.")
        return

    try:
        config = load_config()
        resolved_base_url = effective_base_url(config, base_url)
        resolved_scheme = effective_auth_scheme(config, auth_scheme)
        resolved_key = effective_api_key(config, api_key)
        resolved_timeout = validate_timeout(timeout if timeout is not None else config.timeout)
    except AnvilogicError as exc:
        _fail(exc, ExitCode.CONFIG)
    if not resolved_base_url:
        _fail(
            AnvilogicError("Base URL is required. Set ANVILOGIC_BASE_URL or run config set."),
            ExitCode.CONFIG,
        )
    if resolved_scheme != "none" and not resolved_key:
        _fail(
            AnvilogicError("API key is required. Set ANVILOGIC_API_KEY or run auth set."),
            ExitCode.CONFIG,
        )
    verify_tls = config.verify_tls and not insecure
    if resolved_base_url.startswith("http://") or not verify_tls:
        error_console.print("[yellow]Warning:[/yellow] request transport is not fully verified.")

    show_progress = error_console.is_terminal if progress is None else progress
    report = _progress_reporter() if show_progress else None
    try:
        preflight_collection_output(output_dir)
        catalog = OperationCatalog.bundled()
        with AnvilogicClient(verify_tls=verify_tls, timeout=resolved_timeout) as client:

            def request(
                operation_id: str,
                body: dict[str, Any] | None,
                query: list[tuple[str, str]],
            ) -> Any:
                operation = catalog.get(operation_id)
                operation.validate_query(query)
                plan = prepare_request(
                    method=operation.method,
                    base_url=resolved_base_url,
                    path=operation.path,
                    query=query,
                    custom_headers=None,
                    api_key=resolved_key,
                    auth_scheme=resolved_scheme,
                    json_body=body,
                )
                response = client.send(plan)
                if response.is_error:
                    raise ThreatScenarioHTTPError(operation_id, response.status_code)
                try:
                    return response.json()
                except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                    raise ThreatScenarioCollectionError(
                        f"Anvilogic operation {operation_id!r} returned malformed JSON."
                    ) from exc

            result = ThreatScenarioCollector(
                request, page_size=page_size, progress=report
            ).collect()
        if report is not None:
            report(CollectionProgress(result.attempts, "publishing", 0, None))
        manifest = write_collection(output_dir, result)
        counts = manifest["counts"]
        if output_format == "json":
            typer.echo(json.dumps({
                "output_dir": str(output_dir),
                "completeness": manifest["completeness"],
                "attempts": manifest["attempts"],
                "record_schema": manifest["record_schema"]["id"],
                "counts": counts,
                "findings_require_review": bool(counts["findings"]),
                "verification_required": True,
            }, indent=2, sort_keys=True))
        else:
            console.print(
                "[green]Complete:[/green] wrote "
                f"{counts['scenarios']} threat scenarios and {counts['stages']} stages "
                f"to {output_dir}."
            )
    except KeyboardInterrupt:
        error_console.print(
            "Collection interrupted. Verify any existing run with threat-scenarios verify "
            "before use; otherwise retry with a new output directory."
        )
        raise typer.Exit(code=int(ExitCode.INTERRUPTED)) from None
    except (
        AnvilogicError,
        OperationCatalogError,
        OSError,
        ValueError,
    ) as exc:
        _fail(exc)


__all__ = [
    "compare_threat_scenarios",
    "export_threat_scenarios", "show_threat_scenario_schema", "verify_threat_scenarios",
    "threat_scenarios_app",
]
