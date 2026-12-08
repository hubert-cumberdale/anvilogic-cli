# Anvilogic CLI

[![CI](https://github.com/hubert-cumberdale/anvilogic-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/hubert-cumberdale/anvilogic-cli/actions/workflows/ci.yml)

A security-focused, independent command-line client for the Anvilogic API.

Current release: `0.3.11` (Alpha release candidate; not production-qualified).

Version 0.3.11 adds offline comparison of two verified exports, reporting aggregate scenario
changes and exact input manifest fingerprints without printing private records. Tenant,
visibility, and scope equivalence remain unverified.
See the [changelog](CHANGELOG.md) and [release candidate](docs/V0.3.11_RELEASE.md) for scope and
validation. The latest published version is v0.3.10; this candidate is not yet published.

The public release provides generic API calls, a reviewed operation fact registry, and the
apply-gated threat-scenario exporter. It is a source-only release: GitHub prereleases have no
package assets, the project is not published to PyPI, and users install from a source checkout.

## Public data boundary

No Anvilogic model export is bundled. The historical supplied model corpus and its compiled
derivative remain only in the private repository history through `v0.3.1`. Model discovery and
explicit request or response validation require a file supplied locally by the operator through
`--models-path` or `ANVILOGIC_MODELS_PATH`.

The bundled operation registry contains only reviewed facts: IDs, methods, normalized paths,
query names, request-body presence, and per-entry risk, confidence, evidence, and last-verified
date. Registry v4 also records request-body requiredness. The v0.3.8 refresh contains 384
entries: 347 in the pinned 8.16.0.0 document, 16 retained historical public entries, and 21
private-only compatibility entries. Discovery reports `public_source_status` as `current`,
`historical`, or `private-only`; historical entries keep their old routes and verification dates.
The [refresh record](docs/REGISTRY_8_16_REFRESH.md) describes compatibility. It contains no schema
bodies, raw traffic, tenant values, observation counts, response samples, statuses, or model
bindings. The upstream YAML is attributed but is not redistributed.

See [docs/PROVENANCE.md](docs/PROVENANCE.md),
[docs/OPERATION_COVERAGE.md](docs/OPERATION_COVERAGE.md), and
[docs/PUBLIC_RELEASE.md](docs/PUBLIC_RELEASE.md) for the complete publication boundary. The
[closed v0.3.5 milestone ledger](docs/V0.3.5_MILESTONE.md) separates release blockers from later,
evidence-gated product opportunities. The
[post-v0.3.5 evidence campaign](docs/POST_V0.3.5_EVIDENCE_CAMPAIGN.md) defines the aggregate-only
operator protocol and the ordered gates for selecting, or deferring, exactly one v0.4 read
workflow.

The [hardening and workflow roadmap](docs/ROADMAP.md) prioritizes diagnostic privacy, contract
conformance, exporter validation, and output integrity before new endpoint workflows.

## Install from source

Python 3.10 or newer is required.

```bash
git clone https://github.com/hubert-cumberdale/anvilogic-cli.git
cd anvilogic-cli
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -c constraints.txt -e '.[dev]'
anvilogic --help
```

Both `anvilogic` and `avl` entry points are installed.

## Configure

Environment variables take precedence over stored configuration and are recommended for
automation:

```bash
export ANVILOGIC_BASE_URL='https://secure.anvilogic.com'
export ANVILOGIC_API_KEY='<api-key>'
export ANVILOGIC_AUTH_SCHEME='bearer'
anvilogic config validate
```

Supported authentication modes are `bearer` (default), `x-api-key`, `token`, and `none`.
Confirm the correct scheme for the endpoint and tenant you use. To store non-secret settings and
an API key locally:

```bash
anvilogic config set --base-url 'https://secure.anvilogic.com' --auth-scheme bearer
anvilogic auth set
```

The configuration directory and file use restrictive permissions where POSIX permissions are
available. `anvilogic config show` masks the stored key.

## Use a local model catalog

Pass an operator-controlled Markdown export or local OpenAPI JSON, YAML, or YML document before
the command group. URI-valued paths are rejected and the CLI never fetches a model document:

```bash
anvilogic --models-path /secure/path/model-export.json models stats
anvilogic --models-path /secure/path/model-export.json models list --search comment
anvilogic --models-path /secure/path/model-export.json models show AddCommentRequest
anvilogic --models-path /secure/path/model-export.json models sample AddCommentRequest
anvilogic --models-path /secure/path/model-export.json \
  models validate AddCommentRequest --data '{"comment":"investigating"}'
anvilogic --models-path /secure/path/anvilogic-openapi.yaml models stats
```

JSON and YAML now pass through one strict structured-document loader. YAML input uses safe YAML
1.2 scalar handling and rejects aliases, duplicate keys, cycles, non-string mapping keys,
non-finite numbers, and other values that cannot be represented in JSON.

Aliases remain rejected even when they appear in an otherwise valid upstream document. For a
trusted local YAML file, expand its aliases in a separate offline step and pass the resulting JSON
file to the CLI. This explicit example creates a new file with user-only permissions; the CLI
itself never converts, copies, fetches, or retains the document:

```bash
umask 077
python3 - /secure/path/trusted-openapi.yaml /secure/path/trusted-openapi.json <<'PY'
import json
import sys

import yaml

from anvilogic_cli.documents import StructuredDocumentLoader

source, destination = sys.argv[1:]
with open(source, encoding="utf-8") as input_file:
    document = yaml.load(input_file, Loader=StructuredDocumentLoader)
with open(destination, "x", encoding="utf-8") as output_file:
    json.dump(document, output_file, allow_nan=False, indent=2, sort_keys=True)
    output_file.write("\n")
PY
```

Run this only for a document whose source you trust, keep both files outside the repository, and
delete the converted copy according to your local retention policy.

The environment variable is equivalent:

```bash
export ANVILOGIC_MODELS_PATH=/secure/path/model-export.json
anvilogic models stats
```

If desired, compile a Markdown export into a deterministic local JSON catalog. Keep both files
outside public repositories and package build directories:

```bash
python3 scripts/compile_models.py \
  --input /secure/path/model-export.md \
  --output /secure/path/model-catalog.json
```

All `models` commands and every explicit `--request-model` or `--response-model` validation fail
with exit code 6 when no local catalog is supplied. These manual model workflows continue to
accept Markdown and schema-only catalogs. Operation-resolved validation described below requires
a full OpenAPI 3.0.x JSON/YAML document instead.

## Explore reviewed operations

```bash
anvilogic operations stats
anvilogic operations list --search alert --output-format names
anvilogic operations show get.api.info.user
anvilogic invoke get.api.info.user --dry-run
```

`invoke` restricts query names to the registry and encodes path parameters as single URL
segments. Public OpenAPI evidence is authoritative for the documented wire facts represented in
the registry, but it does not prove endpoint stability, support, or semantic safety. The 21
private-only compatibility entries remain visibly provisional. No operation is automatically
bound to a model.

Registry v4 distinguishes 97 required bodies, 80 optional bodies, seven body-capable
private-only operations whose requiredness is unknown, and 200 bodyless operations. Required and
private-unknown bodies must be supplied. Optional bodies may be omitted, and bodyless operations
reject `--data` and `--data-file`.

Request and response validation are separately opt-in and resolve the operation at runtime by its
exact normalized registry method and path template:

```bash
anvilogic --models-path /secure/path/full-openapi.yaml \
  invoke post.services.triage.alert.search \
  --data-file request.json --validate-request --validate-response --apply
```

The supplied file must be a full OpenAPI 3.0.x JSON/YAML document. Inline schemas and local JSON
Pointer references are supported; external references are rejected and no network fetch is ever
performed. Request validation runs before transmission. Response validation selects the actual
status in exact-code, status-family, then `default` order and requires JSON content. It is invalid
with `--dry-run` or an unapplied mutation. Contract or payload failures exit 6; a documented and
valid HTTP error is still rendered and exits 5.

The validator translates the OpenAPI 3.0 Schema Object dialect into its local validation form. It
supports recursive local references, composition, nullable values, directional `readOnly` and
`writeOnly` properties, formats, and numeric, string, array, and object constraints. Annotation
keywords and `x-` extensions do not affect validation. Validation keywords outside the OpenAPI
3.0 dialect fail closed instead of being silently ignored.

Validation failures report constraint descriptions and schema-declared locations without echoing
payload values, dynamic object keys, or raw schema-evaluation exceptions. OpenAPI conversion
preserves literal data and property/component names that happen to match schema keywords.

## Assess sanitized adoption fixtures offline

Operators can evaluate sanitized request and response fixtures against a full local contract
without configuring a host or credentials:

```bash
anvilogic adoption assess \
  --contract /secure/path/trusted-openapi.json \
  --fixtures /secure/path/sanitized-fixtures.json
```

The fixture document has format version 1 and uses reviewed operation IDs:

```json
{
  "version": 1,
  "fixtures": [
    {
      "direction": "request",
      "operation_id": "post.services.triage.alert.search",
      "payload": {"query": "synthetic"}
    },
    {
      "direction": "response",
      "operation_id": "get.api.info.user",
      "status_code": 200,
      "content_type": "application/json",
      "payload": {"name": "synthetic"}
    }
  ]
}
```

Omit `payload` only to assess an absent request body. Responses always require `payload`. The
harness emits only aggregate `valid`, `invalid`, and `unusable` counts for request, response, and
total fixtures. `valid` means the selected schema matched, `invalid` means validation produced
issues, and `unusable` means the exact reviewed operation contract could not be applied. The
harness has no network or output-file capability, never renders fixture values or per-operation
results, and does not retain supplied documents or payloads. Malformed harness inputs fail with
exit code 6; completed assessments return counts even when fixtures are invalid.

Operators participating in workflow selection must follow the
[post-v0.3.5 evidence campaign](docs/POST_V0.3.5_EVIDENCE_CAMPAIGN.md): keep both inputs locally,
rerun the assessment offline, and submit only aggregate counts grouped by candidate workflow.
No v0.4 workflow is currently selected.

The operator has accepted the documented authentication gaps for continued experimental
development. Credential scope/lifecycle, tenant isolation, and complete authentication failure
semantics remain unverified. Bounded development and synthetic offline tests may proceed using
reviewed wire contracts; acceptance establishes no vendor behavior or production qualification.
See the [development policy][development-policy].

[development-policy]: docs/POST_V0.3.5_EVIDENCE_CAMPAIGN.md#accepted-limitation-for-development

Every POST, PUT, PATCH, and DELETE operation remains preview-only until `--apply` is present, even
when evidence suggests a read or search workflow:

```bash
anvilogic invoke post.services.triage.alert.search --data-file request.json
anvilogic invoke post.services.triage.alert.search --data-file request.json --apply
```

## Call the API

Read-only methods (`GET`, `HEAD`, and `OPTIONS`) send unless `--dry-run` is used. POST, PUT, PATCH,
and DELETE remain local previews unless `--apply` is supplied:

```bash
anvilogic call GET /api/example --query page=1
anvilogic call POST /api/comments --data '{"comment":"investigating"}'
anvilogic call POST /api/comments --data-file request.json --apply
```

Explicit validation uses the local catalog:

```bash
anvilogic --models-path /secure/path/model-export.json call POST /api/comments \
  --request-model AddCommentRequest \
  --data-file request.json \
  --apply
```

Dry-run output recursively redacts secret-shaped fields. Managed authentication, `Accept`, and
`User-Agent` headers cannot be overridden. Absolute request URLs and credential-bearing redirects
are disabled. TLS verification and bounded timeouts remain enabled by default. Response files use
user-only permissions and are never replaced without `--force`.

New response files are published atomically without replacing an existing destination, including
one created concurrently. This requires hard-link support in the output directory; an unsupported
filesystem fails without replacing the destination. With `--force`, replacement is atomic and a
failed replacement preserves the previous file.

## Export threat-scenario coverage

The reviewed exporter collects all visible scenarios, preserves ordered stage and identifier
membership, validates completeness, and writes normalized private artifacts:

```bash
anvilogic threat-scenarios export \
  --scope all-visible \
  --page-size 100 \
  --output-dir /secure/path/anvilogic-run \
  --apply
```

Without `--apply`, it prints a local preview and sends nothing. The two POST reads are never
retried. The exporter performs two complete scenario-list sweeps and requires valid, stable
pagination metadata, exact unique counts, and identical scenario-ID-to-modification-time mappings.
It records whether source page ranges were descending, orders the verified snapshot locally, then
resolves the detail response's ordered stage-to-group topology against group membership and checks
exact per-group identifier cardinality. Overlapping groups are emitted as one stage-level
identifier link. The exporter restarts once on drift and otherwise fails closed. Output directories
use `0700` and files use `0600` where supported.

Applied exports check for a new or empty destination before creating a client or sending requests.
The check does not create or chmod the destination. After record validation, all four artifacts
are staged in a private sibling directory and published with one atomic directory rename. A
destination populated during collection is preserved and publication fails. Unsupported atomic
publication fails closed. Handled failures clean up the invocation's staging data.

Aggregate progress goes to stderr on an interactive terminal. Use `--progress` to enable it in a
pipeline or `--no-progress` to suppress it. Reports contain phase, attempt, and counts, without
identifiers or payloads. An interrupted collection exits 130. Verify any existing destination
before using it, or retry into a new run directory; there is no automatic resume.

Starting with v0.3.9, scripts can request a JSON completion summary:

```bash
anvilogic threat-scenarios export \
  --output-dir /secure/path/anvilogic-run \
  --apply --output-format json --progress
```

After publication succeeds, stdout contains one JSON object with `output_dir`, `completeness`,
`attempts`, `record_schema` (the schema ID), aggregate `counts`, `findings_require_review`, and
`verification_required`. Progress and errors stay on stderr. `verification_required` is true;
run the offline verifier below and review findings before downstream use. Failure or interruption
produces no completion object. The default `--output-format text` retains the completion message;
without `--apply`, either format emits the existing local JSON preview. This option is not in
the v0.3.8 release.

Every stable list item is inspected. Items whose detail has no `threatScenario` object are not sent
to the group endpoint or represented as scenarios; their IDs are recorded in the private findings
artifact, and aggregate threat-scenario/non-scenario counts are recorded in the manifest source.
If a linked identifier detail alone returns HTTP 403 or 404, its proven membership is retained as
an un-enriched placeholder and the status is recorded in private findings. Other HTTP errors and
all scenario detail or group errors remain fatal.

Only absent scenario fields classify a detail as a non-scenario. A present null or otherwise
malformed scenario object fails closed. Stage order must be a valid list of stage IDs and reconcile
with membership; missing, malformed, or conflicting order is never reconstructed from group data.
Explicit empty order is accepted only with empty topology and is recorded as a finding.

ATT&CK IDs are extracted only from explicit canonical `T####` or `T####.###` tokens in dedicated
MITRE fields and the already-allowlisted identifier description. Technique-name labels are not
inferred. Identifiers with no explicit canonical token remain in the export with a finding.

Artifacts are `threat_scenarios.jsonl`, `threat_scenario_identifiers.csv`,
`collection_manifest.json`, and `collection_findings.json`. They omit raw envelopes, headers,
credentials, owners, and rule logic. Treat every export as sensitive tenant data and keep it
outside source control.

The exact released v1 JSONL schema remains immutable and is available offline:

```bash
anvilogic threat-scenarios schema
```

Its ID remains `urn:anvilogic-cli:threat-scenario-record:1`. Every record is validated before any
run artifact is written, and collection manifests bind to the exact schema bytes.

Verify the complete private artifact set offline before handoff:

```bash
anvilogic threat-scenarios verify --input-dir /secure/path/anvilogic-run
```

The verifier requires the exact four files, private POSIX permissions, matching schema identity
and hashes, valid records and topology, reconciled counts, and a matching CSV view. It loads no
configuration, credentials, or models, sends no request, and writes no file. Success emits aggregate
JSON with `verified: true` and a findings-review indicator; failure exits 6 with value-free
diagnostics. Internal consistency does not establish source authenticity or replace human review
of findings. See [the workflow and acceptance contract](docs/EXPORTER_OPERABILITY.md) for recovery
and verification details.

Starting with v0.3.10, include aggregate findings categories with:

```bash
anvilogic threat-scenarios verify \
  --input-dir /secure/path/anvilogic-run --findings-summary
```

After every verification check passes, the JSON result includes `findings_by_kind` with fixed
`non_scenario_list_item`, `unavailable_identifier`, `malformed_identifier`, `missing_stages`,
and `other` counts, including zeros. Unknown or malformed kinds are counted under `other`;
private finding details are not printed. The bucket sum equals the verified findings count.
`findings_require_review` still requires human review. Without the flag, output is unchanged.
This option is not included in v0.3.9.

Starting with the v0.3.11 candidate, compare two private runs offline:

```bash
anvilogic threat-scenarios compare \
  --before-dir /secure/path/earlier-run \
  --after-dir /secure/path/later-run
```

Both bundles must pass every existing verification check. Success emits aggregate JSON with
`compared: true`, `record_schema`, `before` and `after` input summaries, `scenarios` counters,
and `scope_equivalence_verified: false`. Each input summary contains its exact manifest SHA-256,
aggregate counts, and findings-review indicator. Paths, identifiers, titles, and record/finding
contents are not printed. Invalid inputs exit 6 without comparison output.

| Scenario counter | Meaning |
| --- | --- |
| `added` | Scenario ID present only in the later input. |
| `removed` | Scenario ID present only in the earlier input. |
| `changed` | Shared ID whose decoded record values differ. |
| `unchanged` | Shared ID whose decoded record values are equal. |

JSONL record order and object-key order do not affect these counters; array order and record
fields do. Findings appear in each input's aggregate counts and review indicator. The command
does not establish equal tenant, visibility, or collection scope. Presence differences are not
proof of product creation/deletion or semantic coverage changes. Confirm comparable scope and
review findings before using the result. Comparison needs no configuration or credentials and
changes no file. Starting with the v0.3.11 candidate, this command is available; it is not in v0.3.10.

The normalized JSONL is the approved handoff to downstream offline reconciliation. This repository
owns the [public-safe AttackIQ integration summary](docs/ATTACKIQ_COVERAGE_WORKFLOW.md), including
the export contract and safety boundary. The central platform team owns sequencing, compatible
tool refs, approvals, recovery, and acceptance in its private security-platform handbook.

## Environment variables

| Variable | Purpose |
| --- | --- |
| `ANVILOGIC_BASE_URL` | API base URL |
| `ANVILOGIC_API_KEY` | API key; preferred over local storage |
| `ANVILOGIC_AUTH_SCHEME` | `bearer`, `x-api-key`, `token`, or `none` |
| `ANVILOGIC_CONFIG_DIR` | Override the user configuration directory |
| `ANVILOGIC_MODELS_PATH` | Local model catalog or full OpenAPI document for explicit validation |

## Exit codes

| Code | Meaning |
| ---: | --- |
| 0 | Success or preview completed |
| 1 | General application error |
| 2 | Invalid command usage |
| 3 | Missing or invalid configuration |
| 4 | Network/transport failure |
| 5 | HTTP error response |
| 6 | Model/operation/collection contract or payload validation failure |
| 130 | Threat-scenario export interrupted |

## Development and release

```bash
python3 scripts/quality_gate.py
```

The gate runs dependency alignment, the release contract, immutable schema and operation-registry
checks, package-data boundary, independent secret scanner, tracked-file and built-wheel
public-safety scans, Ruff, mypy, and pytest. CI runs it on Python 3.10 through 3.13; release
verification applies the same full-content inspection to the sdist.

Public releases are sanitized one-commit source snapshots of a tagged private commit. The public
prerelease contains no wheel or sdist assets and is not published to PyPI. This project is an
independent client and is not an official Anvilogic product.

Maintainers regenerate the distilled registry from a locally downloaded, checksum-pinned copy of
the public document; runtime commands never fetch its mutable GitBook URL:

```bash
git show v0.3.3:src/anvilogic_cli/operations.json \
  > /secure/path/operations-v0.3.3.json
git show v0.3.7:src/anvilogic_cli/operations.json \
  > /secure/path/operations-v0.3.7.json
python3 scripts/generate_operations.py \
  --input /secure/path/anvilogic-combined-apis.yaml \
  --existing /secure/path/operations-v0.3.3.json \
  --baseline /secure/path/operations-v0.3.7.json \
  --check
```

The generator requires the exact checksum-pinned `v0.3.3` seed and `v0.3.7` retention baseline.
It preserves all previous IDs and records historical-source metadata for routes absent from the
newer document. It rejects input/output aliases, including symlinks and hard links, and never
uses the output as its own source of trust.

The provenance and registry design was informed by the public MIT-licensed
[`grandcamel/anvilogic-as`](https://github.com/grandcamel/anvilogic-as) project; no endpoint facts
or source code were copied from it.
