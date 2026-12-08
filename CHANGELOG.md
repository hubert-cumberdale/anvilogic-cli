# Changelog

## Unreleased

## 0.3.11 - 2026-12-08

- Add offline `threat-scenarios compare --before-dir --after-dir` for aggregate scenario additions,
  removals, changes, and unchanged counts after both bundles pass complete verification. Bind input
  summaries to exact manifest fingerprints, preserve private artifacts and default verify output,
  and explicitly leave tenant/visibility/scope equivalence unverified.
- Record verified v0.3.10 publication and the comparison acceptance criteria defined before
  implementation. Retain Alpha status and accepted authentication limitations.

## 0.3.10 - 2026-12-07

- Add `threat-scenarios verify --findings-summary` for an opt-in aggregate breakdown of verified
  findings into fixed public categories and `other`. Preserve default output, offline behavior,
  artifact bytes, and human review requirements; never echo unknown kinds or private details.
- Refresh the reviewed constraints to idna 3.21 and PyYAML type stubs 6.0.12.20261122.
- Record verified v0.3.9 publication and define the findings-summary acceptance criteria before
  implementation, retaining the accepted authentication limitations for bounded development.

## 0.3.9 - 2026-12-05

- Add `threat-scenarios export --output-format json` for a completion summary after atomic
  publication, including aggregate counts, attempts, schema identity, and explicit verification
  and findings-review indicators. Keep progress on stderr and the default text completion.
- Record verified v0.3.8 publication and the operator's acceptance of authentication evidence
  limitations for continued bounded development. Evidence remains insufficient for qualification;
  existing authentication behavior and security defaults retain their released contracts.

## 0.3.8 - 2026-12-03

- Refresh registry wire facts to pinned OpenAPI 8.16.0.0: add 40 operations while preserving all
  344 existing IDs and routes. Label 16 retained historical public entries separately from the
  347 current public and 21 private-only entries; keep historical source metadata and dates.
- Resolve five case-body requiredness unknowns to documented optional bodies and allow the
  documented case-creation `source` query name. Keep method-based apply gates and retry policy.
- Require an independent v0.3.7 retention baseline for generation, reject input/output aliases,
  and block both known complete upstream YAML snapshots from distributable artifacts.
- Review supplied 8.16 schema/Markdown consistency and offline model loading; record bounded
  token-lifecycle and organization-access facts while retaining the authentication evidence gate.
- Record authentication declarations and source drift in the public OpenAPI document while
  retaining the insufficient authentication-gate disposition.
- Record verified v0.3.7 publication, move the offline assessment procedure to the patched release,
  and record the accepted, validated central-playbook release-pin revision.

## 0.3.7 - 2026-12-01

- Check export destinations before network access and publish complete four-artifact runs with one
  atomic directory rename. Preserve populated destinations and clean up owned staging on handled
  failure; retain the v1 record schema, manifest fields, and deterministic artifact bytes.
- Add aggregate stderr progress with `--progress`/`--no-progress` and interactive-terminal defaults.
  Report interrupted exports as exit 130 with verification/recollection recovery instructions.
- Add offline `threat-scenarios verify --input-dir` for private permissions, schema identity,
  artifact hashes, record topology, counts, and CSV consistency. Emit aggregate JSON only, use exit
  6 for verification failure, and retain separate human review of findings.
- Prevent validation diagnostics from echoing payload values or dynamic object keys; emit safe
  constraint descriptions and suppress raw schema-evaluation exceptions.
- Convert only OpenAPI schema objects, preserving keyword-like property/component names and literal
  enum/default/example/extension data, including across recursive local references.
- Reject present null or malformed scenario objects, missing or malformed stage order, conflicting
  aliases, and malformed present stage/group definitions instead of inferring missing topology.
  Preserve absent-object non-scenario classification, explicit empty topology findings, and the
  immutable v1 export schema.
- Publish new response files atomically without replacing a concurrent destination. Forced atomic
  replacement preserves the old file when publication fails; unsupported hard-link filesystems fail
  closed for new output.
- Document the hardening and workflow roadmap, acceptance gates, and the central-playbook release
  dependency for stricter exporter validation.
- Allow draft tool PRs to reference a local-only playbook by repository, branch, and exact commit;
  retain required platform/tool review before readiness and release.
- Refresh isolated bootstrap, build, and audit tool pins in `release-requirements.txt`; align build
  and development declarations with reviewed constraints.
- Refresh the constrained runtime, development, and typing dependencies, including certifi
  2026.11.20 and PyYAML 6.0.4. Allow HTTPX 0.29 while retaining Python 3.10 support, verified TLS,
  explicit timeouts, redirect suppression, and existing retry policy.
- Prepare weekly grouped dependency updates with separate Python security groups and manual review.

## 0.3.6 - 2026-10-09

- Fix [public issue #1](https://github.com/hubert-cumberdale/anvilogic-cli/issues/1): complete,
  stable threat-scenario exports could fail with `Collection changed or was incomplete after
  one restart` because of cross-page ordering, distinct stage/group IDs, or non-scenario list
  items. The fixes below preserve genuine drift and completeness failures and the one-restart
  limit. They are covered by offline synthetic regression fixtures.
- Add a repository-only private Daybreak calibration-pilot preparer. It verifies the full input
  hash and permission chain, selects a deterministic fixed-platform set of 12 distinct gaps, pairs
  12 same-platform covered controls, emits an atomic review package with aggregate-only terminal
  output, and supports fingerprint-bound human review and deterministic false-gap replenishment.
  Model submission, upload, and assessment application remain unapproved and impossible here.
- Document the private offline AttackIQ reconciliation workflow: stabilize both product exports,
  map identifiers by exact canonical ATT&CK ID and platform, distinguish gaps from missing source
  metadata, and emit only pending human-reviewed Daybreak work. Add no endpoint, command, schema,
  model call, upload, assessment mutation, or v0.4 workflow.
- Replace the threat-scenario exporter's cross-page descending-range requirement with two complete
  list sweeps that each reconcile metadata and exact unique counts, require an identical
  scenario-ID-to-modification-time snapshot, record source range ordering, and sort the verified
  snapshot locally. Preserve the three reviewed operations, one restart, fail-closed behavior,
  private artifacts, and immutable v1 JSONL schema.
- Resolve ordered stages through the detail response's explicit stage-to-group references before
  joining group-query identifier membership. Require exact stage definitions, group definitions,
  references, and per-group membership cardinality instead of assuming stage and group IDs share a
  namespace; emit overlapping group memberships once in the stage-level identifier union.
- Detail-inspect every stable list item and classify items without a `threatScenario` object as
  non-scenarios before group lookup. Record their IDs only in private findings and include aggregate
  classification counts in the manifest source; malformed present objects still fail closed.
- Preserve proven stage membership when a linked identifier detail returns HTTP 403 or 404 by
  emitting an un-enriched placeholder and private finding. Keep every other HTTP failure fatal.
- Extract exact canonical ATT&CK technique tokens from the allowlisted identifier description when
  dedicated MITRE fields provide labels only. Do not infer name-to-ID mappings, and retain findings
  for identifiers with no explicit canonical token.
- Close the completed v0.3.5 milestone and document the post-release aggregate-only evidence
  campaign, ordered evidence gates, fail-closed v0.4 selection rule, and post-selection test scope.
  No new workflow, command, endpoint, or release channel is added.

## 0.3.5 - 2026-09-23

- Route model and contract JSON/YAML through one strict offline loader while preserving Markdown
  catalogs and schema-only catalogs. Keep aliases rejected, add precise remediation, and document
  an operator-controlled trusted YAML-to-JSON workflow.
- Move request validation and transport orchestration out of the CLI parser without changing
  commands, operation IDs, mutation gates, output formats, or response-file behavior.
- Harden OpenAPI 3.0 validation for recursive local references, composition, nullable values,
  request/response `readOnly` and `writeOnly` direction, formats, and constraints. Reject
  unsupported validation keywords instead of silently ignoring them.
- Add `adoption assess`, an offline aggregate-only harness for operator-controlled contracts and
  sanitized request/response fixtures. It has no transport or output-file capability and neither
  renders nor retains payloads.
- Record the v0.3.5 hardening milestone and a prioritized issue backlog without expanding endpoint
  families, mutation semantics, registry facts, distribution channels, or lifecycle claims.

## 0.3.4 - 2026-09-23

- Evolve the reviewed operation registry to v4 while preserving all 344 IDs and method totals.
  Record 94 required bodies, 58 optional bodies, 12 conservative private-only unknowns, and 180
  bodyless operations from the unchanged checksum-pinned public source and an independently pinned
  v0.3.3 registry seed.
- Enforce named-invocation body presence: require known-required and private-unknown bodies, allow
  documented optional bodies to be omitted, and reject bodies for bodyless operations.
- Add opt-in `invoke --validate-request` and `--validate-response` using a caller-controlled full
  OpenAPI 3.0.x JSON/YAML document. Resolve exact method/path contracts, support inline and local
  JSON Pointer schemas, reject external references, and never fetch at runtime.
- Validate requests before transport and select response schemas by exact status, status family,
  then `default`. Keep validation silent on success, preserve HTTP exit 5 for valid documented
  errors, and retain mutation apply gates and non-retry behavior.

## 0.3.3 - 2026-09-22

- Adopt the checksum-pinned public Anvilogic OpenAPI 3.0 document as authoritative evidence for
  documented wire facts and publish a distilled 344-operation union: 317 public operations plus
  27 provisional private-evidence compatibility operations.
- Preserve all 74 existing operation IDs, merge public and private evidence for 47 overlaps,
  expand 11 query allowlists, and add DELETE/PATCH/PUT coverage without weakening apply gates or
  mutation retry rules.
- Add a deterministic local OpenAPI registry generator that verifies title, version, SHA-256,
  operation counts, collision-free path-derived IDs, and an independently pinned `v0.3.2`
  private-fact seed without bundling the upstream YAML.
- Accept operator-controlled local OpenAPI YAML/YML model documents through safe YAML parsing,
  while preserving JSON and Markdown support, requiring acyclic JSON-compatible YAML values, and
  rejecting URI-valued model paths.
- Expand provenance, coverage, release, package, and full-archive public-safety controls for the
  mixed-evidence registry and upstream copyright boundary. Require lightweight release tags at
  the private authority tip and preserve the exact threat-scenario v1 schema bytes.

## 0.3.2 - 2026-09-22

- Publish the first source-only public Alpha snapshot through a deterministic one-commit mirror,
  with a provenance manifest and no private Git history or attached package assets.
- Remove the supplied model export and compiled catalog from the release tree and package. Require
  `--models-path` or `ANVILOGIC_MODELS_PATH` for model commands and explicit payload validation.
- Replace traffic-derived counts, statuses, samples, and model bindings with a distilled operation
  fact registry carrying risk, confidence, evidence class, and last-verified metadata.
- Add provenance and operation-coverage ledgers, independent secret scanning, tracked-source and
  wheel public-safety checks, and public-mirror generation tests.
- Preserve POST apply gates, the threat-scenario CLI, and the exact v1 record schema bytes.

## 0.3.1 - 2026-09-22

- Repair the threat-scenario collector to use the verified scenario-list and full-detail stage
  membership contracts, and fail closed on inconsistent pagination, sorting, hit identity,
  ordering, membership totals, duplicate entries, malformed membership, and unverified response
  envelopes. Only validated group results supply stage membership. The immutable v1 record schema
  and CLI interface are unchanged.

## 0.3.0 - 2026-09-14

- Add an apply-gated all-visible threat-scenario export with stable pagination, one drift restart,
  ordered stage and identifier normalization, private JSONL/CSV output, findings, and hashed
  completeness manifests.
- Formalize each JSONL record as an immutable strict v1 JSON Schema contract, add deterministic
  offline schema discovery and pre-write validation, and bind manifests to the schema digest.
- Add release alignment and package-data checks while retaining Alpha status and private GitHub
  prerelease distribution.

## 0.2.0 - 2026-09-03

- Reconcile sanitized browser traffic into 74 observed operations covering 120 exchanges.
- Add operation discovery and governed named invocation with path/query allowlisting.
- Bind 11 operations to exported models where every captured sample validated.
- Confirm Bearer authentication for observed traffic while preserving configurable auth.
- Exclude the authentication handshake and retain no raw captured values.

## 0.1.0 - 2026-09-02

- Add the initial schema-aware Anvilogic CLI.
- Compile all 809 supplied OpenAPI model fragments into a deterministic bundled catalog.
- Add generic API calls with configurable authentication, TLS verification, timeouts, safe-method
  retries, redirect suppression, request/response model validation, redacted previews, and
  mutation apply gating.
- Add secure configuration/output persistence, stable exit codes, tests, CI, and governance docs.
