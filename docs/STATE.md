# Project state

Last updated: 2026-12-08

- Version: `0.3.11`.
- Lifecycle: Alpha; not production-qualified.
- v0.3.9 exporter usability: opt-in `export --output-format json` emits aggregate completion
  data only after atomic publication, with explicit verification and findings-review indicators.
  Progress stays on stderr. Default output, request sequences, four-artifact bytes, immutable v1
  schema, and apply/retry gates retain their released contracts. The accepted handbook does not
  consume the new presentation option; its pin remains v0.3.7.
- Development policy: on 2026-12-05 the operator accepted the documented authentication gaps for
  bounded experimental read-workflow development and offline tests. Vendor authentication
  evidence and aggregate adoption reports are no longer prerequisites to this track. Gate #13
  remains `insufficient` as evidence, with development disposition `accepted limitation`.
  No new workflow is selected; live validation, authentication replay, cross-tenant probing,
  production qualification, and lifecycle changes require separate scope and approval. The
  [decision](DECISIONS.md#2026-12-05-accept-authentication-limits-for-continued-development) and
  [campaign](POST_V0.3.5_EVIDENCE_CAMPAIGN.md) distinguish development from qualification.
- Release status: v0.3.11 is an unpublished source-only Alpha candidate for the offline comparison
  command. Its [candidate record](V0.3.11_RELEASE.md) tracks scope and release validation.
  v0.3.10 remains published and verified as matching source-only Alpha prereleases.
  Its [release record](V0.3.10_RELEASE.md) records exact private/public refs, manifest verification,
  passing public branch/tag Python 3.10-3.13 CI, identical notes, and zero attached assets.
  Earlier [v0.3.9](V0.3.9_RELEASE.md), [v0.3.8](V0.3.8_RELEASE.md), and
  [v0.3.7](V0.3.7_RELEASE.md) release refs remain unchanged.
- v0.3.10 exporter usability: `verify --findings-summary` adds aggregate findings categories
  after offline verification, using an allowlist and `other` to avoid exposing private values.
  Default output, artifact bytes/modification times, and review requirements remain unchanged. The
  [acceptance criteria](EXPORTER_OPERABILITY.md#next-usability-task-offline-findings-breakdown)
  are implemented with synthetic tests; the option is not included in v0.3.9.
- v0.3.11 candidate exporter usability: `threat-scenarios compare` verifies two local bundles and reports
  aggregate scenario additions/removals/changes/unchanged counts, input manifest fingerprints,
  and findings-review indicators without exposing records or claiming equivalent scope.
  The [comparison contract](EXPORTER_OPERABILITY.md#next-usability-task-compare-verified-runs)
  defined acceptance before implementation; default verify output and private artifact bytes and
  modification times are preserved. The command is not included in v0.3.10.
- v0.3.7 hardening: value-free validation diagnostics, schema-aware OpenAPI conversion,
  rejection of malformed scenario objects and stage order, and atomic response-file publication
  without implicit replacement. These fixes preserve the v1 record schema and operation registry.
  The [roadmap](ROADMAP.md) separates this milestone from exporter operability, the evidence campaign,
  conditional v0.4 work, and later maturity decisions. Clean constrained-environment checks,
  dependency audit, archive inspection, and wheel smoke tests pass locally. The full Python CI
  matrix passed on PR #37, and the operator confirmed the required local platform/tool review
  acceptance before authorizing its merge. The roadmap records the accepted local playbook commit
  and validation scope. Implementation, review, and versioned candidate checks are complete.
- Release channel: private authority repository plus a source-only public GitHub prerelease mirror;
  no attached public package assets and no PyPI publication.
- v0.3.7 exporter operability: read-only destination preflight before transport creation,
  atomic four-artifact publication, aggregate stderr progress, exit-130 interruption recovery,
  and offline artifact verification. The exact record schema, manifest fields, artifact bytes,
  reviewed operations, and apply gate are preserved. The workflow and acceptance criteria are in
  [EXPORTER_OPERABILITY.md](EXPORTER_OPERABILITY.md). PR #39 merged after review and explicit
  operator approval, with all Python CI jobs passing. The roadmap records the accepted local
  playbook commit and its pinned offline validation. Both milestones are included in v0.3.7.
- Post-release adoption: local handbook `main` is
  `52bd54dc32381716653c623919f4ab1bd98c916c`, fast-forwarded from `docs/anvilogic-v0.3.7`
  after the operator confirmed required platform/tool review acceptance and authorized promotion
  and merge. It adopts the released pin and repairs scheduled checkout/validator alignment.
  Its 15-test quality gate and released-pin offline exercise pass; the workflow is `validated`
  for those offline checks with validation date 2026-12-01.
- Model source: no model corpus is distributed. Manual model commands and generic `call` model
  validation accept an operator-supplied Markdown export or JSON/YAML schema catalog. Named
  operation validation requires a full local OpenAPI 3.0.x JSON/YAML document. Both use
  `--models-path` or `ANVILOGIC_MODELS_PATH`; URI-valued paths are rejected.
- Operation source: v0.3.8's 8.16.0.0 refresh with 384 fact entries: 347 current public,
  16 historical public, and 21 provisional private-only compatibility operations. All 344 earlier
  IDs and method/path/risk mappings remain; 40 IDs are added. There are 53 current public/private
  overlaps. Historical routes retain their old source and dates and are labeled in discovery.
  The [refresh record](REGISTRY_8_16_REFRESH.md) defines scope and acceptance. The registry retains no complete
  OpenAPI document, schemas, raw capture, tenant values, counts, samples, statuses, or bindings.
  Registry v4 records 97 required, 80 optional, and seven private-unknown request bodies, plus 200
  bodyless operations.
- Implemented: configuration and environment precedence, configurable API-key schemes, generic
  calls, reviewed operation lookup and named invocation, path/query allowlisting, redacted
  previews, method-based apply gating, bounded safe-read retries, deterministic output, private
  response files, opt-in local model search/show/sample/validation, and the apply-gated all-visible
  threat-scenario export. Named invocation can opt into request and response validation by exact
  method/path resolution from a caller-controlled full OpenAPI document, entirely offline. Model
  and contract JSON/YAML use one strict loader; invocation orchestration is separate from CLI
  parsing and rendering. OpenAPI 3.0 validation covers recursive local references, composition,
  nullable values, directional properties, and supported constraints while unknown validation
  semantics fail closed.
- Adoption evidence: `adoption assess` from v0.3.8 validates versioned, sanitized request/response
  fixtures
  entirely offline against reviewed operation IDs and a caller-controlled contract. It reports
  only aggregate outcomes and has no transport, output-path, or payload-retention capability.
- Threat-scenario contract: the verified `hits`/`searchMetadata` list flow now requires two complete
  sweeps with valid stable metadata, exact unique counts, and identical scenario ID/modification
  time mappings. Source range ordering is recorded rather than trusted, and the verified snapshot
  is ordered locally. Every listed item is detail-classified before group lookup, and non-scenario
  items are recorded in private findings and aggregate source counts. Detail stages resolve through
  explicit group references before exact identifier-membership checks. Group-proven identifiers
  with unavailable 403/404 details retain placeholder membership and private findings; other HTTP
  errors remain fatal. Exact canonical ATT&CK tokens are extracted from dedicated fields and the
  allowlisted identifier description without name inference. One drift restart, normalized private
  artifacts, findings, hashes, and the immutable strict v1 JSONL schema remain in place.
- Collection issue fix: v0.3.6 addresses
  [public issue #1](https://github.com/hubert-cumberdale/anvilogic-cli/issues/1), covering false
  failures from cross-page ordering, distinct stage/group IDs, and non-scenario list items. The
  generic restart error remains for actual collection drift or incomplete membership.
- Downstream interoperability: the normalized v1 JSONL remains the approved handoff to offline
  consumers. This repository owns the export contract and a public-safe integration summary; the
  central platform team owns cross-tool sequencing, compatible refs, approvals, recovery, and
  acceptance in its private handbook. Exact ATT&CK-plus-platform matches remain reviewable
  candidates, missing ATT&CK metadata remains source remediation, and the handoff authorizes no
  model call, upload, assessment apply, new Anvilogic endpoint, or v0.4 workflow.
- Daybreak calibration: a repository-only preparation script validates the private collection and
  reconciliation hash chains, both AttackIQ catalogs, terminal states, packet relationships, and
  permissions before producing an atomic 12-gap/12-control review package. Selection uses fixed
  platform quotas, occurrence/ATT&CK/stable-ID ranking, distinct identifiers, and same-platform
  covered controls. Fingerprint-bound reviewer decisions stop on a failed positive control and
  deterministically replenish false gaps. The AttackIQ reconciler now maps its Linux-distribution
  runtime keys to Linux and `osx` to macOS, and the refreshed private plan has covered mappings for
  Windows, Linux, and macOS. Pilot preparation still fails closed before output because containers,
  IaaS, network devices, and SaaS lack same-platform covered controls. Model access, data sharing,
  submission, upload, and assessment application remain unapproved.
- Public release controls: deterministic checksum-pinned registry generation, provenance ledger,
  operation coverage matrix, independently pinned private seed, sanitized secret scanner,
  tracked-source and complete wheel/sdist boundary scans, distribution inspection, and a
  one-commit mirror manifest tied to the tagged private authority-branch tip.
- Work tracking: the public `v0.3.5 — Hardening and Adoption` milestone closed with all six release
  blockers complete. The post-v0.3.5 evidence campaign retains only aggregate assessment counts by
  candidate workflow and addresses authentication, envelopes, pagination, stability, and relevant
  parameter requiredness in that order. No operator reports are retained, and the public evidence
  audit left the first authentication gate insufficient, so no evidence-backed v0.4 workflow is
  selected. Experimental development may proceed under the accepted limitation above; no
  implementation milestone is defined yet. Mutation evidence and adoption/distribution maturity
  remain separately gated.
- Authentication evidence refresh: the public OpenAPI URL now serves version 8.16.0.0 with a
  different checksum and explicit Bearer/API-key declarations. The
  [bounded source review](AUTHENTICATION_EVIDENCE_2026-12-01.md) records progress without replacing
  the reviewed registry input. Gate #13 remains insufficient for credential scope/lifecycle,
  tenant boundaries, and complete failure semantics; later gates remain deferred.
  The operator-supplied copy matches that schema hash. Its 53-file Markdown export covers 338 of
  347 operations with matching effective security declarations; the v0.3.7 wheel loads 966 models
  offline. The review records partial token lifecycle/organization-access facts and projection
  metadata differences without promoting the gate or importing caller-supplied documents.
- Deliberately absent: bundled model data, raw evidence, private Git history, authentication-flow
  replay, inferred required parameters, automatic pagination outside the reviewed exporter,
  resource-specific mutations, mutation retries, attached public packages, and PyPI distribution.
- Still unproven: authentication scope, required parameters beyond retained path/query facts,
  pagination, response envelopes, endpoint stability, idempotency, and mutation semantics outside
  the reviewed exporter.
