# Hardening and workflow roadmap

Updated: 2026-12-07. Baseline: private authority commit `a5c5e60`, version `0.3.6` Alpha.

Prioritize a hardening patch before adding endpoint workflows. The implementation separates
configuration, transport, invocation, contracts, and output, but synthetic offline probes exposed
gaps in diagnostic privacy, schema conversion, exporter validation, and output publication.
The baseline quality gate passed on Python 3.12.3 with 231 tests; that result did not cover these
edge cases or establish live endpoint behavior.

## First milestone

Patch `0.3.7` is published as a source-only Alpha prerelease. The
[release record](V0.3.7_RELEASE.md) records the verified private/public refs and validation.
The four fixes below merged into the private authority branch through
[PR #37](https://github.com/hubert-cumberdale/avl-cli/pull/37) on 2026-11-30 and are recorded under
the `0.3.7` release. The immutable v1 schema bytes and operation registry are unchanged.

| Priority | Finding confirmed at baseline | Implemented behavior |
| --- | --- | --- |
| High | Manual and operation validation messages can echo an invalid sensitive field value. | Emit safe locations and constraint descriptions without payload values or raw schema exceptions. |
| High | OpenAPI conversion removes property names matching `nullable`, `readOnly`, and `writeOnly`. An integer property named `nullable` accepts a string. | Convert schema objects with context; preserve property/component names and literal enum, default, example, and extension data. |
| High | A present null scenario object is treated as absent; malformed stage order can be reconstructed from group results and accepted. | Exclude only genuinely absent scenario fields. Reject malformed present objects and invalid stage order before writing artifacts. |
| Medium | A response destination created after the existence check is overwritten without `--force`. | Publish without replacement atomically; preserve competing files and clean up temporary output on failure. |

Focused positive and negative regressions cover request and response validation, manual model
validation, exporter classification and ordering, and file-publication failure handling. They also
cover dynamic object keys, literal enum data, escaped local schema references, symlinks, unsupported
hard-link filesystems, and preservation of existing output after a failed forced replacement.

The implementation quality gate passed on Python 3.12.3 with 289 tests, Ruff, mypy, dependency and
release-contract checks, independent secret scanning, and tracked-source/built-wheel public-safety
inspection. A fresh constrained environment with the exact release tools passed the same gate
against clean checkout `3c9c4d4`. The dependency audit reported no known vulnerabilities in the
active constraints. Both archives built without isolation and passed exact-schema and full-content
public-safety inspection. A fresh wheel install passed command discovery, missing-catalog handling,
synthetic JSON/YAML validation, safe diagnostics, and offline preview checks. Its v1 schema bytes
match `v0.3.1`; the operation registry is unchanged.

The Python 3.10-3.13 CI matrix passed on PR #37 head `e9b26f1`. The operator confirmed the required
local platform/tool review acceptance and authorized merging that tested head on 2026-11-30.
The companion playbook acceptance is recorded below under
[governance](GOVERNANCE.md#change-discipline). Versioned checks and publication are complete
under [the release procedure](PUBLIC_RELEASE.md).

## Exporter operability milestone

Implementation merged through [PR #39](https://github.com/hubert-cumberdale/avl-cli/pull/39) on
2026-12-01 and is included in the `0.3.7` release. The full quality gate passes with 364 tests,
Ruff, mypy, dependency/contract checks, secret scanning, and source/wheel public-safety inspection.
Read-only destination preflight precedes client creation; a complete four-artifact staging directory
is published atomically. Aggregate stderr
progress and exit-130 interruption recovery retain the request and retry boundaries. Offline
`threat-scenarios verify --input-dir` checks private permissions, schema identity, hashes, records,
topology, counts, and CSV consistency without credentials, configuration, or network access.

The workflow and acceptance criteria were defined in [EXPORTER_OPERABILITY.md](EXPORTER_OPERABILITY.md)
before adding verification. Failure injection covers partial writes, interruption, publication races,
and malformed/tampered bundles. A golden-record comparison confirms all four artifact bytes match
the merged milestone-one writer. The v1 schema, manifest fields, and operation registry are unchanged.
All four Python 3.10-3.13 CI jobs pass on reviewed head `5430431`. Review found no blocking issues;
the operator explicitly approved review and merge on 2026-12-01. The installed-wheel smoke checks
and companion pinned offline exercise pass.

The accepted companion is `../security-platform-playbooks` (no remote), local `main` commit
`748f607a281c804478cb4753afb558a83bcf5f71`, fast-forwarded from `docs/exporter-operability`.
Its workflow is `validated` for the pinned offline checks with validation date 2026-12-01. Its
documentation quality gate and extended preview/bundle-verification/reconciliation exercise pass
in an isolated checkout. Implementation, review, and v0.3.7 publication are complete. Offline validation does not qualify
live tenant behavior.

## Post-release adoption

The published source matches the reviewed release and passes public branch/tag Python 3.10-3.13
CI. Public `main` contains one sanitized commit, prior release tags are retained, the provenance
manifest verifies against a fresh checkout, and both prereleases have zero assets.

The accepted local handbook `main` is `52bd54dc32381716653c623919f4ab1bd98c916c`,
fast-forwarded from `docs/anvilogic-v0.3.7`. It replaces the temporary Anvilogic implementation
pin with `v0.3.7`, fixes the scheduled job's stale checkout, supports explicit release-tag
resolution, and checks CI pins against the contract fixture. All 15 handbook tests, strict docs
checks, and the released-pin offline exercise pass. The operator confirmed the required central
platform/tool review acceptance of tested revision `370d1a8` and authorized promotion and merge
on 2026-12-01. The workflow is `validated` for the pinned offline checks; live tenant behavior
remains unqualified.

Operator evidence assessments now use published v0.3.8. A repeated synthetic installed-wheel
assessment checks the offline procedure and aggregate invariants without contributing operator evidence.
The authentication disposition in #13 and lack of aggregate reports in #20 are unchanged; no
evidence-backed v0.4 workflow is qualified. The development exception below permits experimental
work despite those evidence gaps.

## Registry maintenance after source drift

The [8.16 refresh](REGISTRY_8_16_REFRESH.md) maintains generic wire facts independently of v0.4
selection. It preserves every existing ID and method/path/risk mapping, adds 40 operations, and
labels 16 historical public routes rather than deleting or rewriting them. Source generation
requires the pinned document, independent private seed, and retention baseline. The three exporter
routing/query/body/risk facts retain their behavior. No workflow or later evidence gate advances.

The refresh is published in [v0.3.8 Alpha](V0.3.8_RELEASE.md). Candidate validation covered
constraints, archives, installed-wheel behavior, compatibility, and the full Python CI matrix.
After explicit operator authorization, the public snapshot and matching source-only Alpha
prereleases were published and verified on 2026-12-05. Public branch/tag Python 3.10-3.13 CI
passes, the manifest matches the tagged private source, and both prereleases have zero assets.
The v0.3.7 refs and accepted handbook pin remain unchanged. Handbook adoption of v0.3.8 needs
separate offline validation and platform/tool review.

Published [v0.3.9 Alpha](V0.3.9_RELEASE.md) adds an opt-in JSON completion summary for scripts.
Its [acceptance criteria](EXPORTER_OPERABILITY.md#json-completion-summary-scope-and-acceptance)
preserve default output, requests, artifact bytes, schema identity, and all collection safety gates.
Synthetic tests cover stdout/stderr separation, findings review, empty runs, and failure recovery.
It introduces no endpoint workflow and does not require adopting a new handbook pin.

Publication completed on 2026-12-06 after operator authorization of the exact public snapshot.
Its manifest matches the private tagged source, public branch/tag Python 3.10-3.13 CI passes,
and both matching prereleases have zero assets. Earlier release refs and accepted handbook pins
remain unchanged.

Published [v0.3.10 Alpha](V0.3.10_RELEASE.md) includes the existing-workflow usability improvement
`verify --findings-summary`.
Its [scope and tests][findings-scope] preceded implementation:
fixed public categories, unknown kinds bucketed without echoing them, counts reconciled after
complete verification, and preserved default output and private artifacts. It is not in v0.3.9
and needs no new endpoint or authentication evidence.

Publication completed on 2026-12-07 after operator authorization of the exact public snapshot.
The manifest matches the private tagged source, public branch/tag Python 3.10-3.13 CI passes,
and matching public/private prereleases have identical notes and zero assets. Earlier release
refs and accepted handbook pins remain unchanged.

[findings-scope]: EXPORTER_OPERABILITY.md#next-usability-task-offline-findings-breakdown

The operator selected comparison of two verified export runs as the next usability task, now
merged in [PR #56](https://github.com/hubert-cumberdale/avl-cli/pull/56) as
`threat-scenarios compare` and included in the unpublished
[v0.3.11 Alpha candidate](V0.3.11_RELEASE.md).
Its [comparison contract](EXPORTER_OPERABILITY.md#next-usability-task-compare-verified-runs)
defined aggregate scenario deltas, exact manifest fingerprints, full verification of both inputs,
privacy, and count reconciliation before implementation. Equivalent tenant/visibility/scope is
explicitly unproven. Synthetic tests cover reordered/changed inputs, privacy, tampering, and
unchanged artifacts. This command is not included in v0.3.10 and changes no released contract.

A 2026-12-05 review of tracking issues #13 and #20 found no newer authentication disposition or
aggregate operator reports. This was not a new vendor-source audit. Gate #13 remains insufficient,
later qualification gates remain deferred, and no v0.4 workflow is selected. The operator then
accepted those authentication unknowns for continued development, as recorded below.

## Continued development with accepted authentication limits

On 2026-12-05 the operator asked to record the unavailable authentication evidence and proceed.
The [decision](DECISIONS.md#2026-12-05-accept-authentication-limits-for-continued-development)
allows bounded experimental read-workflow design, implementation, and offline tests against
reviewed wire contracts. Authentication evidence stays `insufficient`, with development
disposition `accepted limitation`. Vendor authentication statements and aggregate operator demand
are no longer prerequisites to this development track.

The next implementation must first define one workflow, its acceptance criteria, known wire
facts, and unverified behavior. Use synthetic offline tests and preserve authentication defaults,
TLS, timeouts, redirect suppression, redaction, apply gates, and retry rules. This decision does
not select a workflow or authorize new live tenant validation, authentication replay, cross-tenant
probing, automatic pagination, mutations, or a lifecycle/distribution change. Evidence collection
continues independently toward qualification; it no longer blocks all development.

## Subsequent milestones

| Sequence | Owner | Scope | Exit gate |
| --- | --- | --- | --- |
| Parallel evidence campaign | Maintainers and vendor evidence owners | Resolve authentication first, then envelopes, pagination/completeness, support, and parameter requiredness. Gather only aggregate operator assessment outcomes. | Exactly one candidate clears every applicable gate and is selected in the existing selection record. |
| Experimental development | CLI maintainers | Define one bounded read workflow, implement reviewed wire facts, add synthetic offline tests, and document accepted authentication limits. | Review explicit scope and acceptance criteria; preserve safety invariants and label unverified behavior. |
| Evidence-backed v0.4 qualification | CLI maintainers | Qualify one selected read workflow and its cross-tool playbook updates. | Demonstrate documented authentication, errors, completeness, drift handling, and unchanged safety invariants. |
| Later maturity decision | Maintainers and product owners | Assess adoption, compatibility, support burden, release automation, and distribution readiness. | Explicit acceptance criteria and separate review precede Beta or broader distribution. |

The [evidence campaign](POST_V0.3.5_EVIDENCE_CAMPAIGN.md) governs qualification. Its recorded
authentication gate remains insufficient and no v0.4 workflow is selected. Experimental development
follows the accepted limitation above. Dates for qualification depend on authoritative evidence
availability; registry facts alone do not establish supported semantic workflows.

The [2026-12-01 authentication review](AUTHENTICATION_EVIDENCE_2026-12-01.md) identifies a newer
public contract with explicit authentication declarations. Credential scope/lifecycle, tenant
boundaries, and required failure distinctions remain unresolved. The separate [registry refresh](REGISTRY_8_16_REFRESH.md) reviews wire-fact maintenance with
source and retention guards; it neither advances later evidence gates nor selects a workflow.

## Independent offline calibration track

The platform team owns obtaining same-platform covered controls for the missing containers, IaaS,
network-device, and SaaS quotas recorded in [project state](STATE.md). Preserve the deterministic
12-gap/12-control pilot and human review. A failed positive control stops calibration; false gaps
are removed and replenished under the established rules. Keep `submission_authorized` false.
This data and review work does not block CLI hardening and authorizes no model call, upload,
assessment application, or change to platform quotas.

## Documentation and integration acceptance

Keep README, architecture, state, and release notes aligned with implemented behavior. Reference
the release-tooling requirements for current pins to avoid stale duplicated version claims.

The first milestone tightens exporter acceptance of malformed source data. The corresponding local
playbook update covers rejected input, recollection/recovery, the temporary exact Anvilogic pin, and
the local-only review route:

- Repository: `../security-platform-playbooks` (no remote).
- Branch: `main`, fast-forwarded from `docs/anvilogic-hardening`.
- Commit: `947f07b9adbdcf5dc36177a4b4a8714108d472f0`.
- Status: accepted by the operator following the explicit platform/tool review-gate confirmation.
  Workflow metadata, contract fixtures, repository safety, lint, tests, strict MkDocs, and pinned
  offline previews/reconciliation pass in an isolated checkout. The workflow is `validated` for
  those offline checks with validation date 2026-11-30; this does not qualify live tenant behavior.

The documentation and review gate for this milestone is satisfied. Later exporter changes need
their own impact assessment. Endpoint scope, authentication flows, apply gates, mutation retries,
schema bytes, source-only Alpha distribution, and the separation of offline calibration from
submission stay within [governance](GOVERNANCE.md).
