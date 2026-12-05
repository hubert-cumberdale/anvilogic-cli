# Post-v0.3.5 evidence campaign

Status: collecting evidence for qualification. On 2026-12-05 the operator accepted the documented
authentication limitations for continued experimental development. No v0.4 workflow is selected,
and no implementation milestone exists yet.

The campaign uses the offline adoption harness, introduced in v0.3.5, to compare demand and
contract fit without collecting tenant material. The operation registry is a discovery aid,
not evidence that an
endpoint is supported, stable, complete, or suitable for a named workflow.

## Accepted limitation for development

The operator explicitly requested continued development without additional vendor authentication
evidence. Credential scope/lifecycle, tenant isolation, and complete authentication failure
semantics remain unverified. Gate #13 retains evidence status `insufficient`; its development
disposition is `accepted limitation`, not `satisfied` or `not applicable`.

Bounded experimental read-workflow design, implementation, and synthetic offline tests may proceed
against reviewed wire contracts without clearing the ordered evidence gates or collecting adoption
reports first. Define one workflow's scope and acceptance criteria before coding, identify each
unverified behavior, and require review before adding commands. Missing envelope, pagination, or
parameter facts must not be invented. Automatic pagination still requires its completeness
contract, and a documented wire shape does not establish endpoint support.

This development track does not authorize new live tenant validation, credential-failure or
cross-tenant probing, authentication replay, mutations, or distribution/lifecycle promotion.
Existing configured authentication, TLS, timeouts, redirect suppression, redaction, apply gates,
and retry rules remain in force. The qualification track below continues to require evidence;
synthetic tests and operator acceptance do not become vendor facts or operator-demand reports.
See the [decision record][development-decision].

[development-decision]: DECISIONS.md#2026-12-05-accept-authentication-limits-for-continued-development

## Non-negotiable boundary

- Operators keep contracts and sanitized fixtures on systems they control and run every assessment
  offline.
- Maintainers retain only aggregate outcome counts grouped by a public, non-tenant-specific
  candidate workflow name.
- Do not submit or commit contracts, fixtures, request or response payloads, credentials, cookies,
  headers, tenant or user identifiers, private hosts, raw responses, logs, screenshots, HAR files,
  or per-operation results.
- Public documentation may be cited. Authorized private evidence may be reviewed, but only the
  minimum distilled fact and its evidence class may enter the public record.
- Assessment results establish contract fit only. They do not establish authentication behavior,
  pagination completeness, endpoint support, or semantic safety.
- Automatic pagination, resource mutations, and mutation retries remain out of scope. Alpha,
  source-only GitHub prereleases, zero release assets, and no PyPI publication remain in force.

If an input cannot be sanitized without losing the behavior under review, do not submit it and
mark the corresponding evidence gate insufficient.

## Operator assessment

Use the v0.3.8 source, which includes validation hardening and the compatible registry refresh, and
place both inputs outside the repository. A fixture document must use
format version 1 and reviewed operation IDs as documented in the README. Disconnect the assessment
environment from the network if that is part of the operator's evidence procedure; the command
itself has no host, credential, transport, or output-file capability.

```bash
anvilogic adoption assess \
  --contract /secure/operator/path/trusted-openapi.json \
  --fixtures /secure/operator/path/sanitized-fixtures.json
```

Before reporting a result:

1. Confirm every value is synthetic or irreversibly sanitized and contains no tenant-specific
   identifiers or private hostnames.
2. Run the same assessment twice offline and confirm the aggregate JSON is identical.
3. Confirm `evaluated = valid + invalid + unusable` for `request`, `response`, and `total`, and
   confirm the request and response counts sum to the total counts.
4. Keep the contract and fixture document outside the repository and operator-controlled. Do not
   attach either input or a command transcript to an issue.
5. Report only the aggregate fields below. A maintainer adds them to the workflow rollup; the
   submitted inputs are never requested or retained.

```json
{
  "candidate_workflow": "public non-tenant-specific name",
  "assessment_runs": 1,
  "request": {"evaluated": 0, "valid": 0, "invalid": 0, "unusable": 0},
  "response": {"evaluated": 0, "valid": 0, "invalid": 0, "unusable": 0},
  "total": {"evaluated": 0, "valid": 0, "invalid": 0, "unusable": 0}
}
```

All numeric fields are non-negative integers. `assessment_runs` is demand evidence, not a count of
unique tenants or organizations. Maintainers sum matching fields by candidate workflow and retain
no submitter or environment breakdown. Empty placeholder reports are not evidence.

## Ordered evidence gates for qualification

Evidence is reviewed in this order. A later gate cannot compensate for an insufficient earlier
gate. Record each gate as `satisfied`, `not applicable` with authoritative justification, or
`insufficient`; do not use partial confidence to qualify a workflow. These gates do not block
the experimental development track above.

1. [#13 authentication scope and tenant
   behavior](https://github.com/hubert-cumberdale/avl-cli/issues/13) must establish the supported
   scheme, credential scope, tenant boundary, and sanitized failure behavior without authentication
   replay or credential retention.
2. [#15 response envelopes](https://github.com/hubert-cumberdale/avl-cli/issues/15) must establish
   the exact success and documented error statuses, media types, and envelope schema for every
   operation in the candidate. Aggregate adoption results must show whether sanitized request and
   response fixtures can be evaluated by the authoritative contract.
3. [#16 pagination and completeness](https://github.com/hubert-cumberdale/avl-cli/issues/16) must
   establish page inputs, bounds, stable metadata, deterministic ordering, termination,
   deduplication, drift behavior, and a completeness invariant. A non-paginated workflow may use
   `not applicable` only when authoritative evidence proves the response is complete.
4. [#17 endpoint stability and support](https://github.com/hubert-cumberdale/avl-cli/issues/17)
   must establish an authoritative support and lifecycle statement for every endpoint in the
   workflow. A documented wire shape or registry entry is not enough.
5. [#14 documented parameter requiredness](https://github.com/hubert-cumberdale/avl-cli/issues/14)
   must cover every path, query, header, and body parameter needed by the candidate. Requiredness
   may not be inferred from observed traffic, names, examples, or common behavior. Record this gate
   as `not applicable` only when the authoritative contract proves the candidate has no such
   unresolved parameter facts.

Authoritative evidence means a versioned vendor contract or explicit vendor support statement
whose provenance can be reviewed. Sanitized observations can test that evidence, but cannot replace
it. Each gate issue holds only citations, distilled conclusions, aggregate counts where relevant,
and an explicit disposition; it must not hold caller-supplied documents or payloads.

Current gate: #13 is `insufficient`. Vendor-authored [connection setup][api-key-setup] explains how
an administrator generates an API key for the Anvilogic Splunk integration, and the
[Splunk architecture][splunk-architecture] states that integration traffic uses REST over
HTTPS/TLS. Neither source establishes the API authentication header or scheme, credential scope,
candidate-read tenant boundary, cross-tenant behavior, or missing, invalid, expired, unauthorized,
and wrong-tenant credential behavior. The remaining gates have not been dispositioned because the
first gate has not passed.

The [2026-12-01 authentication review](AUTHENTICATION_EVIDENCE_2026-12-01.md) found that the public
OpenAPI URL now serves version 8.16.0.0 with a different checksum and explicit Bearer/API-key
security declarations. This advances the scheme/header evidence, while credential scope and
lifecycle, tenant boundaries, and complete credential-failure semantics remain insufficient.
That authentication review did not adopt the newer document as registry input. The separate
[registry refresh](REGISTRY_8_16_REFRESH.md) now reviews its wire facts with independent source
and retention pins. This does not advance an evidence gate or select a workflow.

The subsequent operator-supplied copy and 53-file Markdown export were also reviewed. Their
security declarations agree for all 338 documented operations, and v0.3.7 loads the supplied
schema offline. Token login/logout descriptions and some organization/MSP access statements add
bounded facts; API-key lifecycle and complete tenant/failure behavior remain insufficient.
Document excerpts and model-field names do not replace an authoritative behavioral contract.

## Selection record for qualification

Issue [#20](https://github.com/hubert-cumberdale/avl-cli/issues/20) is the only selection record.
For each candidate it records the aggregate assessment rollup, relative demand, the disposition of
the ordered gates, and one of `eligible`, `ineligible`, or `insufficient evidence`.

Select exactly one candidate only when all applicable gates are satisfied and its bounded scope can
be stated without unresolved endpoint assumptions. Eligibility also requires authoritative contract
evidence and nonempty aggregate outcomes from sanitized fixtures that remained operator-controlled.
Demand ranks otherwise eligible candidates; it does not waive a gate. If no candidate qualifies,
record that evidence-backed v0.4 qualification is deferred. Experimental development may proceed
under the accepted limitation above. Do not claim a workflow is qualified merely because it
exists in `operations.json`.

Tracking review on 2026-12-01 found no newer authoritative authentication disposition or aggregate
operator report in issues #13 and #20. The recorded gate remains insufficient; this tracking check
was not a vendor-documentation audit. The subsequent bounded source review is linked above.
The rejected vendor outreach recorded in #13 must not
be retried. No new outreach is authorized by this campaign revision.

The v0.3.7 installed-wheel procedure passed two identical synthetic offline assessments with
socket connections blocked, reconciled counts, value-free diagnostics, and unchanged input files.
This is a procedure check and must not be included in operator-demand rollups.

Current result: no aggregate operator reports are retained and gate #13 is insufficient, so
evidence-backed v0.4 qualification is deferred. Authentication uncertainty is an accepted
development limitation as of 2026-12-05. Issue #20 remains open for qualification; no workflow has
been selected by this policy change.

## Qualification milestone after selection

Only after issue #20 names exactly one eligible workflow may maintainers claim an evidence-backed
v0.4 qualification milestone. Experimental implementation can precede that selection under the
development policy above. The qualification test plan must cover:

- supported and failed authentication without exposing credentials;
- all documented request requirements;
- success and error response envelopes;
- pagination termination, deduplication, completeness, and drift, or the reviewed non-pagination
  invariant;
- missing, mismatched, and unsupported contract behavior that fails closed;
- bounded safe-read retries, TLS verification, explicit timeouts, and redirect suppression; and
- the unchanged mutation apply gates, absence of mutation retries, private output handling, secret
  scan, and complete public-safety checks.

The milestone must contain only that workflow, its contract-focused tests, documentation, and
release verification. Other reads, automatic pagination without #16, resource mutations, mutation
retries, Beta status, release assets, and PyPI remain separate decisions.

[api-key-setup]: https://public-docs.anvilogic.com/get-started/onboarding-guide/select-your-data-repository-and-get-data-in/integrate-splunk-as-your-data-repository/connect-to-the-anvilogic-platform
[splunk-architecture]: https://public-docs.anvilogic.com/get-started/reference-architectures/anvilogic-on-splunk-architecture
