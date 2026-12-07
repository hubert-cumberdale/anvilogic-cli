# OpenAPI 8.16 registry refresh

Status: implementation complete; published in v0.3.8 Alpha on 2026-12-05. The
[release record](V0.3.8_RELEASE.md) records publication verification.
This is generic operation-fact maintenance, not a
v0.4 workflow selection or an authentication-gate disposition.

## Reviewed inputs and compatibility policy

The operator-supplied 8.16.0.0 document matches the public source already identified in the
[authentication review](AUTHENTICATION_EVIDENCE_2026-12-01.md): title
`Search API Manual Documentation`, OpenAPI 3.0.0, SHA-256
`1a9a4dbcdd019803645e130a209333cbb90babe31e30d53e0aaac513696608ac`.
Only distilled method/path/query/body facts enter the registry. The YAML, Markdown export,
model schemas, examples, and credentials remain outside Git and package artifacts.

The comparison against the 344-entry v0.3.7 registry finds 40 new method/path pairs, 16 older
public pairs absent from the new document, six previously private-only pairs now documented,
and six shared operations with query/body-requiredness differences. Absence is not proof of
endpoint removal. Preserve every existing ID, method/path mapping, and conservative risk; retain
the 16 absent public entries with their old verification dates and explicit historical-source
metadata. Do not rewrite old AI session paths to newer paths or infer replacement relationships.

The generator must verify three independent inputs: the new public document, the existing
v0.3.3 private-fact seed, and a checksum-pinned v0.3.7 retention baseline. None of these input
paths may also be the output. Regeneration must be deterministic and reject changed source bytes,
metadata, counts, ID collisions, or missing baseline facts before replacing the output.

## Expected result and limits

The released registry remains format v4 with 384 stable operation facts: 347 in the current
document, 16 historical public entries, and 21 private-only compatibility entries. There are 74
private-evidence entries in total, including 53 overlaps. Exactly 40 IDs are added and all 344
previous IDs retain their method/path mappings. The immutable v1 export schema stays unchanged.

Expected methods are DELETE 22, GET 169, PATCH 21, POST 161, and PUT 11. Body facts are 97
required, 80 optional, seven private-unknown, and 200 bodyless. Five previously unknown case
bodies become documented optional bodies; case creation gains the documented `source` query name.
The three exporter operation facts and conservative POST apply gates retain their behavior.

This does not implement parameter requiredness registry v5 (#14), replay authentication, add a
resource-specific command, select a v0.4 workflow, change retry/apply gates, submit model work,
or change Alpha/source-only distribution. Scheme declarations and a larger registry do not fill
the unresolved credential scope, tenant boundary, failure semantics, or support evidence.

## Acceptance

- Verify current-source and historical-source metadata independently and retain exact baseline
  ID/method/path mappings, including historical routes.
- Cover historical retention, new-ID collision rejection, body-requiredness updates, conservative
  risk preservation, seed/baseline checksum failures, and input/output alias rejection with
  synthetic tests.
- Regenerate twice from the reviewed local inputs and compare bytes; `--check` must pass without
  writing files. Confirm exporter routing/query/body/risk facts and released v1 schema bytes are unchanged;
  only the exporter facts' review-date metadata advances.
- Run the full quality gate, Python 3.10-3.13 CI, and clean archive/public-safety checks. Update
  README, architecture/state, provenance, and coverage documentation before review.
- Record cross-tool impact against the accepted playbook; no playbook pin promotion or release
  publication follows automatically from this registry candidate.

## Validation record

The full local quality gate passes with 389 tests, Ruff, mypy, dependency/release/contract
checks, independent secret scanning, and tracked-source/built-wheel public-safety inspection.
Python 3.10-3.13 CI passes on implementation head `a73a649`; PR #45 records final-head checks.
Two independent regenerations match bundled bytes, and `--check` succeeds without writing.
All 344 prior ID/method/path/risk mappings match the checksum-pinned baseline. The three exporter
records differ only in review dates, and the v1 schema bytes still match v0.3.1.

Clean wheel and sdist builds pass full-content public-safety and exact-schema checks. A fresh
installed wheel passes current/historical/private-only discovery, old-route preservation,
optional POST preview, the added case query, and the model-input boundary with sockets blocked.
Its exporter preview and all four synthetic artifact bytes match released v0.3.7 exactly, and
offline bundle verification passes. The smoke test asserts imports come from the installed wheel.
Both known complete upstream snapshots remain forbidden from distributable artifacts.

No cross-tool playbook impact: the accepted workflow's three operation IDs, routing, body/query
facts, artifact contracts, preview, and apply/retry gates retain their behavior. Generic operation
discovery gains source-status metadata; that metadata is not consumed by the coverage playbook.
The registry review left existing release refs, handbook pins, and the public snapshot unchanged.
The subsequent v0.3.8 release completed its own preparation and authorized publication procedure;
the accepted handbook pin remains v0.3.7.
