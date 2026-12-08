# Operation coverage matrix

The released v4 registry refresh contains 384 fact entries: 347 in the pinned 8.16.0.0
public document, 16 historical public entries, and 21 private-only compatibility entries. Totals
are 169 GET, 161 POST, 22 DELETE, 21 PATCH, and 11 PUT. Source status is explicit in discovery;
public documentation does not establish endpoint support or semantic safety. Tests are offline.

| Surface | Captured | Implemented | Tested | Documented | Publicly releasable |
| --- | --- | --- | --- | --- | --- |
| All 384 registry facts | Yes | Generic `invoke` resolution | Metadata, uniqueness, path, query, body presence/requiredness, totals, and ID generation | Registry and provenance docs | Yes |
| 347 current public OpenAPI facts | Publicly documented | Generic invocation | Deterministic generation and exact method totals | Public source metadata recorded | Distilled facts only |
| 53 current public/private overlaps | Both evidence classes | Generic invocation with stable prior IDs | ID preservation and 11 merged query allowlists | Mixed provenance explicit | Yes |
| 16 historical public facts | Earlier pinned document | Retained IDs/routes with `historical` source status | Exact baseline retention and date/provenance guards | Historical source identified | Distilled facts only |
| 21 private-only facts | Provisional compatibility facts | Generic invocation | Stable IDs and evidence metadata | Limitation explicit | Facts only |
| 169 GET facts | Mixed evidence | Generic invocation; safe-method send behavior | Path/query and request planning | Generic call/invoke docs | Yes |
| 215 non-safe facts | Mixed evidence | Generic invocation, always apply-gated | Apply gates and no mutation retry | Generic call/invoke docs | Yes |
| `post.api.search.scenario-list-view` | Yes | Threat-scenario list and generic invocation | Two-sweep pagination, stable ID/time snapshot, local ordering, totals, drift, apply gate | Exporter contract | Yes |
| `get.api.analytic.use-case` | Yes | Threat-scenario detail and generic invocation | Detail normalization and malformed-response cases | Exporter contract | Yes |
| `post.api.search.scenario-group-query` | Yes | Stage membership and generic invocation | Stage-to-group topology, membership, cardinality, duplicate, conflict, apply gate | Exporter contract | Yes |
| Export JSON completion (v0.3.9) | Manifest aggregates | Opt-in `export --output-format json` | Parseable stdout, unchanged artifacts/requests, findings, empty runs, failures, interrupts | Exporter operation contract | Aggregate summary only |
| Offline findings summary (v0.3.10) | Verified local findings | Opt-in `verify --findings-summary` | Fixed categories, private/unknown kinds, count reconciliation, unchanged default output/artifacts, complete verification | Exporter operation contract | Aggregate summary only |
| Offline run comparison (v0.3.11 candidate) | Two verified local bundles | `compare --before-dir --after-dir` | Scenario deltas, ordering, manifest fingerprints, privacy, both input validations, default verify compatibility | Exporter operation contract | Aggregate counts/fingerprints only |
| Endpoint-specific semantics outside the exporter | Fact only | No | No live or semantic endpoint tests | Limitation documented | Registry facts only |
| Authentication-flow replay | No | No | No | Explicitly excluded | No |
| Mutation retry/idempotency contracts | No | No | No | Explicitly excluded | No |
| Model bindings | Removed | Explicit local validation only | Caller-supplied model tests | Local model workflow | No binding claims |
| 384 local operation contracts | Operator supplied | Opt-in `invoke` request/response validation | Exact matching, recursive local references, composition, nullable and directional properties, constraints, status selection, malformed and adversarial inputs | OpenAPI 3.0.x required | No schemas bundled |
| Sanitized adoption fixtures | Operator supplied | Offline aggregate-only assessment | Positive, negative, unusable, no-network, no-retention, and no-payload-diagnostic cases | Versioned local fixture format | Outcomes only |

## Status rules

- Every registry entry must have `risk`, `confidence`, non-empty `evidence`, and `last_verified`.
- Historical public facts retain original method/path/risk mappings and review dates; absence from
  the current document does not establish retirement or a replacement path.
- Every method/path pair is resolvable by ID and every named query is allowlisted.
- Required or private-unknown bodies must be supplied, optional bodies may be omitted, and
  bodyless operations reject bodies.
- POST, PUT, PATCH, and DELETE never become implicit reads: they remain preview-only without
  `--apply` and are never retried.
- Public releasability applies to the distilled fact row, not to private supporting evidence.
- Only the three named exporter rows claim endpoint-specific implementation and tests.

The canonical per-operation list is
[`src/anvilogic_cli/operations.json`](../src/anvilogic_cli/operations.json); duplicating all 384 rows
here would create a second registry. `OperationCatalog` validates every entry on load, and tests
assert that the three exporter IDs resolve from the same canonical data.
