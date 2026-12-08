# Exporter operation and verification

The operator workflow is to collect into a new or empty private run directory, verify the complete
artifact set offline, and review findings before handing records to another tool. This milestone
preserves the three reviewed operations, apply gate, two-sweep completeness checks, one restart,
four artifact names, manifest fields, and immutable v1 record schema.

## Destination and publication contract

An applied export checks the destination before creating a client or sending requests. The check
is read-only: it rejects symbolic links, non-directory destinations, nonempty directories, invalid
parent paths, and a nearest existing parent without write/search access. Preview remains local and
does not inspect or modify the destination. Preflight is advisory about later filesystem availability;
publication rechecks the destination because another process may change it during collection.

After every normalized record validates, prepare all four artifacts in a randomized sibling
directory with `0700` permissions and `0600` files. Publish that complete directory with one atomic
rename. An existing empty destination may be replaced; a populated destination, file, or symbolic
link must never be replaced. Filesystems that cannot perform the directory publication fail closed.
Handled errors and interrupts remove only the staging directory created by that invocation.

## Progress and interruption

`--progress` enables aggregate progress on stderr; `--no-progress` disables it. By default progress
is enabled only on an interactive stderr. Reports contain attempt, list-sweep/page counts, processed
detail counts, and phase names. They contain no identifiers, titles, hosts, payloads, or credentials.
Progress does not add requests or change retry behavior, and stdout retains the success summary.

An interrupted applied export exits 130 with a recovery instruction. An interrupt at the publication
boundary may leave a complete run, so verify any destination before using it. Retry into a new run
directory after collection failure; there is no automatic resume. An unhandled process kill may
leave a private staging directory. Remove abandoned staging data only under local retention policy
after confirming that its creating process has stopped.

## Offline verification workflow

```bash
anvilogic threat-scenarios verify --input-dir /secure/path/anvilogic-run
```

Verification reads only the four named local artifacts. It loads no configuration, credentials,
models, or transport and creates or repairs no file. Success emits JSON containing `verified`, the
schema ID, aggregate counts, and whether findings still require review. Failure exits 6 with a
value-free diagnostic. Successful verification proves internal artifact consistency, not source
authenticity, live visibility, semantic coverage, or analyst acceptance of findings.

Acceptance requires:

- A real directory with exactly the four artifact names and regular nonsymlink files; require
  `0700`/`0600` on POSIX platforms.
- Strict JSON, complete manifest, v1 schema identity/version/exact-byte digest, valid attempt count,
  and exactly the three expected artifact hash entries with permission declarations.
- Matching hashes; valid v1 JSONL records with unique scenario IDs; consistent stage order and
  unique stage/identifier membership within their containing record/stage.
- A v1 findings document, aggregate counts recomputed from the records/findings, and a CSV view
  matching those normalized records. Source totals/classification, when present, must reconcile
  with scenario records and excluded-item findings. Findings require separate human review.
- Synthetic failure-injection coverage for write failure, interruption, destination races,
  tampering, malformed records/manifests, unsafe permissions, and symlinks. No tenant calls.

## JSON completion summary scope and acceptance

The v0.3.9 opt-in `export --output-format json` mode makes applied exports usable from
scripts. The default `text` mode keeps the existing completion message. Preview remains its
existing local JSON plan in either mode.

Only after atomic artifact publication succeeds, JSON mode emits one deterministic object on
stdout with `output_dir`, `completeness`, `attempts`, `record_schema`, aggregate `counts`,
`findings_require_review`, and `verification_required`. The schema field is the immutable record
schema ID. `verification_required` is always true: export completion does not replace offline
bundle verification. The findings flag reports whether findings need separate human review.
Progress and diagnostics remain on stderr. Failure or interruption emits no completion object.

Acceptance requires synthetic CLI tests for parseable stdout with progress enabled or disabled,
counts matching the published manifest, findings and empty collections, and unchanged artifact
bytes and request sequences. Invalid formats must fail before configuration, transport, or
filesystem work. Preview must remain local. Publication failures and interruptions must produce
no successful completion summary.

No cross-tool playbook impact: this optional presentation mode is not used by the accepted
coverage playbook. Its existing commands, stdout, artifacts, schema bytes, safety gates, and
workflow states retain their accepted behavior. No handbook pin adoption or live tenant
validation is part of this change.

## Next usability task: offline findings breakdown

The v0.3.10 opt-in `verify --findings-summary` provides a
presentation mode for operators who need to understand why a verified bundle still requires
findings review. The breakdown uses the same findings objects already loaded and hash-checked
by the verifier, without rereading artifacts or adding another parsing path. It is not in v0.3.9.

On verification success only, the option adds `findings_by_kind` to the aggregate JSON result.
Use fixed buckets `non_scenario_list_item`, `unavailable_identifier`, `malformed_identifier`,
`missing_stages`, and `other`, including zero counts. Any unknown, absent, or non-string kind
belongs to `other`; never render arbitrary kind names, identifiers, messages, status details,
or other finding values. The bucket sum must equal the verified findings count.

Acceptance requires:

- Existing verify output remains identical without the option. The option still requires all
  existing hash, schema, topology, permission, count, and CSV checks to pass before any output.
- Empty and mixed-category bundles reconcile to the manifest count. Unknown or malformed kinds
  never enter output as strings, object keys, or diagnostics.
- `findings_require_review` retains its existing meaning. Category counts do not mark a finding
  reviewed, establish semantic coverage, or authorize downstream actions.
- Verification stays offline, loads no configuration/credentials, writes no files, and preserves
  all four artifact bytes and modification times. Synthetic tests cover tampering and private
  values.

No cross-tool playbook impact: this optional presentation change is not consumed by the accepted
coverage playbook. Its default verify output, artifact contracts, validation states, safety gates,
and pinned versions retain their accepted behavior. No handbook pin change, tenant call, endpoint,
artifact/schema change, or authentication assumption is included.

## Next usability task: compare verified runs

Implemented on unreleased development source:
`threat-scenarios compare --before-dir PATH --after-dir PATH` compares scenario records from two
private local bundles. Both inputs must pass the existing complete
offline verifier before any comparison output. Reuse the verified in-memory records, findings,
counts, and exact manifest bytes; do not reopen artifacts or introduce a second validation path.

Success emits one aggregate JSON object with `compared`, `record_schema`, `before`, `after`,
`scenarios`, and `scope_equivalence_verified`. Each input summary contains its exact
`manifest_sha256`, aggregate `counts`, and `findings_require_review`. Scenario counters are
`added`, `removed`, `changed`, and `unchanged`, matched by scenario ID. Compare decoded record
values: object key and JSONL record order do not matter; array order and record fields do.
Findings themselves are not compared. Output contains no paths, IDs, titles, finding contents,
or caller-controlled object keys.

`scope_equivalence_verified` is always false. Internal artifact consistency cannot establish
that inputs cover the same tenant, visibility, or collection scope. Added/removed means present
in only one input, not proof of product creation/deletion or changed semantic coverage. Each
input's findings still require human review.

Acceptance requires:

- Empty, identical, reordered, disjoint, added/removed, and changed-record inputs reconcile:
  before scenarios equal removed plus changed plus unchanged; after scenarios equal added plus
  changed plus unchanged. Comparing a bundle with itself reports all scenarios unchanged.
- Both inputs meet every existing permission, hash, schema, topology, count, and CSV requirement.
  Invalid first or second input exits 6 with value-free diagnostics and no stdout.
- Every artifact is read once per input verification; counts, records, and fingerprints come
  from those same validated objects/bytes. Default verify output remains byte-identical.
- Comparison stays offline without configuration or credentials and writes no file. Preserve
  all input bytes and modification times. Synthetic private values never appear in output.

No cross-tool playbook impact: this optional local command is outside the accepted playbook's
command sequence. Its existing verification output, artifact contracts, validation states, safety
gates, and tool pins retain their accepted behavior. No new endpoint, artifact/schema,
authentication behavior, scope-equivalence claim, or handbook pin adoption is included.
Comparison is included in the unpublished [v0.3.11 Alpha candidate](V0.3.11_RELEASE.md)
and is not included in v0.3.10.

## Integration acceptance

The companion local playbook for destination preflight, atomic publication, interruption recovery,
and verification before reconciliation was reviewed and accepted with PR #39 on 2026-12-01.
[The roadmap](ROADMAP.md#exporter-operability-milestone) records the exact accepted commit and
pinned offline validation. Later workflow changes retain their own platform/tool review gate.
Broader endpoint work, model submission, uploads, assessment application, and distribution changes
remain separate.
