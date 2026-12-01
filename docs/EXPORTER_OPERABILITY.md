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

## Integration acceptance

The companion local playbook for destination preflight, atomic publication, interruption recovery,
and verification before reconciliation was reviewed and accepted with PR #39 on 2026-12-01.
[The roadmap](ROADMAP.md#exporter-operability-milestone) records the exact accepted commit and
pinned offline validation. Later workflow changes retain their own platform/tool review gate.
Broader endpoint work, model submission, uploads, assessment application, and distribution changes
remain separate.
