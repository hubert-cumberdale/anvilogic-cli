# Authentication evidence review: 2026-12-01

Disposition: gate [#13](https://github.com/hubert-cumberdale/avl-cli/issues/13) remains
`insufficient`, with newly documented authentication declarations. No v0.4 workflow is selected.

## Source identity and review boundary

The [vendor's public OpenAPI URL][contract] now serves a different document from the reviewed
registry input. Two retrievals on 2026-12-01 were byte-identical. Offline parsing enforced alias
and duplicate-key rejection; no document bytes, schemas, or examples enter this repository.

| Identity | Observed document | Existing registry input |
| --- | --- | --- |
| OpenAPI version | 3.0.0 | 3.0.0 |
| Title | Search API Manual Documentation | Search API Manual Documentation |
| Product contract version | 8.16.0.0 | 8.1.0.0 |
| SHA-256 | `1a9a4dbcdd019803645e130a209333cbb90babe31e30d53e0aaac513696608ac` | `0e96b604ed12ef29007b38f209855f9a5577ae198ee330fa06692ddf876f884c` |
| HTTP operations | 347 | 317 |

The observed file is 1,464,007 bytes. This review covers authentication declarations only. It
does not approve replacing the registry source, importing additional endpoint facts, or changing
the generator's version, checksum, or count guards. The existing checksum guard rejects these
new bytes. At that review, the bundled v4 registry retained its 344 reviewed union entries. The later
[registry refresh](REGISTRY_8_16_REFRESH.md) is a separate wire-fact maintenance change, not an
authentication-gate disposition.

## Findings

The new contract declares HTTP Bearer authentication and an API key in the `X-API-Key` header.
Both appear in root security requirements; operation-level requirements also exist, so do not
claim every operation accepts both. There are 163 operation-level security declarations, 163
documented 401 responses, and 142 documented 403 responses. These are document declarations,
not observed authentication results or proof of endpoint support.

| Gate fact | Disposition after this review |
| --- | --- |
| Authentication scheme/header | Wire declarations are now present in the identified public contract. The older pinned source's absence of declarations is historical. |
| Credential scope and lifecycle | Partial facts: login is described as token issuance and logout as Bearer invalidation. API-key scope, rotation, expiration, and revocation semantics for a candidate read workflow remain insufficient. |
| Tenant boundary | Partial facts: some reads describe caller-organization scope and permission-filtered MSP organization visibility. Complete tenant-isolation and attempted cross-tenant-access behavior remain insufficient. |
| Credential failure behavior | Insufficient: generic 401/403 documentation does not distinguish every required missing, invalid, expired, revoked, insufficient-scope, and wrong-tenant outcome. |

The public [Splunk setup guide][setup] documents integration key creation, and the
[Splunk architecture][architecture] documents REST over TLS. The [additional-tasks page][tasks]
links user-role and interactive-login settings. Those contexts do not fill the remaining API
credential and tenant-boundary requirements. The full documentation index returned HTTP 403,
and linked role documentation was unavailable to the review tools; no conclusion about unseen
content is drawn. This is a bounded source review, not an exhaustive vendor-documentation audit.

## Supplied-document follow-up

The operator subsequently supplied a local schema and Markdown documentation export. The schema
matches the observed 8.16.0.0 public document's exact SHA-256 above. The 53 Markdown files contain
338 strictly parsed JSON OpenAPI fragments, all declaring the same title and version. Their
relative-filename/content digest is:

```text
c570a392a9de95681ccfd01886cb73c0ae49529548b75fd220b5a2a9f909dad4
```

The digest hashes sorted relative filenames, a NUL separator, each file's hexadecimal SHA-256,
and a newline. All 338 fragments' effective security requirements match the corresponding YAML
operations after accounting for operation overrides and root requirements. Nine YAML operations
are absent from the Markdown export. The export is a useful per-operation reference, not a
complete or lossless replacement for the YAML.

The supplied material documents token issuance through login, Bearer invalidation through logout,
caller-organization scoping for some reads, and permission-filtered MSP organization visibility.
These are bounded positive facts. A token response's `ttl` field does not establish lifetime units
or renewal/expiration behavior, and API-key/profile fields do not establish key lifecycle policy.
Neither document establishes every required wrong-tenant or expired/revoked-credential outcome.
The login operation itself declares Bearer security despite describing token issuance; bootstrap
requirements need clarification rather than an inferred authentication exemption.

The YAML contains projection metadata for 57 schema objects and 12 unresolved-reference
annotations. Its projection notes describe a deliberate field-number limit with an explicit
additional-field mechanism. The Markdown fragments omit those annotations. This difference is
not proof of invalid wire schemas, and successful loading is not proof of complete validation
coverage. Do not infer missing fields, resolved references, or new CLI options from these exports.

An installed v0.3.7 wheel loaded the supplied YAML through offline `models stats`: 966 models,
including 138 enums. Socket connections were blocked, input hashes remained unchanged, and no
caller-supplied source bytes or examples entered Git. This is a local loading/consistency check,
not operator-demand evidence, a live API assessment, or acceptance of a new registry input.

## Decision and next evidence

Keep #13 open and later gates deferred in
[the evidence campaign](POST_V0.3.5_EVIDENCE_CAMPAIGN.md). Scheme/header progress cannot compensate
for the remaining facts. A versioned vendor contract or attributable support statement must
establish credential scope/lifecycle, candidate-read tenant boundaries, cross-tenant behavior,
and the required failure distinctions before the gate can pass.

Issue [#20](https://github.com/hubert-cumberdale/avl-cli/issues/20) remains the sole selection
record. No aggregate operator reports were supplied by this review. No workflow selection,
authentication replay, tenant call, mutation, or vendor outreach is authorized. In particular,
the rejected outreach recorded in #13 must not be retried. Existing defaults, registry facts,
released schema bytes, Alpha lifecycle, and distribution policy remain unchanged.

[contract]: https://openapi.gitbook.com/o/j9GRuNhp1hds6GRILKW4/spec/anvilogic-combined-apis.yaml
[setup]: https://public-docs.anvilogic.com/get-started/onboarding-guide/select-your-data-repository-and-get-data-in/integrate-splunk-as-your-data-repository/connect-to-the-anvilogic-platform
[architecture]: https://public-docs.anvilogic.com/get-started/reference-architectures/anvilogic-on-splunk-architecture
[tasks]: https://public-docs.anvilogic.com/get-started/onboarding-guide/additional-tasks
