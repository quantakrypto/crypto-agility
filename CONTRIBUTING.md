# Contributing

Keep the proposal focused on discovery and evidence references. Reuse existing protocols, preserve supported input formats and reject unsupported versions. Distinguish declarations, authenticated statements and independent measurements. Cite primary sources and separate normative references from background. Avoid em dashes and keep each Markdown paragraph on one source line.

## Editing the draft

Edit the [RFCXML source](draft/draft-acosta-crypto-agility-manifest-03.xml). Keep its embedded [v2 schema](schema/crypto-agility-v2.schema.json) and [minimal example](examples/minimal-v2.json) in sync with their standalone files. Generate both tracked renderings in the [Python environment](README.md#try-it-offline).

```sh
python -m tools.render_draft
xml2rfc --no-network --text draft/draft-acosta-crypto-agility-manifest-03.xml --out draft/draft-acosta-crypto-agility-manifest-03.txt
```

Run the [full checks](docs/implementation-status.md#reproduce-required-checks), including independent consumers, qScan and local TLS handshakes. Required integrations must fail when unavailable. Follow the [submission checklist](docs/ietf-readiness.md) only with explicit author approval.

## Licensing and evidence

Code, schemas and examples use Apache-2.0. Draft contributions follow `trust200902` and BCP 78/79. Never publish secrets or private inventories as evidence.
