# Crypto-Agility Manifest

Publish one JSON file at `/.well-known/crypto-agility.json` to describe what a system supports, what has been measured and what still needs to change.

During a move to post-quantum cryptography (PQC), a firmware updater can negotiate hybrid TLS and still reject the next server certificate. The manifest tracks **key exchange, authentication and firmware signatures separately** so you can see which change is blocked.

[Read the proposal](draft/draft-acosta-crypto-agility-manifest-03.md) · [JSON Schema](schema/crypto-agility-v2.schema.json) · [Minimal manifest](examples/minimal-v2.json) · [PQC migration guide](docs/pqc-migration.md)

## Try it offline

Run these commands from the repository root with Python 3.12. The fixed time reproduces the [staging example](examples/pqc-migration-v2.json). Omit `--now` for current data.

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m tools.verifier examples/pqc-migration-v2.json --format text --now 2026-12-15T12:00:00Z
```

Expect **`needs-review` and exit 1**. The download server allows classical fallback. The operator also reports that the updater rejected a replacement certificate chain in a [simulated drill](examples/staging-drill.txt). The verifier flags the fallback and displays the operator's plan. It never contacts the server.

Omit `--format text` for JSON. `invalid` also exits 1. `unverified` exits 0 when the offline checks find no issues. None of these results certifies security, authenticates evidence or authorizes a change.

## Choose a starting point

| Goal | Start here |
| --- | --- |
| Publish a declaration | [Minimal origin](examples/minimal-v2.json) and [HTTPS discovery](docs/change-feed-design.md) |
| Review a migration | [PQC guidance and evidence](docs/pqc-migration.md) and [two client profiles](examples/crypto-agility-v2.json) |
| Import a repository scan | [qScan v1 adapter](docs/qscan-integration.md) |
| Verify a measurement | [Evidence levels](docs/runtime-evidence.md), [TLS collector](docs/observatory-integration.md) and [signed observations](docs/signed-observations.md) |
| Operate a monitor | [Consumer and alerts](docs/consumer-deployment.md), [security limits](docs/security-review.md) and [tested behavior](docs/implementation-status.md) |

## Status

JSON `version: 2` is independent of the draft revision. The [RFCXML source](draft/draft-acosta-crypto-agility-manifest-03.xml) is a working revision of an individual proposal. See [IETF status](docs/ietf-readiness.md) for the posted revision. The proposal has no IETF endorsement.

[Contributing](CONTRIBUTING.md) · [Apache-2.0](LICENSE) for code, schemas and examples · IETF Trust provisions for Internet-Drafts · [Leon Acosta](mailto:leon@quantakrypto.com)
