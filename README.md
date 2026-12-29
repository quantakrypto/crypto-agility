# Crypto-Agility Manifest

Can you replace a server certificate without breaking firmware updates? Hybrid TLS alone can’t answer that. A device may negotiate a new key exchange, reject the replacement issuer or fail to verify the firmware.

Publish one JSON file at `/.well-known/crypto-agility.json` to track **key exchange, authentication and signatures separately**. Each planned change names the affected endpoints, its target and any evidence.

[Proposal](draft/draft-acosta-crypto-agility-manifest-03.md) · [v3 schema](schema/crypto-agility-v3.schema.json) · [Minimal manifest](examples/minimal-v3.json) · [Post-quantum migration guide](docs/pqc-migration.md)

## Try it offline

Run from the repository root with Python 3.12. The fixed time reproduces the [staging example](examples/pqc-migration-v3.json). Omit `--now` for current data.

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m tools.verifier examples/pqc-migration-v3.json --format text \
  --subject https://updates.example.org --evidence-root examples --now 2026-12-15T12:00:00Z
```

Expect **`blocked` and exit 1**. The [drill report](examples/staging-drill.txt) matches its digest, but the updater still rejected the new issuer when the 30-minute exercise ended. The team needs to install the issuer in staging and repeat the download. Disabling classical fallback alone won’t fix authentication.

Omit `--format text` for JSON. Offline checks always report `assurance: unverified`. They cannot certify a deployment.

| Result | Exit | Meaning |
| --- | --- | --- |
| `blocked` | 1 | A blocker, missed deadline, failed drill or contradictory evidence needs action. |
| `needs-review` | 1 | Work remains open or information is incomplete. |
| `invalid` | 2 | The input cannot be used. Check its version, subject, dates and references. |
| `no-findings` | 0 | The supplied data passed the offline checks. |

## Choose a starting point

| Goal | Start here |
| --- | --- |
| Publish a declaration | [Minimal origin](examples/minimal-v3.json) and [HTTPS discovery](docs/change-feed-design.md) |
| Review a migration | [Guidance and evidence](docs/pqc-migration.md) and [two client profiles](examples/crypto-agility-v3.json) |
| Import a repository scan | [qScan adapter](docs/qscan-integration.md) |
| Verify a measurement | [Evidence levels](docs/runtime-evidence.md), [TLS collector](docs/observatory-integration.md) and [signed observations](docs/signed-observations.md) |
| Operate a monitor | [Consumer and alerts](docs/consumer-deployment.md), [security limits](docs/security-review.md) and [tested behavior](docs/implementation-status.md) |

## Status

**v3 only.** The verifier rejects v2 manifests. [Rebuild and sign new bundles](docs/consumer-deployment.md#moving-to-v3) before switching consumers. [Draft -03](https://datatracker.ietf.org/doc/draft-acosta-crypto-agility-manifest/03/) was [posted on 29 December 2026](docs/ietf-readiness.md). It remains an individual proposal without IETF endorsement.

[Contributing](CONTRIBUTING.md) · [Apache-2.0](LICENSE) for code, schemas and examples · IETF Trust provisions for Internet-Drafts · [Leon Acosta](mailto:leon@quantakrypto.com)
