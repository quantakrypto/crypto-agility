# Implementation and operational assurance

## What each component checks

| Component | Checks | Limit |
| --- | --- | --- |
| `tools.verifier` | JSON bounds, schema, scope, deadlines, blockers, drills and optional local digests | `no-findings` leaves assurance `unverified`. |
| `tools.discovery` | Allowlisted HTTPS, certificates, pinned public IP and bounded conditional caching | HTTP freshness cannot extend evidence validity. |
| `tools.qscan` | Exact source bytes, repository and commit | Source findings remain inferences. |
| `tools.compatibility` | Shared algorithms for one hop, TLS 1.3 fallback rules and explicit constraints | Unknown groups can require review. Test actual devices. |
| `tools.tls_probe` | TLS 1.3 selected group, certificate, identity and bounded transcript | One address, time and configuration. PQC authentication remains unverified. |
| `tools.attestation` and `tools.observatory_ingestion` | Pinned key, signed scope, transcript, freshness and replay protection | A collector's statement still needs independent corroboration. |
| `tools.monitor` and `tools.consumer` | Signed manifest digest, immutable bundles, local trust, replay history and regression baseline | Protect persistent state against loss and rollback. |
| `tools.kms_status` | Internal issuer key status against a pinned public key | No public proof of nonrevocation. |
| `tools.alert_delivery` | Durable pending alerts and matching provider receipts | Human receipt remains unknown. |

Manifest timestamps allow up to six fractional digits. The collector requires whole-second UTC. See [runtime evidence](runtime-evidence.md) for the difference between a claim and a measurement.

## Reproduce required checks

Use Python 3.12, Node.js 24, Git and the OpenSSL build tools. Activate the [quick start environment](../README.md#try-it-offline), then run these commands once from a fresh checkout.

```sh
npm ci --ignore-scripts
bash scripts/build-test-openssl.sh build/openssl
git clone --no-checkout https://github.com/quantakrypto/pqc-tools.git build/pqc-tools
git -C build/pqc-tools checkout --detach 6a81b5537eaedf61f259334b4e430e580c35942c
(cd build/pqc-tools && npm ci --ignore-scripts && npm run build)
```

Run the suite with both integrations required. Skipped tests fail this check.

```sh
OPENSSL_BINARY="$PWD/build/openssl/apps/openssl" \
REQUIRE_HYBRID_TLS=1 REQUIRE_QSCAN_INTEROP=1 \
QSCAN_ROOT="$PWD/build/pqc-tools" \
python scripts/check-tests.py
python -m tools.render_draft --check
```

The [validation workflow](../.github/workflows/verify-v3.yml) retains commit-specific logs and renderings. Releases also require deployment verification. See [IETF readiness](ietf-readiness.md) for separate submission checks.

## Historical deployment receipt

This record covers v2. A v3 rollout needs a [fresh signed bundle](consumer-deployment.md#moving-to-v3) and a new deployment check.

On **13 October 2026**, the collector and consumer covered QuantaKrypto's own origin. The consumer used a pinned key, explicit origin, subject and audience authorization, fresh internal KMS status and local withdrawal policy. The issuer serialized signing and publication in one durable ledger.

| Time (UTC) | Recorded result |
| --- | --- |
| 12:28:46 | A read-only review compared the [observation JWS](https://quantakrypto.com/.well-known/observations/eb01a9bbbb9fac37b1e7f215c8dc1608715f1f89616f7953c3947429daf17d7f/observation.jwt), [captured manifest](https://quantakrypto.com/.well-known/observations/eb01a9bbbb9fac37b1e7f215c8dc1608715f1f89616f7953c3947429daf17d7f/manifest.json), [TLS transcript](https://quantakrypto.com/.well-known/observations/eb01a9bbbb9fac37b1e7f215c8dc1608715f1f89616f7953c3947429daf17d7f/transcript.txt) and [ledger](https://quantakrypto.com/.well-known/attestation-ledger.jsonl) against the pinned key and consumer report. The collector reported certificate-validated TLS 1.3 with `X25519MLKEM768` at index 62 of 63 entries. The earlier 56-entry prefix matched. |
| 12:29:34 | The timer recorded three matching provider delivery receipts before acknowledging the three alerts. An independent review confirmed an empty outbox and retained receipt history. |

The separate [origin declaration](https://quantakrypto.com/.well-known/crypto-agility-origin.json) had SHA-256 `6fe2a44b51dc117818eec67b685d288d24a1caafeede7ebda24965f968cc2d26`. The ledger and declaration can change. This deployment-specific URL does not replace the proposed discovery path.

The consumer rejected a second process and a replay after restart. It retained three replay entries, alerts and the historical baseline, then accepted a fresh bundle. The [current restart policy](consumer-deployment.md#state-supervision-and-alert-delivery) also allows continuity after full revalidation of the exact last accepted observation.

The result was `needs-review` because fallback was unknown. The check established neither sustained scheduling nor representative device coverage. The signed observation covers one origin. When comparing wider [Observatory results](https://quantakrypto.com/observatory/methodology), distinguish changes in measurement eligibility from adoption growth.
