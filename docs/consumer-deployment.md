# Persistent authenticated consumer

`tools.consumer` reads a local observation bundle, verifies it against operator policy and saves alerts for delivery. It runs offline. A separate process handles [email delivery](#durable-email-delivery). A running process alone proves neither acceptance nor delivery.

## Moving to v3

The consumer accepts v3 manifests only. Keep existing replay history and pending alerts. The operator configuration and signed observation formats have their own versions.

1. Generate a fresh declaration from current inventory. Give each migration an explicit target and affected profiles. Bind each drill, validation or deployment record to its migration.
2. Review the declaration with the [offline verifier](../README.md#try-it-offline). Collect a fresh observation and sign the digests of the new manifest and transcript. Changing only the version invalidates the old binding.
3. Stage the complete bundle with the new consumer. Coordinate the publisher and consumer switch. Compare the served bytes and confirm a fresh authenticated measurement, the expected findings and the alert queue.

A rejected manifest leaves the last valid assessment intact. A blocked migration remains visible even when a collector authenticates a successful handshake.

## Inputs and publication

Use separate absolute paths for configuration, bundles and state. Provision them under the consumer account with owner-only directories (0700) and single-link regular files (0600). Resolve physical paths first. The consumer rejects symlinks in any component and cannot protect against another process with the same account or root access.

Each immutable bundle contains exactly three files.

| File | Required content |
| --- | --- |
| `manifest.json` | JSON v3 for `subject.kind: origin` with the exact configured HTTPS origin as `subject.id`. Keep qScan repository data separate. |
| `observation.jwt` | A [signed observation](signed-observations.md) binding the exact manifest and transcript digests. |
| `transcript.txt` | The unchanged [collector diagnostics](observatory-integration.md). |

1. Compute the lowercase SHA-256 of each file. Serialize the following mapping as compact UTF-8 JSON, sorted by filename, with no trailing newline. Use the lowercase SHA-256 of those bytes as the bundle directory name. Retain the files and name for recovery.

   ```json
   {"manifest.json":"<64hex>","observation.jwt":"<64hex>","transcript.txt":"<64hex>"}
   ```

2. Write all files in a new private staging directory and fsync each file. Rename the complete directory to its computed name under the bundle root and fsync the root. Never overwrite a committed directory or change individual files inside one.
3. Write the name and an optional newline to a private temporary selector. Fsync it, rename it atomically to `current` and fsync the root again. Retain the previous directory until existing readers finish.

The consumer reads `current` once and checks the file hashes before authentication. Independently compare the public HTTPS response digest when verifying publication. A local bundle cannot establish what a public endpoint serves.

## Operator configuration

Provision exactly one approved issuer, key, subject, audience and purpose. This `config.json` template deliberately leaves the key status unknown. Its configuration version is independent of the manifest version.

```json
{
  "version": 1,
  "issuer": "<approved issuer>",
  "subject": "https://example.org",
  "audience": "<approved consumer audience>",
  "keyId": "<approved key id>",
  "keyStatus": {
    "status": "unknown",
    "checkedAt": "<UTC RFC3339 timestamp ending Z>",
    "validUntil": "<UTC RFC3339 timestamp ending Z>",
    "source": "<operator decision or authoritative status reference>"
  },
  "trust": {
    "issuers": {
      "<approved issuer>": {
        "keys": {"<approved key id>": "<pinned public key in existing trust format>"},
        "subjects": ["https://example.org"],
        "audiences": ["<approved consumer audience>"],
        "purposes": ["pqc-observation"],
        "maxAgeSeconds": 3600,
        "maxLifetimeSeconds": 3600
      }
    }
  }
}
```

Replace placeholders with [trusted values](signed-observations.md#provision-trust). For manual status, require an explicit operator decision, `status: active`, a nonempty source and a window covering the current time for at most 24 hours. Do not infer active status from a certificate. Alternatively, configure [internal KMS status](#automated-internal-kms-status).

Replace configuration atomically. Each cycle reloads it and checks current key status. Missing, stale, invalid or inactive input queues a failure and preserves the previous baseline.

## State, supervision and alert delivery

Initialize a **new, empty** private state directory once. Substitute your own absolute paths throughout.

```sh
python -m tools.consumer --initialize-state --state-directory /absolute/private/state
```

Preserve `initialized.json`, `replay.json`, `state.json`, `clock.json`, their locks and `consumer.lock` across restarts and upgrades. Initialization refuses existing state. An interrupted bootstrap, missing files or clock rollback requires reviewed recovery. Never clear state to accept a replay. A stale backup can undo replay protection.

### Restart behavior

- Every cycle rechecks the raw signature, trust policy, issuer scope, manifest, transcript, measurement, expiry and any local withdrawal. The persistent consumer bypasses the generic monitor cache.
- Only the exact last accepted observation can continue after restart. A receipt in `replay.json` binds the bundle, canonical trust policy, identity scope, token identity, issuance and expiry. The receipt alone cannot authenticate evidence.
- Consuming another token replaces the previous continuity record even at the same issuance time. A rejected measurement cannot restore the old result. A crash before durable acceptance requires a fresh observation. After acceptance, a missed baseline write can safely repeat verification.
- Older stores without a receipt need a fresh valid observation. Historical measurements still support regression detection but cannot establish current coverage. The standalone monitor rejects previously consumed IDs after restart.

### Supervision

Review the [systemd template](../deploy/crypto-agility-consumer@.service), service account and paths on the actual Linux host. Install a pinned checkout with the [tested dependencies](implementation-status.md#reproduce-required-checks), including OpenSSL for ML-DSA. Run `systemd-analyze verify` before installation. The consumer needs private writable state and no signing credentials or network access.

The CLI continues through assessment findings. State startup failures and stdout errors stop it for supervisor recovery. Check `deliveryPersistenceFailure` when an alert cannot be saved. Reports go to stdout or journald. Pending alerts remain in `state.json` until confirmed delivery. For manual acknowledgment, use `python -m tools.monitor --state /absolute/private/state/state.json --ack-alert DELIVERY_ID` only for the confirmed occurrence.

## Automated internal KMS status

Replace the manual `keyStatus` object with this policy and pin the [ML-DSA-65 SPKI key](signed-observations.md#ml-dsa-key-and-algorithm-policy) in `trust`.

```json
{
  "mode": "aws-kms",
  "receipt": "/absolute/private/config/kms-status.json",
  "withdrawal": "/absolute/private/config/withdrawal.json",
  "keyArn": "arn:aws:kms:REGION:ACCOUNT:key/UUID",
  "spkiSha256": "<independently approved 64-hex SPKI digest>"
}
```

1. Provision `{"version":1,"withdrawn":false,"reason":"<operator decision>"}` independently of the refresher, release and bundles. Setting `withdrawn` to true blocks the next check. A missing or invalid file also blocks acceptance.
2. In the authorized signing environment, provide a private policy with exactly `version: 1`, `keyArn` (explicit ARN), `spkiSha256` and `ttlSeconds` (60 to 3600). For a 15-minute interval, 1800 seconds allows one missed refresh. Use the existing AWS identity. An optional `--profile` selects a local profile.

   ```sh
   python -m tools.kms_status --policy /private/kms-policy.json --output /private/kms-status.json
   ```

3. The refresher uses regional `DescribeKey` and [`GetPublicKey`](https://docs.aws.amazon.com/kms/latest/APIReference/API_GetPublicKey.html) to check the ARN, enabled state, `ML_DSA_65`, `SIGN_VERIFY`, `ML_DSA_SHAKE_256`, SPKI format and pinned digest. It never signs or exports credentials.
4. Transfer both `active` and `unknown` receipts over authenticated SSH with verified host identity, atomic replacement, fsync and owner-only permissions. The receipt contains `version`, `status`, `keyArn`, `spkiSha256`, `checkedAt`, `validUntil` and `source: aws-kms:DescribeKey+GetPublicKey`.

A failed request or mismatch yields `unknown` and a nonzero exit. Invalid policy or unwritable output stops publication. Old receipts expire. The consumer checks the receipt against the configured key and persists the highest check time. After `unknown`, only a strictly later active check restores acceptance. This internal status depends on the trusted refresher, delivery path, receipt lifetime and AWS consistency. It provides no public proof of nonrevocation.

## Durable email delivery

Use an approved sender and recipient in a private **configuration** file such as `/absolute/private/config/delivery.json`. Honor the deployed `EMAIL_FROM` value.

```json
{"version":1,"recipient":"alerts@example.org","sender":"Monitor <no-reply@example.org>"}
```

Initialize delivery once after consumer initialization. The **state** directory holds a separate `delivery.json` journal and lock. Recover interrupted or missing state explicitly. Never delete the journal to retry a send.

```sh
python -m tools.alert_delivery --initialize-delivery --state-directory /absolute/private/state
python -m tools.alert_delivery --config /absolute/private/config/delivery.json --state-directory /absolute/private/state
```

Run the [delivery service](../deploy/crypto-agility-alerts@.service) and [timer](../deploy/crypto-agility-alerts@.timer) separately. Use the existing mail environment's `RESEND_API_KEY` with send and message retrieval access. Protect the source file and use a reviewed `EnvironmentFile` drop-in or launcher that exposes only the needed variable. Never copy credentials into a unit or use the public contact form for alerts.

| Event | Behavior |
| --- | --- |
| Critical alert | Each run handles up to three least-recently-checked errors or TLS regressions individually, without the digest delay. |
| Routine alerts | Once the oldest waits an hour, one digest can include up to 20 occurrences. An unfinished digest keeps the same members and idempotency key. |
| Persistent failure | One occurrence, then at most one reminder a day. A successful check resets the reminder so recurrence alerts immediately. |
| Provider receipt | Persist the matching `delivered`, `opened` or `clicked` record before acknowledging the exact IDs. `queued` or `sent` stays pending. A receipt cannot establish human response. |
| Bounce, suppression, cancellation, failure or complaint | Keep the occurrence pending for investigation. Missing or unreadable receipts also prevent acknowledgment. |

The adapter saves immutable content and a delivery intent before bounded HTTPS requests, rejects redirects and retains provider message IDs. If acknowledgment fails, reuse the durable receipt. For an ambiguous submission, retry the same request for at most 23 hours within [Resend's 24-hour retention](https://resend.com/changelog/idempotency-keys). After `reconciliation-required`, compare occurrence tags with provider activity before recovery. Archive a full journal under review.

## Acceptance checklist

- Verify hosted CI on the exact release, service ownership, permissions, a fresh bound bundle, selector change, restart continuity, replay rejection, expiry, missing configuration and durable recovery.
- With the approved destination, verify a labeled test alert, provider receipt, journal persistence and exact acknowledgment. Exercise a delivery failure and recovery with the same occurrence ID.
- Record the actual host results separately from the [historical deployment receipt](implementation-status.md#historical-deployment-receipt).

## Verify an offline evidence mirror

Pass `--evidence-root /absolute/path/to/mirror` to the consumer or offline verifier. Provision a dedicated directory containing only public evidence. For an HTTPS reference, save the reviewed bytes under `<algorithm>/<lowercase digest>` within that directory, for example `sha-256/<64 hex digits>`. The mirror can be read-only. Provision the bytes independently and verify them before activating a new declaration. Keep the prior files until the matching bundles have expired.

The consumer reads no remote URL. Each poll checks the local bytes against the digest in the manifest, including when continuing a previously authenticated observation. A missing, unsafe or altered file fails the evidence check. Without a mirror, evidence remains unchecked. Matching a digest establishes byte integrity only. Use separate monitoring to detect changes at the public URL.
