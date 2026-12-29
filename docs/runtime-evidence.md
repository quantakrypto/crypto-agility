# What counts as evidence?

A manifest describes one subject. Read the method before interpreting a capability.

| `observations[].method` | What it records | Example |
| --- | --- | --- |
| `declared` | An operator's assertion | A client profile lists `X25519MLKEM768`. |
| `inferred` | A conclusion from another artifact | [qScan](qscan-integration.md) found an algorithm in source. |
| `observed` | A measurement with at least one evidence reference | A [TLS collector](observatory-integration.md) recorded the selected group for one authenticated connection. |

The [QRAMM census](https://qramm.org/talks.html) illustrates why library support, source references and negotiated connections answer different questions.

Set `profileId` for endpoint-specific claims. Without it the claim covers the subject. A client and server can report different support for the same capability.

## What the consumer checks

An evidence record names its `purpose`. Use `inventory` or `observation` for profiles, `source` for a scan and `observation` for a runtime measurement. Bind `drill`, `validation` and `deployment` evidence to the exact `migrationId`. A [staging drill](pqc-migration.md#record-a-qramm-drill) cannot substantiate a rollout.

Use `--evidence-root` with a dedicated local directory to check relative `file:` references. Without it the verifier reports `unchecked`. It never fetches remote evidence.

A digest ties a declaration to specific bytes. A [verified signature](signed-observations.md) authenticates the collector's statement. The monitor also requires the signed digest of the exact manifest. Neither check corroborates the measurement.

The reference consumer reports `independentlyVerified: false`. Obtain independent evidence for the same endpoint, time window and configuration before drawing a stronger conclusion. Check authentication separately from key exchange and measure each hop that terminates TLS.
