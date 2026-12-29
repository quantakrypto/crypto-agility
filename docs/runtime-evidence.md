# What counts as evidence?

A manifest describes one subject. Read the method before interpreting a capability.

| `observations[].method` | What it records | Example |
| --- | --- | --- |
| `declared` | An operator's assertion | A client profile lists `X25519MLKEM768`. |
| `inferred` | A conclusion from another artifact | [qScan](qscan-integration.md) found an algorithm in source. |
| `observed` | A measurement with at least one evidence reference | A [TLS collector](observatory-integration.md) recorded the selected group for one authenticated connection. |

The [QRAMM census](https://qramm.org/talks.html) illustrates why library support, source references and negotiated connections answer different questions.

## What the consumer checks

A digest ties a declaration to specific bytes. A [verified signature](signed-observations.md) authenticates the collector's statement. The monitor also requires the signed digest of the exact manifest. Neither check corroborates the measurement.

The reference consumer reports `independentlyVerified: false`. Obtain independent evidence for the same endpoint, time window and configuration before drawing a stronger conclusion. Check authentication separately from key exchange and measure each hop that terminates TLS.
