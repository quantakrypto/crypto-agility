# Collect and verify TLS evidence

`tools.tls_probe.probe_openssl` checks one authorized endpoint, IP address, time and configuration. It requires a fresh [TLS 1.3](https://www.rfc-editor.org/rfc/rfc9846.html) handshake with certificate chain and DNS or IP identity validation. It sends no application request, discards application output, caps diagnostics at 64 KiB and terminates timed-out processes.

## Interpret the selected group

The default offer is `X25519MLKEM768:X25519:secp256r1`. The probe recognizes all three [RFC 10024 hybrid groups](https://www.rfc-editor.org/rfc/rfc10024.html#section-7) including `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`. A missing provider fails the probe without a classical retry.

| Offer | Successful result | What it shows |
| --- | --- | --- |
| Hybrid and classical | Hybrid selected | This connection used hybrid key exchange. |
| Hybrid and classical | Classical selected | `classicalFallbackObserved` is true. |
| Hybrid only | Hybrid selected | The server can negotiate this group. Its fallback policy is still unknown. |
| Classical only | Classical selected | The server accepted that classical group. The fallback flag stays false because no hybrid was offered. |

A failed connection alone cannot establish a deny-classical policy. `peerSignatureType` describes the handshake signature. It does not inventory certificate signatures or establish post-quantum authentication.

## Authenticate a measurement

Sign the returned `evidence` object as the `observation` claim in the [JWS profile](signed-observations.md). It binds `openssl-tls13-v1`, whole-second UTC time, host, port, pinned address, OpenSSL version, offered groups, validation mode, exit code and SHA-256 of the exact transcript. Transfer the token and unchanged transcript separately from the locally configured trust policy.

```python
from tools.attestation import ReplayStore
from tools.observatory_ingestion import ingest_measurement

result = ingest_measurement(
    token, transcript_bytes, trust_config, "https://example.org",
    expected_audience="monitor", replay_store=ReplayStore("replay.json"),
)
```

Check `accepted` before using the result. The consumer validates issuer, key, scope, signature, time, replay state, endpoint, digest and selected group. An authenticated token is consumed even if the measurement fails validation. A correction needs a new token ID. Recheck `validUntil`, the earliest of token expiry, issuer age limit and measurement age limit.

The [persistent consumer](consumer-deployment.md) also requires the signed manifest digest. The [deployment receipt](implementation-status.md) covers one origin. Unsigned aggregates and source scans cannot replace collector evidence.

## Reproduce the tests

After [building OpenSSL](implementation-status.md#reproduce-required-checks), run the loopback handshakes and ingestion checks from the repository root.

```sh
OPENSSL_BINARY="$PWD/build/openssl/apps/openssl" REQUIRE_HYBRID_TLS=1 \
  python -m unittest discover -s tests -p 'test_tls_live.py' -v
python -m unittest discover -s tests -p 'test_observatory_ingestion.py' -v
```
