# Signed observation profile

A valid signature authenticates a collector's statement. It cannot establish independent measurement, post-quantum TLS authentication or fleet coverage. This local profile uses compact JWS (RFC 7515), JWT claims (RFC 7519) and PyJWT with [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html) safeguards. The manifest proposal does not require this format.

## Contract

| Input | Requirements |
| --- | --- |
| Protected header | Exactly `alg` (`EdDSA` or `ML-DSA-65`), `kid` and `typ: pqc-observation+jwt`. |
| Claims | `iss`, `sub`, `aud` (one string), `iat` and `exp` (integer NumericDate), `jti`, `purpose: pqc-observation` and an [`observation` object](observatory-integration.md). Optional `nbf` is checked. |
| Local policy | `verify_envelope` requires trusted issuer keys, the expected subject and audience, and a persistent `ReplayStore`. Use `expected_claims` for additional signed bindings. |
| Snapshot | The monitor passes `expected_snapshot` to check `snapshotDigest` against `sha256:<lowercase hex>` computed from the exact manifest bytes. Never reserialize before hashing. |

Verification rejects duplicate members, embedded key sources, unsupported formats, unknown keys, future issuance and stale statements. Other attestation formats require a separately selected verifier.

## Provision trust

Replace the placeholder with an independently authenticated 32-byte Ed25519 public key encoded as unpadded base64url.

```json
{
  "issuers": {
    "https://collector.example": {
      "keys": {"collector-2026": "REPLACE_WITH_TRUSTED_ED25519_PUBLIC_KEY"},
      "subjects": ["https://service.example"],
      "audiences": ["local-monitor"],
      "purposes": ["pqc-observation"],
      "maxAgeSeconds": 3600,
      "maxLifetimeSeconds": 3600,
      "revokedKeys": []
    }
  }
}
```

Subject, audience and purpose must match exactly. Both time limits default to 3600 seconds and have a maximum of 604800. To withdraw trust, remove an issuer or key, set issuer `disabled: true` or add a key ID to `revokedKeys`. Local trust policy never fetches keys or revocation data from token URLs.

**Ed25519 compatibility.** String entries authorize only classical Ed25519 with the legacy JOSE header `alg: EdDSA`. Explicit entries use `alg: EdDSA` and `format: raw`. [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html#section-2.2) deprecates the generic identifier and defines `Ed25519`. The current verifier does not accept that newer header value. Changing the header requires coordinated issuer and verifier updates.

## ML-DSA key and algorithm policy

For an AWS KMS `ML_DSA_65` key, independently authenticate and pin the public key returned by `GetPublicKey`. Use this object for `keys[kid]`.

```json
{"alg":"ML-DSA-65","format":"spki-der","publicKey":"BASE64URL_UNPADDED_TRUSTED_DER"}
```

- [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) specifies DER SubjectPublicKeyInfo with OID `2.16.840.1.101.3.4.3.18`, absent parameters and a 1952-byte public key. Signatures are 3309 bytes. The configured and signed algorithms must match.
- [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html#section-5) uses pure ML-DSA with an empty context. The [KMS RAW producer](https://aws.amazon.com/blogs/security/how-to-create-post-quantum-signatures-using-aws-kms-and-ml-dsa/) signs the ASCII JWS signing input (encoded protected header and payload) with `ML_DSA_SHAKE_256`. Reject inputs over the [4096-byte limit](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html) without prehashing.
- The PyJWT adapter uses [OpenSSL's default provider](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/) via `pkeyutl -verify -rawin`. Set `OPENSSL_BINARY` locally. Tests pin OpenSSL 3.5.9. A missing backend, five-second timeout or diagnostics over 4096 bytes fail verification.

## Replay, storage and monitoring

The replay store consumes `(issuer, audience, jti)` until expiry and pins the latest issuance time per issuer, subject, audience and purpose. Earlier issuance fails even with a new ID. A token accepted by the envelope verifier stays consumed if the measurement fails. Corrections need fresh IDs.

Each store defaults to 10,000 active tokens and 10,000 nonexpiring scope pins. Capacity exhaustion stops acceptance. Keep owner-only POSIX state, locks and protected backups together. Never clear replay state to retry a token. Recovery requires a fresh trusted baseline.

To repeat local checks with existing inputs, run the monitor with operator-provisioned paths.

```sh
python -m tools.monitor MANIFEST --state STATE --token TOKEN --transcript LOG \
  --trust TRUST --audience local-monitor --replay-state REPLAY --iterations 0
```

Set `--interval` to 1 through 86400 seconds. For [HTTPS discovery](change-feed-design.md), replace `MANIFEST` with `--origin https://service.example --subject https://service.example`. The process reuses an authenticated result only for unchanged token, transcript, manifest, subject, audience and trust policy, checking expiry each time. A restart needs a new token ID. The [persistent consumer](consumer-deployment.md) supports a separate, strictly revalidated continuity policy.

Rejected measurements disappear from current results. Historical baselines survive failures so later hybrid-to-classical changes still trigger alerts. With `--state`, pending alerts persist until confirmed delivery. Acknowledge each `deliveryId` with `python -m tools.monitor --state STATE --ack-alert DELIVERY_ID`. Repeated acknowledgments cannot clear a later recurrence. A full state file requires operator recovery.

[Integration tests](implementation-status.md#reproduce-required-checks) pair Node issuance with Python verification and local TLS evidence. Operators supply their own issuer and keys.
