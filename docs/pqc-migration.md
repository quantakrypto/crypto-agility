# Planning a post-quantum migration

Start with one service and one decision. Can the update server stop accepting classical key exchange? Can clients still authenticate it after a certificate change? Can the device verify the downloaded firmware? Each answer needs its own evidence.

## Read a migration record

The [staging manifest](../examples/pqc-migration-v2.json) describes a fictional firmware service. Run the [offline example](../README.md#try-it-offline) to see its plans alongside the verifier's findings.

| `migration[].usage` | What the example says | What to check next |
| --- | --- | --- |
| `key-establishment` | The updater requires `X25519MLKEM768`. The server still accepts `X25519`. | Measure the selected group for each client class and check classical fallback separately. |
| `authentication` | Both endpoints support [`mldsa65`](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/). The updater trusts only the old RSA issuer. | Update the staging trust store and repeat the certificate change with representative clients. |
| `signature` | The team plans to verify firmware with ML-DSA. | Test the boot verifier and update path on the target hardware. |

Use `profileIds` to name affected endpoints. Give each change its own `status`, `target` and `blockers`. Record a `deadline` only when it applies to this deployment. The June date in the example is fictional. A `validated` or `deployed` claim requires `evidenceIds` and the consumer must verify the evidence before relying on it.

## Record a QRAMM drill

The [Quantum Readiness Assessment and Migration Methodology (QRAMM)](https://qramm.org/framework.html) covers inventory, governance, data protection and implementation readiness. Its [Time to Distrust drill](https://qramm.org/learn/t2d-drill-kit.html) tests how long a service takes to recover after it stops trusting one algorithm family in staging.

In the [sample report](../examples/staging-drill.txt), the team stopped after 30 minutes with the updater still unable to connect. Record **not reached** because the service never recovered within the test window. Include the family, service, date, [time to recovery or incomplete result](https://qramm.org/learn/time-to-distrust.html) and remaining blocker in a report. Reference it from the affected migration. Keep the full inventory and sensitive drill details private.

To check the sample report's bytes locally, run this from the repository root after the quick start.

```sh
python - <<'PY'
from pathlib import Path
from tools.evidence import verify_local_evidence
from tools.verifier import load_manifest

manifest = load_manifest(Path("examples/pqc-migration-v2.json").read_bytes())
print(verify_local_evidence(manifest, "examples"))
PY
```

`digest-valid` means the file matches the manifest. The report supplies context for a blocked change. It contributes no live TLS observation, production result or organizational readiness score.

## Which guidance applies?

Sources reviewed on 29 December 2026. Use `policies[].source` and `scope` to explain which guidance informed a plan. Consumers apply their own policy.

| Source | Implication for a migration |
| --- | --- |
| [NIST standards](https://csrc.nist.gov/projects/post-quantum-cryptography) and [crypto agility guidance](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final) | Distinguish ML-KEM for key establishment (FIPS 203) from ML-DSA and SLH-DSA for signatures (FIPS 204 and 205). Plan how to replace each while maintaining service. |
| [Final NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) and [3 December update](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security) | NIST urged faster migration for critical systems and announced plans to revise its timeline. Check the applicable policy before copying dates from an older scan. |
| [NSA, 1 October](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4615285/nsa-announces-post-quantum-cryptography-measures-to-safeguard-national-security/) and [2 December](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) | For US National Security Systems (NSS), NSA urges immediate migration to CNSA 2.0. Inventory dependencies and prioritize firmware signing and hardware roots of trust. New commercial NSS must support quantum-resistant algorithms from 2027. Legacy NSS without that capability face phaseout by 2030. |
| [EU roadmap](https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography) and [UK NCSC advisory](https://www.ncsc.gov.uk/news/ncsc-advises-urgent-action-on-migration-to-post-quantum-cryptography) | The EU recommends transitioning high-risk uses by the end of 2030. The UK prioritizes the highest-risk work by 1 January 2031. Record the applicable scope and local decision. |

**Check the parameter set.** The [CNSA 2.0 table, page 3](https://www.nsa.gov/Portals/75/documents/CNSA%20Suite%20documents%2009-2026/CSI_CNSA_2.0_FAQ_.pdf#page=3) specifies ML-KEM-1024 and ML-DSA-87 for those families. Neither the example's `X25519MLKEM768` nor the collector's ML-DSA-65 signature establishes CNSA compliance.

## What platform support means

Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle [backed faster adoption of NIST PQC standards](https://blog.google/innovation-and-ai/technology/safety-security/post-quantum-cryptography-statement/). Use product documentation to choose what to test. Reserve `method: observed` for measurements with evidence.

| Platform change | Scope to verify |
| --- | --- |
| [Apple clients on iOS, iPadOS, macOS and visionOS 26](https://support.apple.com/en-us/122756) offer `X25519MLKEM768`. [Microsoft Schannel](https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later) documents ML-KEM groups disabled by default on supported Windows builds. | Record client version, configuration and the group the server actually selected. |
| [Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/) plans to distrust ECDSA P-256 **CA keys** in paths to Chrome Root Store roots on 15 March 2027. | Check the issuing chain separately from the leaf key. Locally trusted private PKIs are outside this change. |
| [Cloudflare](https://blog.cloudflare.com/post-quantum-authentication-to-origins/) supports ML-DSA for Custom Origin Trust Store and per-zone or per-hostname Authenticated Origin Pulls. | Measure the origin connection separately from the browser connection. |
| [AWS](https://aws.amazon.com/blogs/security/accelerating-pqc-migration-on-aws/) distinguishes service endpoint key exchange, KMS signing and Private CA issuance. | Verify each enabled service and client. Signing a report with KMS does not establish the endpoint’s certificate type. |
| [Android 17](https://blog.google/security/post-quantum-security-on-android/) adds ML-DSA in Verified Boot and hybrid app signing support. | Check the device's boot chain and the application's signing path separately. |

See [TLS collection](observatory-integration.md) for the groups the reference probe recognizes and [runtime evidence](runtime-evidence.md) for what a consumer can conclude.
