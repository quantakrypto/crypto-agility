# Import a qScan v1 manifest

`tools.qscan` converts a supported repository scan to v3 offline. The [historical v1 example](../tests/fixtures/qscan-0.5.0.json) includes a draft policy citation and illustrative dates. Use [current guidance](pqc-migration.md#which-guidance-applies) for a new plan.

## Try the pinned fixture

After the [quick start](../README.md#try-it-offline), run from the repository root. The fixture dates are fixed for reproducibility.

```sh
mkdir -p build/qscan-example
cp tests/fixtures/qscan-v1.json build/qscan-example/
python -c 'import json; print(json.dumps(json.load(open("examples/minimal-v3.json"))["profiles"]))' > build/qscan-example/profiles.json
python -m tools.qscan build/qscan-example/qscan-v1.json \
  --repository quantakrypto/test-fixture --commit 1111111111111111111111111111111111111111 \
  --profiles build/qscan-example/profiles.json --expires-at 2026-10-13T00:00:00Z \
  > build/qscan-example/manifest.json
```

Inspect `build/qscan-example/manifest.json`. The output uses JSON v3 and marks the input as `purpose: source`. The RSA finding is `inferred`. The hybrid flag stays `declared`, with null mapped to unknown. The adapter preserves the generation time and binds the original file's exact bytes by SHA-256. Scores, old policy dates and attestation URLs remain in the source. A digest alone cannot authenticate the scanner.

## Use your own scan

Set `GITHUB_REPOSITORY` and `GITHUB_SHA` when producing the scan. Match those exact values in the command. Supply your own profile array without evidence references and choose a UTC expiry after generation. Keep `qscan-v1.json` unmodified beside the output. A repository scan cannot identify deployed clients or prove live negotiation.

## Producer test

The [full checks](implementation-status.md#reproduce-required-checks) use pqc-tools core 0.12.0 at `6a81b5537eaedf61f259334b4e430e580c35942c`. The test checks the checkout, scans an RSA fixture and compares two runs with fixed inputs.

```sh
QSCAN_ROOT=/path/to/pqc-tools REQUIRE_QSCAN_INTEROP=1 \
  python -m unittest discover -s tests -p 'test_qscan.py' -v
```
