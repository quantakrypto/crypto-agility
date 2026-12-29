# Publish and refresh a manifest

## Publish one declaration

1. Start with the [minimal origin](../examples/minimal-v3.json). Set `subject.id` to the canonical HTTPS origin, such as `https://example.org`, without a trailing slash or default port. Supply fresh UTC generation and expiry times.
2. List known endpoint profiles. Leave unknown algorithm lists empty and record uncertain fallback as `unknown`. Keep secrets, device identifiers, private hostnames and detailed inventories out of public files.
3. Check your file with `python -m tools.verifier manifest.json --subject https://example.org --format text` using your independently configured origin. Resolve invalid input and review every finding. [Evidence](runtime-evidence.md) needs separate verification.
4. Serve the exact UTF-8 JSON at `/.well-known/crypto-agility.json` over HTTPS on port 443 with `Content-Type: application/json`, no redirects and no compression. Include Cache-Control and ETag or Last-Modified. Verify the public response bytes after publishing.

## Fetch and refresh

Configure the expected subject and authorized origin independently. `tools.discovery.DiscoveryClient` checks public DNS answers, pins an IP and verifies the original hostname over TLS. It ignores proxies, rejects redirects and bounds resolution, connection and reads with one deadline. The maximum is 1 MiB at 16 levels of nesting. Duplicate members and non-JSON numbers fail.

The memory cache holds one manifest per configured origin for up to 256 origins. It honors HTTP validators, Age, Date and Cache-Control, with a local age cap of 300 seconds by default and 3600 seconds at most. A 304 reuses the original bytes. Expired or mismatched data still fails. Recheck signatures and evidence freshness on each evaluation.

An authenticated local notification can trigger `fetch(configured_origin, expected_subject, force=True)`. Never take URLs or instructions from notifications. Periodic polling recovers from missed events without requiring a feed protocol.
