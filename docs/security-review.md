# Security review

The reference tests cover the following boundaries. They cannot certify a deployment or establish IETF endorsement.

| Boundary | What to check |
| --- | --- |
| [Discovery](change-feed-design.md) | Authorize the origin and subject independently. Check destinations, certificate identity, redirects, byte limits and timeouts before trusting a response. |
| [TLS](observatory-integration.md) | Require a completed authenticated handshake and a selected group. Evaluate the certificate chain separately. The manifest never constructs a hybrid algorithm. |
| [Signed evidence](signed-observations.md) | Pin issuer keys and algorithms, verify exact byte digests and reject replay, wrong scope and expired measurements even inside fresh tokens. A trusted issuer can still report a false measurement. |
| [Persistent state](consumer-deployment.md) | Use owner-only files, atomic writes, locks, symlink checks and rollback detection. Protect checkpoints independently. These controls cannot recover deleted state or defend against the account owner, root or a restored disk image. |
| [Alerts](consumer-deployment.md#durable-email-delivery) | Keep each occurrence pending until a matching provider receipt is durable. |

Use [implementation status](implementation-status.md) to distinguish the tested behavior, historical deployment evidence and remaining coverage gaps.
