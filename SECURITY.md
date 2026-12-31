# Security model

QForge 1.0 is a local release-signing reference application. No independent penetration test or certification has been performed. Keep it on an isolated development machine with synthetic release data. Use test keys exclusively.

## What the implementation checks

- Approval uses a separate credential, an exact match on artifact metadata, the current key epoch and the selected signing policy. The developer and admin roles cannot approve.
- The verifier binds both signatures to a single manifest in dual mode. Policy is a caller expectation. The offline CLI never imports a key from a bundle.
- Every role has read access within its own organization. State responses exclude private key seeds and credential fingerprints. The UI uses memory-only bearer credentials, same-origin API calls and restrictive content security headers.
- Request schemas reject duplicate names, unsupported fields, wrong types and noncanonical metadata. Public routes are limited to UI assets and a liveness check. Authenticated operations are limited to 240 per minute per role and organization. Invalid authorization attempts use 256 fixed source buckets with a limit of 30 per minute per bucket.
- The vault uses authenticated encryption. Tampering or an incorrect master causes access to fail. The service holds an OS writer lock for the workspace.

## Assumptions and residual risks

| Boundary | Limitation and action |
|---|---|
| Credentials | Each tenant has one long-lived bearer credential per role. There is no MFA, user-level attribution, automatic expiry or session revocation. Anyone holding both role tokens can carry out both steps. Use separate custody and rotate after exposure. |
| Host | The demonstration stores the master and credentials alongside ciphertext. A host compromise can reveal everything. Keep the workspace private and move the master out of the workspace for separate custody. Windows permissions inherit from the parent. Use a private NTFS directory. |
| Signing | Private seeds exist in process memory. Retiring a key removes its seed from future snapshots. Go memory, disk remnants and old backups may retain copies. Use a reviewed HSM or KMS architecture for operational keys. |
| Artifact trust | The service signs metadata. A valid signature proves no source provenance, reproducibility, malware safety or approval by a specific human. Compare independent builds. Keep deployment bytes immutable between verification and use. |
| Offline checks | Offline verification has no live revocation feed, expiration, rollback counter or trusted timestamp. Protect the expected version and trust file out of band. Revoke offline pins separately. |
| Audit | Changes and completed live verification decisions enter a bounded local log. Malformed requests, failed authentication, unknown resources and some denied operations do not. A restored older snapshot can roll back both policy and audit state. Export events and anchor them externally. |
| Network | The HTTP service defaults to loopback. There is no built-in TLS listener. The container flag permits non-loopback HTTP inside an isolated network. Do not expose the port publicly. Network use requires an authenticated, reviewed TLS boundary, separate access controls and request limits. |
| Capacity | Single-process, serialized local storage. Each operation loads the tenant snapshot. Writes replace the full snapshot. Maximum 64 projects, 512 key generations, 2,000 release records, 32 MiB encrypted snapshot per tenant. No automatic garbage collection or replication. Plan a new workspace before exhaustion. |
| Durability | Local filesystem only. File synchronization and rename reduce partial updates. Power-loss guarantees depend on OS and filesystem. Directory sync is unavailable in the Windows implementation. A shared network drive is unsupported. |

## Backup and recovery

Stop the writer. Back up encrypted vault files, the current audit checkpoint and credentials. Preserve the master in a different protected location. To restore, verify ownership and private access, restore the original master and snapshots, compare the newest event hash and current epochs with an independent record, then rotate any credentials or keys exposed since the backup. A lost master is unrecoverable.

If the host or master is compromised, stop signing, notify consumers through an authenticated channel and retire the trust domain. Re-establish fresh keys and trust pins on a clean host. Rotate a single exposed token with the offline command described in [the operator guide](docs/USAGE.md).

## Reporting

Use a private reporting channel provided by the repository owner. Include the version, affected component and a minimal synthetic reproducer. Never publish private keys, credentials, real customer data or a copy of the workspace.
