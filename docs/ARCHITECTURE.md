# Design and wire format

## Trust boundaries

```mermaid
flowchart TD
    Dev[Developer CLI or browser] -->|Metadata| API[Authenticated release API]
    Review[Approver with independent build] -->|Matching metadata| API
    Admin[Administrator] -->|Policy and lifecycle| API
    API --> Validate[Validate tenant, role, version and epoch]
    Validate --> Sign[Sign and self-verify]
    Sign --> Store[Encrypted snapshot and audit record]
    Store --> Export[Release bundle]
    Export --> Offline[Offline verifier]
    Pin[Separately protected public keys] --> Offline
    Artifact[Local artifact] --> Offline
    Artifact --> Online[Live check]
    Online --> API
```

A tenant is selected by the SHA-256 fingerprint of a high-entropy bearer credential. The authenticated role determines allowed operations. The service never accepts an organization override. Approval requires a different role credential and the exact submitted artifact metadata. An approver is responsible for actually obtaining and hashing a trusted build.

Every update takes a process mutex, authenticates and loads the organization snapshot, applies the transition, records the event, encrypts a replacement and syncs it before rename. The mutex covers all tenants. An OS file lock excludes another local writer. Other processes with filesystem privileges remain inside the trust boundary. Uncommitted local changes are discarded on errors. A crash or sync failure after rename may leave a committed update without a success response.

## Release lifecycle

| Event | Result |
|---|---|
| Developer reserves a version | Pending for the current epoch and policy |
| Approver confirms matching metadata | Signed exactly once after a cryptographic self-check |
| Approver rejects | Rejected, version retained |
| Rotation or policy change | Existing pending requests become stale, old private seeds are dropped from the new snapshot |
| Revocation of an old epoch | Online verification and trust export for that epoch fail |
| Revocation of the active epoch | QForge replaces it, or disables signing if the key limit has been reached |

A signed version permanently binds one release within one project. The registry does not order versions. Consumers must supply the version they intend to install and enforce rollout order externally.

## QFS1

The bundle is a project-specific detached format. It does not modify a JAR, implement Authenticode, provide a standard composite signature certificate or integrate with an OS trust store.

The first nine lines form the **exact** signed message, encoded in ASCII with LF after every line, including line nine. The last two lines are detached signatures over that identical message. No line contains spaces. A trailing LF is mandatory.

| Line | Value |
|---|---|
| 1 | `QFORGE-SIGN-V1` |
| 2–3 | Organization, project |
| 4 | Release version |
| 5 | Positive decimal key epoch |
| 6 | `dual`, `pqc` or `classic` |
| 7 | Portable artifact basename |
| 8 | Decimal byte count |
| 9 | Lowercase SHA-512 of the artifact, 128 hex characters |
| 10 | Standard padded Base64 Ed25519 signature, or a single hyphen in PQC-only mode |
| 11 | Standard padded Base64 ML-DSA-65 signature, or a single hyphen in classical-only mode |

In dual mode both signatures are mandatory. The verifier independently checks the expected organization, project, tag, policy, filename, size and digest. The epoch must equal the one in the pinned trust file. Signature inputs are the raw manifest bytes. SHA-512 applies to the artifact. This uses ordinary ML-DSA with an empty context.

A trust file has six LF-terminated ASCII lines. The header is `QFORGE-TRUST-V1`, followed by organization, project, epoch, Base64 Ed25519 SPKI DER and Base64 ML-DSA-65 SPKI DER. Do not normalize line endings. The verifier requires a separate protected trust file. An attacker able to replace both trust and release data can supply an unrelated identity.

## Algorithms and tradeoffs

The service uses the standard library's Ed25519 and ML-DSA-65 implementations, randomness from `crypto/rand`, and AES-256-GCM with random 96-bit nonces. HKDF-SHA-256 derives a separate encryption key for each tenant from the master. Organization and version bind the encrypted snapshot to its context. The protocol uses signatures for authenticity and integrity. It provides no confidentiality for released artifacts.

Each snapshot contains role-token fingerprints, projects, public keys, current private seeds, signed bundles, totals and the most recent 2,000 audit events. Each event hashes the prior hash and its own fields. A retained anchor permits checking continuity after older events are dropped. Offline log exports are verifiable for internal consistency only. Retain external checkpoints to detect rollback.

The CBOM describes signing algorithms, the artifact digest algorithm and registered public key fingerprints. It covers the QForge registry only. It does not examine code or dependencies inside submitted artifacts.

## References

- [NIST FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST NCCoE migration project](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc)
- [Go ML-DSA API](https://pkg.go.dev/crypto/mldsa)
- [OpenSSL 3.5 pkeyutl](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/)
- [CycloneDX 1.6 JSON schema](https://cyclonedx.org/schema/bom-1.6.schema.json)
