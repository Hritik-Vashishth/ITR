# Portability and adapter boundaries

```mermaid
flowchart TD
    F[File, stdin, capture, verified GitHub receipt] --> S[Source adapter]
    S --> C[ITR snapshot and integrity pipeline]
    C --> D[Destination adapter]
    D --> O[File, stdout, private GitHub issue]
    C --> P[Platform security interface]
    P --> M[macOS and Linux: POSIX ownership and flock]
    P --> W[Windows candidate: ACL and byte range lock]
    C --> A[Optional trusted application adapters]
```

## Contracts

Sources are context-managed binary streams. Destinations receive a verified snapshot path, its SHA-256, and explicit options. Built-in adapters use explicit URI schemes; untrusted URIs cannot load executable plugins. Trusted applications can register their own functions without modifying the wire protocol. External services and additional platforms may require separate adapters. No application-specific dependency exists in the core.

The same source archive can be run through Python 3.10+ on supported platforms. Native security and file-system operations are isolated in itr_platform.py. POSIX privacy and locks must remain strict; Windows uses DACL inspection, rejects reparse points at the checked path and rejects untrusted allow entries. It allows the owner, SYSTEM and local Administrators. ACL inspection is not protection against a privileged process or concurrent malicious parent-path replacement. Secure parent directories and a trusted local account are assumed. Native Windows security and locking are candidates pending testing; no portable directory fsync guarantee exists on Windows. Unknown platforms fail closed for private storage.

## Qualification

Prior Mac evidence for dd8a3982491e11ae2b0a5718ad41370d322c8964 remains historical. The current candidate includes new platform code, portable packaging, source/destination adapters and tests. Run the entire native suite on macOS, Linux and Windows independently. POSIX-only fixtures explicitly skip on Windows; report skips separately, and test real Windows ACL behavior and contention before declaring equivalent coverage. No hosted runners. Remote claims and GitHub integration require authorized private destinations. See release-gates.md and deployment.md for remaining live tests.

A local file output is an explicit destination; filesystem trust and sharing policy remain the owner's responsibility. HMAC authentication is optional and shared-key based. Credential screening is heuristic and does not replace review. Cross-host reservations do not promise exactly-once delivery against nonparticipating clients or administrators.
