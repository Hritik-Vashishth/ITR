# ITR security and cryptography register

**Status:** v0.2 review candidate, not a security certification or a stable release. Security before convenience; verification before trust; human authority before automation.

## Controls and evidence

| ID | Mechanism | Implementation | Qualification |
|---|---|---|---|
| S01 | Explicit human review | CLI requires --reviewed | Full candidate CLI test pending |
| S02 | Private destination | GitHub metadata checks private, visibility and repository name | Mocked regression supplied; live pending |
| S03 | Issue allowlist | Explicit invocation-level --allow OWNER/REPO#ISSUE | New regression supplied; execution pending |
| S04 | Credential screening | Local rules for private-key headers, GitHub tokens, AWS access keys, bearer tokens, credential assignments and credential-bearing URLs | New synthetic regression supplied; execution pending |
| S05 | Unsafe character screening | NFKC normalization for scanning; rejects Unicode control/format characters except CR/LF/tab | New synthetic regression supplied; execution pending |
| S06 | No disclosure of detected values | Screening reports rule names only | New regression supplied; execution pending |
| S07 | Authenticated transport | GitHub CLI with explicitly selected github.com host; report passed on stdin | Live delivery pending |
| S08 | Remote identity | Comment ID and issue URL checked | New regression supplied; execution pending |
| S09 | Exact readback | Compare posted body and decoded original bytes | Candidate integration pending |
| S10 | Privacy recheck | Revalidate repository visibility after delivery | New regression supplied; execution pending |
| S11 | No incoming execution | Relay transports data, not executable instructions | Architectural boundary |
| C01 | SHA-256 | Digest original bytes | Original protocol previously tested |
| C02 | HMAC-SHA256 | Optional ITR/2 shared-key authentication | Scoped crypto tests previously reported passed |
| C03 | 256-bit key | secrets.token_bytes(32) | Scoped key handling test previously reported passed |
| C04 | Domain separation | ASCII ITR authentication v2 followed by NUL | Implementation inspected; independent known-answer test pending |
| C05 | Constant-time comparison | hmac.compare_digest | Implementation inspected; no timing benchmark |
| C06 | Key file protection | Exclusive creation, 0600, owner check, regular file check, no symlink, length check | Scoped POSIX test previously reported passed |
| C07 | Downgrade rejection | Keyed verifier requires ITR/2 | Scoped test previously reported passed |

## Authentication flow

```mermaid
flowchart TD
    A[Original report bytes] --> B[SHA-256 checksum]
    A --> C[Base64 encoding]
    B --> D[Canonical ITR/2 message]
    C --> D
    K[Local 32-byte shared secret] --> H[HMAC-SHA256]
    D --> H
    H --> E[Authenticated envelope]
    D --> E
    E --> V[Recipient verifies HMAC then checksum]
    V -->|Valid| P[Accept authenticated payload]
    V -->|Invalid| R[Reject]
```

The secret is never part of the transmitted envelope. HMAC is authentication, not encryption or unique identity. The receiving party needs the same key to authenticate. ITR/1 is still supported; opting into keyed verification rejects ITR/1 rather than silently falling back.

## Test evidence register

| Test | Expected result | Recorded status |
|---|---|---|
| Empty, text and binary roundtrip | Exact original bytes | Scoped PASS reported |
| Wrong key | Reject | Scoped PASS reported |
| Forgery with recomputed plain SHA-256 | Reject | Scoped PASS reported |
| ITR/1 downgrade | Reject | Scoped PASS reported |
| Changed HMAC tag | Reject | Scoped PASS reported |
| Incorrect key length | Reject | Scoped PASS reported |
| Exclusive key creation, insecure permissions, symlink | Reject unsafe operations | Scoped PASS reported |
| Credential and control character screening | Reject before network calls | Pending execution |
| Missing or wrong allowlist | Reject before network calls | Pending execution |
| Wrong remote issue identity | Reject verification | Pending execution |
| Visibility change after posting | Reject successful receipt | Pending execution |

The prior README records seven scoped crypto tests on Linux x86-64/Python 3.13.5 against blob IDs f2b39a7c962091ae9a136e5520a40b23cd3a1538 and aa34a6fdce8866f43340013b8ff9ed8afc840b11, using a minimal ITR/1 helper fixture. This register transcribes that recorded claim; no raw execution transcript was independently obtained in this documentation update. Full candidate suite (19 test methods), CLI integration, live private delivery, macOS and Windows qualification remain outstanding.

## Threat model and gaps

| Threat | Current mitigation | Residual risk |
|---|---|---|
| Accidental secret upload | Local heuristic screening and human review | Unknown, encoded or obfuscated secrets may escape detection |
| Wrong destination | Invocation-level allowlist and private metadata | Deliberate misconfiguration, compromised credentials or visibility races |
| Payload corruption | SHA-256 and readback | Plain checksums can be replaced by an attacker |
| Message forgery | Optional HMAC | Any shared-key holder can forge; key compromise defeats authentication |
| Disclosure | Private repository access control | Base64 is reversible; no end-to-end encryption |
| Replay or cross-destination reuse | None in the cryptographic envelope | Replay and destination binding remain open |
| Interrupted delivery | Error and instruction to inspect before retry | A comment may already exist; no idempotency ledger |
| Malicious report instructions | No incoming command execution | Readers must treat report content as untrusted |
| Local key theft | POSIX file permission checks | Host compromise and key distribution remain outside protection |

## Roadmap, not implemented

- Independent known-answer cryptographic vectors and full integration/adversarial qualification.
- Persistent owner-controlled destination policies and least-privilege credentials.
- Reviewable redaction and expanded secret detection.
- Destination-bound authenticated metadata, replay protection and duplicate delivery handling.
- Asymmetric signatures, authenticated encryption and reviewed key lifecycle.

See [source](../itr_crypto.py), [tests](../test_crypto.py), [security policy](../SECURITY.md) and [README](../README.md). No private project material is included.
