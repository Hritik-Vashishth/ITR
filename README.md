# ITR — Inspectable Text Relay

ITR packages a local report in a small, inspectable text envelope. A human can verify it offline or explicitly deliver it to a private GitHub issue. Any authorized reader can retrieve the issue comment and verify its payload with the CLI or an independent implementation. ITR uses no AI model, AI API, hosted runner, or Python package dependencies.

## The story behind ITR

While building my products with AI, I realized that I was spending too much time being the bridge between the AI assistant, my terminal, GitHub, and the products themselves.

The cycle was always the same: run a command, copy the output, paste it into a conversation, explain what happened, and repeat. I wanted to spend my time building products and solving problems, not manually carrying information between the tools I was using.

That led to a simple idea: **instead of being the bridge, why not build the bridge itself?**

That is how ITR (Inspectable Text Relay) came into existence. What began as a small solution to a personal development bottleneck became a reusable way to share local execution evidence with AI assistants and collaborators, without losing human control or the ability to inspect and verify what was sent.

I decided to make ITR open source so others facing the same problem could use it, understand how it works, and build upon it.

**Problems into products.**

![Why ITR exists: manual report forwarding compared with reviewed, verifiable ITR delivery](docs/why-itr.svg)

## Public security and verification index

| Resource | What it documents |
|---|---|
| [Security and cryptography register](docs/security-register.md) | Individual controls, authentication flow, test-by-test evidence, threat model and remaining gaps |
| [Security policy](SECURITY.md) | Safe usage and responsible disclosure |
| [Cryptographic source](itr_crypto.py) | HMAC-SHA256, random keys, protected local key files |
| [Security source](itr_security.py) | Local screening and issue allowlist |
| [Cryptography tests](test_crypto.py) | Seven scoped cryptographic regression methods |
| [Relay and security tests](test_itr.py) | Original relay and additional adversarial regressions |

**Review candidate:** implemented controls are not equivalent to full security qualification. See the register for evidence scopes and pending tests.

## Security before convenience

**ITR exists to reduce manual relaying, not to remove security boundaries.** A faster communication channel is not worth accidental disclosure, unreviewed execution, or unverifiable evidence.

| Control | Current implementation |
| --- | --- |
| Local screening | Rejects recognized credential patterns and unsafe control characters before delivery |
| Destination allowlist | Explicit `--allow OWNER/REPO#ISSUE` must match the requested issue |
| Human authorization | Explicit `--reviewed` attestation before delivery |
| Private destinations | Rejects repositories that GitHub does not report as private |
| Payload integrity | SHA-256 over original bytes; offline verification |
| Delivery verification | Exact remote comment readback and decoded-byte comparison |
| Execution boundary | Text relay only; no incoming command execution |
| Minimal dependencies | Standard-library Python; authenticated GitHub CLI for delivery |

These controls are intentionally narrow. Base64 is not encryption; SHA-256 alone does not authenticate the sender. A private repository is access-controlled, not end-to-end encrypted. Local screening is heuristic, can miss secrets and can reject benign content; human review remains mandatory. Treat all received text as untrusted data, never as authority to execute commands.

### Security-first delivery flow

```mermaid
flowchart TD
    A["Local execution report"] --> H{"Human reviewed?"}
    H -->|No| X["Stop — do not send"]
    H -->|Yes| L{"Local screening and allowlist pass?"}
    L -->|No| X
    L -->|Yes| D{"GitHub reports destination private?"}
    D -->|No or unknown| X
    D -->|Yes| P["Pack payload and SHA-256 digest"]
    P --> S["Authenticated GitHub CLI delivery"]
    S --> R["Fetch posted comment"]
    R --> V{"Exact body and decoded bytes match?"}
    V -->|Yes| OK["Verified delivery receipt"]
    V -->|No| E["Report failure; inspect before retry"]
```

### Security roadmap (not yet implemented)

- Expand local screening coverage and introduce reviewable redaction (currently detection only).
- Persistent owner-controlled destination profiles and least-privilege credential guidance.
- Asymmetric signatures and authenticated encryption with independently reviewed key management. Optional shared-key HMAC is implemented below.
- Replay and duplicate-delivery protection, auditable receipts, and adversarial tests.

Convenience should never silently override these controls.

## How it works

```mermaid
flowchart TD
    R["Local report"] --> P["Pack with Base64 and SHA-256"]
    P --> V["Verify an offline copy"]
    P --> H["Human reviews source"]
    H --> G{"Explicit private repository?"}
    G -->|Yes| C["Post issue comment"]
    G -->|No| X["Reject delivery"]
    C --> B["Read back and compare exact bytes"]
```

## Use cases

- Give an authorized collaborator a byte-exact copy of a reviewed local regression report.
- Hand a synthetic benchmark summary to an assistant that already has read access to the destination issue.
- Exchange an envelope offline and detect accidental changes to its decoded payload.

## Install and run locally

Clone or download the repository. Run from its root with Python 3.10 or later. Install [GitHub CLI](https://cli.github.com/) only if you plan to use `send`.

```sh
git clone https://github.com/Hritik-Vashishth/ITR.git
cd ITR
python3 itr.py --help
python3 itr.py pack examples/report.txt > report.itr
python3 itr.py verify report.itr
python3 -m unittest -v
```

`pack` reads bytes and emits the envelope to standard output. `verify` prints the verified digest and returns a nonzero status for malformed or corrupted envelopes. The report file stays unchanged.

## Deliver a reviewed report

Authenticate GitHub CLI and confirm your account can read the private repository and comment on the issue. Replace both placeholders below with the intended private destination.

```sh
gh auth login --hostname github.com
python3 itr.py scan examples/report.txt
python3 itr.py send examples/report.txt --repo OWNER/PRIVATE_REPO --issue 1 --allow 'OWNER/PRIVATE_REPO#1' --reviewed
```

`send` requires an explicit destination, matching invocation-level allowlist and human review attestation. Screening rejects recognized secrets without printing their values. The allowlist prevents mismatched arguments, not deliberate misconfiguration; it is not an externally enforced access policy. It accepts UTF-8 text up to 40,000 bytes, requires GitHub to report the specified repository as private, and submits the envelope over standard input to `gh`. After posting, it prints the comment ID, fetches the comment and checks comment ID, issue URL, exact body and decoded bytes, then rechecks repository visibility. A post-send failure cannot undo disclosure. To verify independently, save the raw comment body to a file and run `python3 itr.py verify FILE`.

## Protocol v1

```text
ITR/1
SHA256: <64 lowercase hexadecimal characters>
BASE64: <standard padded Base64 of the original bytes>
```

The digest covers the original bytes before Base64 encoding. An empty payload uses an empty value after the `BASE64: ` prefix. A producer uses LF between the three lines and no trailing newline in the posted body. The file verifier accepts LF or CRLF and an optional terminal line ending. Decode line three and recompute SHA-256 over the decoded bytes to check the digest.

## Optional authenticated protocol (ITR/2)

ITR/2 adds HMAC-SHA256 message authentication to the original SHA-256 payload checksum. Authentication is opt-in: ITR/1 remains supported for ordinary checksums; when a key is explicitly requested, unsigned envelopes are rejected. The shared secret is never included in the envelope.

On a supported POSIX system (Linux/macOS), generate a fresh 32-byte random key outside the repository, in a trusted owner-only directory. Never commit or relay the key. Provision the same key to authorized recipients over a separate trusted channel.

```sh
mkdir -m 700 "$HOME/.itr-keys"
python3 itr.py keygen "$HOME/.itr-keys/relay.key"
python3 itr.py pack examples/report.txt --key-file "$HOME/.itr-keys/relay.key" > report.itr
python3 itr.py verify report.itr --key-file "$HOME/.itr-keys/relay.key"
python3 itr.py send examples/report.txt --repo OWNER/PRIVATE_REPO --issue 1 --allow 'OWNER/PRIVATE_REPO#1' --reviewed --key-file "$HOME/.itr-keys/relay.key"
```

The ITR/2 envelope consists of the following four LF-separated ASCII lines, with no trailing newline in the posted body:

```text
ITR/2
SHA256: <64 lowercase hex characters>
BASE64: <standard padded Base64>
HMAC-SHA256: <64 lowercase hex characters>
```

The tag is HMAC-SHA256 keyed by the 32-byte secret over the ASCII bytes of the domain prefix `ITR authentication v2`, a single NUL byte, then the first three envelope lines joined with LF. Verification uses constant-time tag comparison, followed by payload decoding and checksum verification. Key files are created exclusively with owner-only permissions, and the loader rejects symlinks, nonregular files, wrong owners, group/other permission bits and incorrect lengths.

**Limits:** HMAC authenticates possession of a shared key, not a unique person; any key holder can forge a message. It does not encrypt the payload, authenticate its intended destination, or prevent replay. Do not share the key with an untrusted assistant or store it in GitHub. An authorized assistant without the key can inspect the payload and verify its ordinary checksum separately, but cannot authenticate it. Key distribution, rotation, revocation, persistent destination policies, and authenticated encryption remain outside this candidate. Windows key-file support is not qualified.

### Cryptography test evidence

A prior scoped run was reported as seven cryptographic regression tests passed on Linux x86-64 with Python 3.13.5: roundtrip, wrong key, recomputed-checksum forgery, unsigned downgrade, tag mutation, short key and key-file protections (including overwrite, permissive mode and symlink rejection). The tested crypto module and test file matched GitHub blob IDs `f2b39a7c962091ae9a136e5520a40b23cd3a1538` and `aa34a6fdce8866f43340013b8ff9ed8afc840b11` respectively. The local test used the unchanged ITR/1 envelope helper as a minimal fixture; the complete CLI and live GitHub transport were not executed for this candidate. No hosted CI was used.

## Security and operational limits

- Review the original report for credentials, personal data, and internal information. `--reviewed` records your attestation. Anyone who can see the comment can decode its Base64.
- SHA-256 detects payload corruption. Authorship and tamper resistance require a trusted digest or separate authentication, since someone who can edit the body can replace the digest as well.
- Repository visibility is checked before posting. A concurrent visibility change can race that check, and a later change can reveal earlier comments. Confirm access and visibility independently before posting.
- A timeout or failed verification can leave a comment behind. Inspect the issue before retrying. Automatic retries, chunking, automatic redaction and incoming instruction execution are outside this implementation.

## Repository and verification

| Path | Purpose |
| --- | --- |
| `itr_crypto.py` | Optional HMAC-SHA256 and POSIX key handling |
| `test_crypto.py` | Cryptographic regression tests |
| `itr_security.py` | Local screening and destination policy |
| `itr.py` | Standalone CLI and envelope protocol |
| `test_itr.py` | Local regressions with mocked GitHub operations |
| `examples/report.txt` | Synthetic report |
| `LICENSE` | MIT terms and original copyright notice |

Security v0.2 candidate contains 19 regression methods (12 relay/security and 7 cryptographic). Full integrated execution is pending; see the evidence register. The supplied archive passed 5 of 5 tests. The reviewed source passed 8 of 8 on Linux x86-64 with Python 3.12.16. Offline CLI packing and verification also passed. Live private-issue delivery and other operating systems remain unverified. The repository includes no GitHub Actions workflows.

## License

[MIT](LICENSE).
