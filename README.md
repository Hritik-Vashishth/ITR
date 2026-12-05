# ITR — Inspectable Text Relay

ITR is a lightweight, inspectable byte relay with explicit source and destination adapters, integrity verification, optional authentication and journaled GitHub delivery. It works independently of any project or AI model. ITR uses no AI model, AI API, hosted runner, or Python package dependencies.

## v0.3.0 RC1 — Universal Relay

**Qualified:** macOS ARM64 and Linux x86-64, 46/46 regression tests on each at source revision `6f5f2bec0b2045abd02b12ba63f431129018c735`. Windows and live cross-host reservation are experimental. See [release notes](docs/release-v0.3.0-rc1.md).

### Install with Homebrew (macOS and Linux)

```sh
brew install hritik-vashishth/itr/itr
```

```sh
itr relay --source file:report.txt --destination stdout:
```

The [public Homebrew tap](https://github.com/Hritik-Vashishth/homebrew-itr) pins the qualified source archive and its SHA-256. See the [published RC1 prerelease](https://github.com/Hritik-Vashishth/ITR/releases/tag/v0.3.0-rc1). The owner reports successful Homebrew installation and smoke testing on macOS; Linux native Python regression qualification passed independently. Linux Homebrew-specific installation has not been demonstrated.

### Alternative: build from the qualified source revision

```sh
git clone --branch itr-v0.3-independence https://github.com/Hritik-Vashishth/ITR.git
cd ITR
git checkout --detach 6f5f2bec0b2045abd02b12ba63f431129018c735
python3 build.py itr.pyz
python3 itr.pyz relay --source file:examples/report.txt --destination stdout:
```

No mandatory third-party Python packages. GitHub operations additionally need authenticated GitHub CLI. Python 3.10+ is the intended runtime range; qualification is not exhaustive across Python versions or OS releases.

## Why ITR exists

![Five-panel illustration of how ITR grew out of manually relaying context, logs, and results between tools, with human review and verifiable reports.](docs/images/itr-origin.webp)

[Open the full-size illustration](docs/images/itr-origin.webp)

## How ITR works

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
git clone --branch itr-v0.3-independence https://github.com/Hritik-Vashishth/ITR.git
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
python3 itr.py send examples/report.txt --repo OWNER/PRIVATE_REPO --issue 1 --reviewed
```

`send` requires an explicit destination and human review attestation. ITR/2 splits input bytes into 24,000-byte parts, requires GitHub to report the specified repository as private, and submits the envelope over standard input to `gh`. Each posted comment is read back exactly. The final receipt identifies the reverse-linked chain. Use `python3 itr.py fetch --repo OWNER/PRIVATE_REPO --issue 1 --comment RECEIPT_ID` to reconstruct and verify bytes. The `verify` command remains for ITR/1 envelopes.

## Protocol v1

```text
ITR/1
SHA256: <64 lowercase hexadecimal characters>
BASE64: <standard padded Base64 of the original bytes>
```

The digest covers the original bytes before Base64 encoding. An empty payload uses an empty value after the `BASE64: ` prefix. A producer uses LF between the three lines and no trailing newline in the posted body. The file verifier accepts LF or CRLF and an optional terminal line ending. Decode line three and recompute SHA-256 over the decoded bytes to check the digest.

## Security and operational limits

- Review the original report for credentials, personal data, and internal information. `--reviewed` records your attestation. Anyone who can see the comment can decode its Base64.
- SHA-256 detects payload corruption. Authorship and tamper resistance require a trusted digest or separate authentication, since someone who can edit the body can replace the digest as well.
- Repository visibility is checked before posting. A concurrent visibility change can race that check, and a later change can reveal earlier comments. Confirm access and visibility independently before posting.
- A timeout or failed verification can leave a comment behind. Inspect the issue before retrying. Automatic retries, redaction and incoming instruction execution are outside this implementation. The optional recovery command below reconciles ambiguous accepted posts but does not blindly retry them.

## Repository and verification

| Path | Purpose |
| --- | --- |
| `itr.py` | Standalone CLI and envelope protocol |
| `test_itr.py` | Local regressions with mocked GitHub operations |
| `examples/report.txt` | Synthetic report |
| `LICENSE` | MIT terms and original copyright notice |

The supplied archive passed 5 of 5 tests. The reviewed source passed 8 of 8 on Linux x86-64 with Python 3.12.16. Offline CLI packing and verification also passed. Historical Mac owner evidence: nine tests passed, a 93,021-byte synthetic multipart roundtrip matched exactly, and a 1,229-byte regression log was delivered with a verified receipt. Subsequent recovery and portable universal revisions passed their scoped qualification; see the evidence document. The repository includes no GitHub Actions workflows.

## License

[MIT](LICENSE).

## ITR/2 journaled recovery

`python3 itr.py recover REPORT --repo OWNER/PRIVATE_REPO --issue 1 --reviewed`

Repeat the same command to reuse verified checkpoints. After an ambiguous POST, inspect the destination and add `--resume` to reconcile exactly one matching comment. Zero or multiple matches fail closed: no automatic resend. Preserve the private journal under ~/.itr/recovery; never delete it to bypass ambiguity. A local POSIX advisory lock excludes concurrent cooperating processes sharing that directory, not independent hosts. Identical bytes to the same destination intentionally share an identity. The historical 64 MiB limit was removed; disk capacity, journal growth and remote service limits still apply. Journal contains payload material; protect it like the original report. Existing send/fetch and ITR/1 remain supported. No new wire version: optional transfer field is ignored by old readers. Live recovery passed on the earlier 36-test Mac baseline; the 46-test revision passed native regressions on both platforms. SHA-256 is not authentication.

## Integration contract

Products should call ITR as an external CLI, pin an audited revision, capture with `run -- COMMAND` or `ingest`, preserve the real command exit status, review the exact report, and deliver to an explicitly configured private issue. Keep receipt ID, destination and expected digest with local evidence. Fetch into a temporary file and verify before consuming; never execute received content. JDX/MINER use research evidence; Sentienoesis uses dataset-independent experiment logs; OMNOMITY uses execution and independent QA evidence. No automatic publication or product-specific dependency. Integration adapters and unattended use remain unqualified.


## Universal relay

Install from an audited checkout: `sh install.sh`. The launcher is created at ~/.local/bin/itr; add that directory to PATH if necessary. The installer refuses to replace a different existing launcher and does not change shell configuration. Keep the checkout in place. Python 3.10+ is required; GitHub destinations also require authenticated gh.

```sh
itr relay --source file:report.txt --destination file:report-copy.txt
itr relay --source file:report.txt --destination 'github:OWNER/PRIVATE_REPO#1' --reviewed
printf 'hello' | itr relay --source stdin: --destination file:hello.txt
```

File, stdin, verified private GitHub receipt and latest-capture sources are implemented; file, private GitHub issue and stdout destinations are implemented. Additional trusted adapters may be registered through itr_adapters.register_adapter by application code. The source contract returns a context-managed binary reader; the destination contract receives a private snapshot path, digest and options. Custom adapter code is trusted and responsible for its own authorization and output guarantees. No executable code is loaded from a URI. SSH, HTTP, clipboard and direct AI connectors are future adapters, not implemented; command output can be piped via stdin.

The relay screens the exact private snapshot with heuristic credential rules; it does not guarantee detection of personal information, encoded secrets or every credential. Remote delivery requires review; use --expected-sha256 to bind a separately reviewed digest. Local destination creation refuses overwrite. Recovery uses a disk snapshot with 24,000-byte chunk reads; journal size grows with part count. There is no fixed 64 MiB payload ceiling in this path; disk capacity and service constraints still apply. Legacy commands remain available.

### Authentication

Use a securely provisioned owner-only key file (at least 32 random bytes). Never send the key through ITR. A trusted sender can authenticate an already verified ITR/2 receipt:

```sh
itr authenticate --repo OWNER/PRIVATE_REPO --issue 1 --comment RECEIPT_ID --key-file KEYFILE
itr fetch --repo OWNER/PRIVATE_REPO --issue 1 --comment RECEIPT_ID --key-file KEYFILE --tag TRUSTED_TAG > recovered.txt
```

The tag is detached HMAC-SHA256 and binds the complete receipt, repo, issue and comment ID. Obtain it from the trusted sender; anyone with the shared key can produce tags. This is not a public-key signature. The authenticate command signs receipt metadata, not independently verified content; the sender must verify the intended receipt first. Authenticated fetch checks the same receipt used for full reconstruction before output. No secret keys are embedded or automatically distributed.

### Optional cross-host coordination

Use --remote-claim with relay or recover only in an explicitly private, designated repository where Actions are verified disabled and the caller has permission to create Git refs. The mechanism reserves refs/heads/itr-claims/TRANSFER_ID using atomic creation and a unique owner commit. It creates a persistent branch reference and does not modify main. There is no automatic release, force update or takeover; preserve the owning journal. Existing remote refs can prevent a new host from sending. All participating hosts must opt in and use independent journals. Uncoordinated clients, administrators, ref deletion and permission changes are outside the guarantee.

See [architecture diagrams](docs/architecture.md), [qualification evidence](docs/qualification.md) and [release gates](docs/release-gates.md). RC1 is scoped to macOS and Linux; not a general-production security guarantee.

### Deployment and qualification

See [pinned application integration and native qualification](docs/deployment.md). The earlier Mac candidate passed 36 regression tests, four independently verified historical receipts, and two live interruption recovery experiments. The final security-hardening candidate adds capture directory ownership checks and three tests, plus an opt-in live contention harness. Linux native regression qualification passed; distinct-host qualification remains pending. Do not treat a development branch as a published qualified release.


### Portable packaging

Build a single Python archive from the audited checkout:

```sh
python3 build.py itr.pyz
python3 itr.pyz relay --source file:report.txt --destination stdout:
```

On Windows with Python installed use `py -3 itr.pyz relay ...` (or the appropriate Python executable). The same archive contains the platform-independent CLI and protocol plus isolated OS security adapters. No shell installer is required. The POSIX launcher remains optional. Python 3.10+ is required; GitHub operations require gh. Windows uses a native PowerShell ACL check and msvcrt byte-range locking; if privacy cannot be established it refuses private operations. Directory fsync guarantees are POSIX-specific; Windows uses file flush and replace. Native Windows qualification is pending, and arbitrary OS support is not claimed.

Additional relay examples:

```sh
itr relay --source last: --destination 'github:OWNER/PRIVATE_REPO#1' --reviewed
itr relay --source 'github:OWNER/PRIVATE_REPO#1@RECEIPT_ID' --destination file:recovered.txt
itr relay --source file:report.txt --destination stdout:
```

Stdout emits only payload bytes on success; the digest diagnostic goes to stderr. The GitHub source performs integrity verification before handing data to the next adapter; an externally trusted expected digest or authenticated fetch is necessary for authenticated origin. The source adapter does not automatically trust remote content. All remote destinations require explicit review. Never pipe retrieved content into an interpreter.

See [portability and adapter boundaries](docs/portability.md).
