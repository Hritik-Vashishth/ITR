# ITR · Inspectable Text Relay

**Move information. Preserve integrity. Stay independent.**

A lightweight, open-source relay for files, command output, reviewed reports and opt-in persistent request-driven observability. Install once, use in any project. No AI model, paid API or third-party Python packages required.

[v0.4.0 RC1 source](https://github.com/Hritik-Vashishth/ITR/tree/itr-v0.4-request-relay) · [Previous v0.3.0 RC1 release](https://github.com/Hritik-Vashishth/ITR/releases/tag/v0.3.0-rc1) · [Homebrew tap](https://github.com/Hritik-Vashishth/homebrew-itr) · [MIT license](LICENSE)

v0.4 extends the existing v0.3 relay without changing the ITR/1 or ITR/2 wire formats. The macOS request listener is explicitly opt-in; ordinary relay commands work without a background service. This is a release candidate, not a claim of universal platform or production qualification.

## Install & use

```sh
brew install hritik-vashishth/itr/itr
itr relay --source file:report.txt --destination stdout:
```

Already installed? Run `brew update && brew upgrade itr`. That's it for local relay. Run the command from any project directory containing your report. GitHub delivery additionally requires an authenticated `gh` CLI and an authorized private repository.

## Persistent request relay (macOS)

For a long-running build, experiment or research laboratory, enable ITR once and designate the command to observe. An authorized assistant can then post a snapshot request to the configured private issue. No clipboard transfer, repeated terminal interaction or per-request confirmation is needed.

```sh
gh auth login --hostname github.com
itr watch install --repo OWNER/PRIVATE_REPO --issue 1 --consent
itr watch capture -- python3 -m unittest -v
```

The local GitHub account ID and login, repository and issue are pinned at installation. The service accepts only the exact two-line comment:

```text
ITR/REQUEST 1
snapshot
```

An assistant with authorized access can post this comment and read the correlated ITR/2 receipt. A chat shortcut such as **ITR** is a convention implemented by that assistant, not a universal ChatGPT or third-party API.

```mermaid
flowchart TD
    A["Authorized requester"] --> Q["Private GitHub issue · exact request"]
    Q --> L["macOS LaunchAgent · request validation"]
    C["Explicitly designated local command"] --> S["Private bounded capture"]
    L --> S
    S --> V["Credential screening + durable claim"]
    V --> R["ITR/2 verified receipt"]
    R --> A
    classDef request fill:#142f56,stroke:#60a5fa,color:#eff6ff,stroke-width:2px
    classDef local fill:#30204f,stroke:#a78bfa,color:#faf5ff,stroke-width:2px
    classDef delivery fill:#103e35,stroke:#34d399,color:#ecfdf5,stroke-width:2px
    class A,Q request
    class L,C,S local
    class V,R delivery
```

- The latest designated capture is available during execution and after completion, including the exit status. The snapshot is a bounded UTF-8 tail (up to about 23 KiB), not a complete terminal archive.
- No remote command execution, arbitrary file reads, global shell history or clipboard access. Older output that was never captured cannot be recovered. One capture at a time; a new capture replaces the old one.
- Requests expire after five minutes; edited, wrong-account and replayed requests are rejected. The listener polls approximately every ten seconds, subject to network and process availability.
- Consent applies only to the designated capture. Secret-pattern screening is heuristic, not comprehensive DLP. Never capture sensitive customer or credential-bearing commands.
- Use `itr watch status` to inspect state and `itr watch uninstall` to remove the listener. On a Homebrew upgrade, an existing listener may reference an older versioned executable; stop it before upgrading and reinstall it afterward. A source-installed listener does not automatically migrate to Homebrew.

See [request protocol and lifecycle](docs/request-relay.md).

## One interface. Independent components.

```mermaid
flowchart LR
    subgraph SRC["SOURCE"]
        direction TB
        F["File"]
        I["Stdin"]
        L["Last capture"]
        G["GitHub receipt"]
    end
    subgraph CORE["ITR"]
        direction TB
        S["Private snapshot"]
        V["SHA-256 verification"]
        R["Credential screening"]
        S --> V --> R
    end
    subgraph DST["DESTINATION"]
        direction TB
        O["File"]
        T["Stdout"]
        H["Private GitHub issue"]
    end
    F --> S
    I --> S
    L --> S
    G --> S
    R --> O
    R --> T
    R --> H
    classDef source fill:#0c3545,stroke:#22d3ee,color:#ecfeff,stroke-width:2px
    classDef core fill:#30204f,stroke:#a78bfa,color:#faf5ff,stroke-width:2px
    classDef destination fill:#103e35,stroke:#34d399,color:#ecfdf5,stroke-width:2px
    style SRC fill:#101d28,stroke:#0e7490,color:#cffafe
    style CORE fill:#1d152e,stroke:#7c3aed,color:#ede9fe
    style DST fill:#102820,stroke:#059669,color:#d1fae5
    class F,I,L,G source
    class S,V,R core
    class O,T,H destination
```

Four built-in sources. Three built-in destinations. Trusted custom adapters can extend both interfaces without changing the CLI contract. GitHub delivery adds adaptive compression, multipart verification, persistent recovery and optional receipt authentication.

## Evolution · December 4–5, 2026

The original problem was repeated copying between an editor, terminal and conversation. Each subsequent version addressed a real limitation of the previous one.

```mermaid
flowchart LR
    A["v0.1<br/>Inspectable envelope"] --> B["v0.2<br/>Streaming transport"]
    B --> C["Recovery<br/>Durable checkpoints"]
    C --> D["v0.3<br/>Modular relay"]
    D --> E["RC1<br/>Homebrew"]
    E --> F["v0.4 RC1<br/>Request relay"]
    classDef early fill:#263244,stroke:#94a3b8,color:#f1f5f9,stroke-width:2px
    classDef transport fill:#142f56,stroke:#60a5fa,color:#eff6ff,stroke-width:2px
    classDef recovery fill:#493115,stroke:#fbbf24,color:#fffbeb,stroke-width:2px
    classDef modular fill:#30204f,stroke:#a78bfa,color:#faf5ff,stroke-width:2px
    classDef shipped fill:#103e35,stroke:#34d399,color:#ecfdf5,stroke-width:2px
    class A early
    class B transport
    class C recovery
    class D modular
    class E,F shipped
```

| Original ITR | Universal ITR today |
| :--- | :--- |
| Manual report handoff | Unified source / destination CLI |
| Single text envelope | Multipart delivery and adaptive compression |
| Manual retry | Journaled recovery and deduplication |
| Payload digest | Per-part and whole-payload verification, optional HMAC |
| Project-specific workflow | Independent, extensible adapters |
| Local checkout | Portable archive + Homebrew |
| 5 passing tests | 46-test v0.3 qualification; v0.4 adds request tests |
| Manual initiation | Opt-in persistent snapshot requests on macOS |

## Evidence, not promises

| Qualification | Result |
| :--- | :--- |
| macOS ARM64 | **46 / 46 passed** · 1.293 s |
| Linux x86-64 | **46 / 46 passed** · 6.700 s |
| Homebrew on macOS | **Installed + smoke tested** (owner-confirmed) |
| Live GitHub recovery (earlier Mac revision) | **2 / 2 passed** |
| Historical receipt reconstruction (earlier Mac revision) | **4 / 4 passed** |
| Windows | Experimental |
| Live distinct-host coordination | Pending |
| v0.4 macOS request relay | **2 live request-response cycles independently digest-checked** |
| v0.4 Linux / packaged LaunchAgent | Pending separate qualification |

```mermaid
flowchart LR
    A["5"] --> B["9"] --> C["17"] --> D["36"] --> E["46"]
    E --> M["macOS: PASS"]
    E --> L["Linux: PASS"]
    classDef progress fill:#263244,stroke:#94a3b8,color:#f1f5f9,stroke-width:2px
    class A,B,C,D,E progress
    classDef done fill:#103e35,stroke:#34d399,color:#ecfdf5,stroke-width:2px
    class M,L done
```

Historical suite sizes, not cumulative unique tests. The v0.4 owner installation ran its regression suite before enabling the listener; exact suite count/timing were not separately relayed. Both live request-response cycles delivered request-correlated MINER snapshots (2,720 and 23,609 bytes); the assistant independently recomputed matching SHA-256 digests. These observations qualify the tested source workflow only, not the Homebrew-packaged LaunchAgent or unrestricted historical terminal capture. macOS and Linux ran the same frozen 46-test source revision, `6f5f2bec0b2045abd02b12ba63f431129018c735`. Linux Homebrew-specific installation remains untested.

## Everyday commands

| Task | Command |
| :--- | :--- |
| Copy a file without overwriting | `itr relay --source file:report.txt --destination file:copy.txt` |
| Pipe application output | `printf 'hello' \| itr relay --source stdin: --destination stdout:` |
| Capture a command | `itr run -- python3 -m unittest -v` |
| Send reviewed captured output | `itr relay --source last: --destination 'github:OWNER/REPO#1' --reviewed` |
| Install persistent request listener (macOS) | `itr watch install --repo OWNER/PRIVATE_REPO --issue 1 --consent` |
| Designate a command for live observation | `itr watch capture -- python3 -m unittest -v` |
| Retrieve a verified receipt | `itr relay --source 'github:OWNER/REPO#1@RECEIPT_ID' --destination file:report.txt` |

For remote delivery, install GitHub CLI if needed and authenticate using `gh auth login`. Review reports before sending, or explicitly consent to scoped automatic delivery through the request listener.

## Design principles

**Integrity first. Security by design. Modularity by architecture. Simplicity for the user.**

ITR never requires a specific project or AI system. Credential screening is heuristic, not comprehensive data-loss prevention. SHA-256 does not prove authorship; HMAC authentication requires a securely shared key. GitHub recovery is scoped to cooperating clients and durable journals. Windows and remote reservation features are experimental.

## Documentation

| Reference | Details |
| :--- | :--- |
| [Request relay](docs/request-relay.md) | Persistent service, consent, request protocol and limitations |
| [v0.4 RC1 qualification](docs/release-v0.4.0-rc1.md) | Tested source revision and observed live evidence |
| [Release notes](https://github.com/Hritik-Vashishth/ITR/blob/itr-v0.3-independence/docs/release-v0.3.0-rc1.md) | Published scope and pinned revision |
| [Relay guide](https://github.com/Hritik-Vashishth/ITR/blob/itr-v0.3-independence/docs/relay-guide.md) | CLI, protocol, authentication and recovery |
| [Architecture](https://github.com/Hritik-Vashishth/ITR/blob/itr-v0.3-independence/docs/architecture.md) | Detailed flowcharts and state model |
| [Portability](https://github.com/Hritik-Vashishth/ITR/blob/itr-v0.3-independence/docs/portability.md) | Platform and adapter contracts |
| [Qualification](https://github.com/Hritik-Vashishth/ITR/blob/itr-v0.3-independence/docs/qualification.md) | Historical test evidence |
| [Deployment](https://github.com/Hritik-Vashishth/ITR/blob/itr-v0.3-independence/docs/deployment.md) | Optional integration into existing software |

Alternative installation: download the [v0.4 RC1 tested source](https://github.com/Hritik-Vashishth/ITR/archive/398e2f7177d8dbb0ef487f6511d0579606df6b8f.zip), extract, then run `python3 build.py itr.pyz`. Python 3.10+ is intended; not all runtime versions have been qualified.

MIT licensed.
