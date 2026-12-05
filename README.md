# ITR · Inspectable Text Relay

**Move information. Preserve integrity. Stay independent.**

A lightweight, open-source relay for files, command output and reviewed reports. Install once, use in any project. No AI model, paid API or third-party Python packages required.

[Release v0.3.0 RC1](https://github.com/Hritik-Vashishth/ITR/releases/tag/v0.3.0-rc1) · [Homebrew tap](https://github.com/Hritik-Vashishth/homebrew-itr) · [MIT license](LICENSE)

The default branch contains the original implementation. Install the published RC1 via Homebrew or use its pinned source archive for the capabilities below.

## Install & use

```sh
brew install hritik-vashishth/itr/itr
itr relay --source file:report.txt --destination stdout:
```

That's it for local relay. Run the command from any project directory containing your report. GitHub delivery additionally requires an authenticated `gh` CLI and an authorized private repository.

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
    classDef source fill:#e0f2fe,stroke:#0284c7,color:#0c4a6e
    classDef core fill:#ede9fe,stroke:#7c3aed,color:#2e1065
    classDef destination fill:#dcfce7,stroke:#16a34a,color:#14532d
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
    classDef early fill:#e2e8f0,stroke:#64748b,color:#0f172a
    classDef transport fill:#dbeafe,stroke:#2563eb,color:#172554
    classDef recovery fill:#fef3c7,stroke:#d97706,color:#451a03
    classDef modular fill:#ede9fe,stroke:#7c3aed,color:#2e1065
    classDef shipped fill:#dcfce7,stroke:#16a34a,color:#14532d
    class A early
    class B transport
    class C recovery
    class D modular
    class E shipped
```

| Original ITR | Universal ITR today |
| :--- | :--- |
| Manual report handoff | Unified source / destination CLI |
| Single text envelope | Multipart delivery and adaptive compression |
| Manual retry | Journaled recovery and deduplication |
| Payload digest | Per-part and whole-payload verification, optional HMAC |
| Project-specific workflow | Independent, extensible adapters |
| Local checkout | Portable archive + Homebrew |
| 5 passing tests | 46 passing tests on each qualified OS |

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

```mermaid
flowchart LR
    A["5"] --> B["9"] --> C["17"] --> D["36"] --> E["46"]
    E --> M["macOS: PASS"]
    E --> L["Linux: PASS"]
    classDef done fill:#dcfce7,stroke:#16a34a,color:#14532d
    class M,L done
```

Historical suite sizes, not cumulative unique tests. macOS and Linux ran the same frozen 46-test source revision, `6f5f2bec0b2045abd02b12ba63f431129018c735`. Linux Homebrew-specific installation remains untested.

## Everyday commands

| Task | Command |
| :--- | :--- |
| Copy a file without overwriting | `itr relay --source file:report.txt --destination file:copy.txt` |
| Pipe application output | `printf 'hello' \| itr relay --source stdin: --destination stdout:` |
| Capture a command | `itr run -- python3 -m unittest -v` |
| Send reviewed captured output | `itr relay --source last: --destination 'github:OWNER/REPO#1' --reviewed` |
| Retrieve a verified receipt | `itr relay --source 'github:OWNER/REPO#1@RECEIPT_ID' --destination file:report.txt` |

For remote delivery, install GitHub CLI if needed and authenticate using `gh auth login`. Review reports before sending.

## Design principles

**Integrity first. Security by design. Modularity by architecture. Simplicity for the user.**

ITR never requires a specific project or AI system. Credential screening is heuristic, not comprehensive data-loss prevention. SHA-256 does not prove authorship; HMAC authentication requires a securely shared key. GitHub recovery is scoped to cooperating clients and durable journals. Windows and remote reservation features are experimental.

## Documentation

| Reference | Details |
| :--- | :--- |
| [Release notes](https://github.com/Hritik-Vashishth/ITR/blob/itr-v0.3-independence/docs/release-v0.3.0-rc1.md) | Published scope and pinned revision |
| [Relay guide](https://github.com/Hritik-Vashishth/ITR/blob/itr-v0.3-independence/docs/relay-guide.md) | CLI, protocol, authentication and recovery |
| [Architecture](https://github.com/Hritik-Vashishth/ITR/blob/itr-v0.3-independence/docs/architecture.md) | Detailed flowcharts and state model |
| [Portability](https://github.com/Hritik-Vashishth/ITR/blob/itr-v0.3-independence/docs/portability.md) | Platform and adapter contracts |
| [Qualification](https://github.com/Hritik-Vashishth/ITR/blob/itr-v0.3-independence/docs/qualification.md) | Historical test evidence |
| [Deployment](https://github.com/Hritik-Vashishth/ITR/blob/itr-v0.3-independence/docs/deployment.md) | Optional integration into existing software |

Alternative installation: download the [RC1 source](https://github.com/Hritik-Vashishth/ITR/archive/6f5f2bec0b2045abd02b12ba63f431129018c735.zip), extract, then run `python3 build.py itr.pyz`. Python 3.10+ is intended; not all runtime versions have been qualified.

MIT licensed.
