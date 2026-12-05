# ITR architecture and evolution

ITR originated from the friction of manually copying information between Cursor, local terminals and AI conversations. It is evolving into a model-independent relay, not an AI-specific framework.

## Evolution

```mermaid
flowchart TD
 A[Manual copy and paste] --> B[v0.1: Integrity-first text envelope]
 B --> C[v0.2: Multipart compression and command capture]
 C --> D[v0.2 recovery: Journal and deduplication]
 D --> E[v0.3 candidate: Streaming, authentication, coordination]
 E --> F[Target: Universal modular relay]
```

## Target modular architecture

```mermaid
flowchart TD
 subgraph Sources[Source adapters]
  A[Files]
  B[Stdin and streams]
  C[Terminal capture]
  D[Applications and AI exports]
 end
 A --> S[Source adapter contract]
 B --> S
 C --> S
 D --> S
 S --> I[Private snapshot and review]
 I --> K[ITR core]
 subgraph Core[Independent relay mechanisms]
  K --> H[Integrity and authentication]
  K --> R[Recovery and coordination]
  K --> P[Chunking and compression]
 end
 H --> T[Destination adapter contract]
 R --> T
 P --> T
 T --> G[Private GitHub issue]
 T --> L[Local file]
 T -. future .-> X[SSH, HTTP, custom adapters]
```

## Recovery

```mermaid
flowchart TD
 A[Reviewed immutable snapshot] --> B[Transfer identity]
 B --> C[Acquire local lock]
 C --> D{Optional remote reservation}
 D --> E[Read durable journal]
 E --> F{Pending remote write?}
 F -->|Yes| G[Reconcile exact remote record]
 G -->|Unique verified match| H[Commit checkpoint]
 G -->|Absent or ambiguous| X[Stop safely]
 F -->|No| J[Read verified existing parts or post missing part]
 J --> H
 H --> K{All parts complete?}
 K -->|No| E
 K -->|Yes| L[Final receipt and full reconstruction]
```

## Product ecosystem

```mermaid
flowchart TD
 J[JDX] --> I[ITR CLI and adapter contract]
 M[MINER] --> I
 S[Sentienoesis] --> I
 O[OMNOMITY] --> I
 U[Other applications] --> I
 I --> G[Authorized destinations]
 G --> H[Humans]
 G --> A[AI systems]
 G --> C[Conventional software]
```

## Engineering principles

- Integrity first; security by design; reliability through evidence.
- Source, destination and model independence.
- A one- or two-command normal workflow after initial setup.
- Explicit authorization and review for remote delivery.
- No mandatory paid infrastructure or third-party Python packages.
- Native macOS and Linux as initial qualification targets.
- Existing ITR/1 and ITR/2 compatibility.
- No claim of exactly-once delivery across uncoordinated hosts or against malicious remote edits.

Diagrams describe the architecture and direction, not blanket qualification claims. See qualification.md for historical evidence; new candidate features require their own tests.
