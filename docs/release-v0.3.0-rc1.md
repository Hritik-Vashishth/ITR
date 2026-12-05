# ITR v0.3.0 RC1 — Universal Relay

Release candidate for macOS ARM64 and Linux x86-64. Frozen code revision: 6f5f2bec0b2045abd02b12ba63f431129018c735. Documentation-only release preparation does not change the qualified code.

## What's included

- File, stdin, latest-capture and verified GitHub receipt source adapters.
- File, stdout and private GitHub issue destination adapters.
- Trusted custom adapter registration, disk-backed snapshots, SHA-256, adaptive compression, journaled delivery and optional detached HMAC receipt authentication.
- Portable Python archive, no third-party Python package dependencies.
- Legacy ITR/1 and ITR/2 compatibility.

## Qualification

| Environment | Native regression tests |
| --- | --- |
| macOS ARM64 | 46/46, 1.293 s, owner-executed |
| Linux x86-64, Python 3.13.5 | 46/46, 6.700 s, unprivileged sandbox |
| Windows | Experimental, native execution pending |

Earlier Mac baseline dd8a3982491e11ae2b0a5718ad41370d322c8964 passed 36/36 tests, independent reconstruction of four historical receipts, and two live injected-interruption recovery tests. The current revision passed mocked remote regressions. Linux portable archive local smoke tests passed; all 25 uploaded source file blob hashes matched the frozen tree.

Portable archive SHA-256 (tested build): 349358269e8d33751fd207ccb7cf94cbdbfa03d0d0bb01057f9b8ce8354e7fce. Rebuilds may differ in ZIP timestamps. Python and optional gh are external runtime prerequisites.

## Boundaries

This is a release candidate, not a security audit or claim of arbitrary transport compatibility. Review all remote reports. The credential screen is heuristic; legacy send does not provide the same screening defaults as relay. Data is not encrypted at rest by ITR. SHA-256 is not origin authentication. Cross-host reservation is experimental and not live-qualified; do not enable it for critical workflows. Distinct-host behavior, power-loss durability, native Windows and product deployment are separate gates. No hosted CI or paid service is required.

See README, architecture, portability, deployment and qualification documentation. License: MIT.
