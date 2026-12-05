# ITR v0.4.0 RC1 — Request relay

Date: 2026-12-05. Tested executable source: `398e2f7177d8dbb0ef487f6511d0579606df6b8f`.

## Changes

- Opt-in macOS LaunchAgent polling a configured private GitHub issue.
- Exact account-ID and login allowlist, exact request syntax, five-minute freshness window, durable request cursor and fail-closed ambiguous delivery.
- Explicitly designated noninteractive command capture with a bounded UTF-8 tail, running/completed status and exit code.
- Existing ITR/1 envelopes, ITR/2 receipts, relay adapters, recovery and authentication remain available. No wire-format break.
- No remote execution, arbitrary filesystem access, clipboard reading or shell-history scraping.

## Evidence

| Scope | Observation |
|---|---|
| v0.3 executable baseline | 46/46 macOS ARM64 and 46/46 Linux x86-64 regression tests at `6f5f2bec0b2045abd02b12ba63f431129018c735` |
| v0.4 source installation | Owner followed a command chain gated on successful unittest discovery before enabling request relay; exact regression count and timing not separately relayed |
| Live request 1 | 2,720 bytes; independently recomputed digest `82b2a0cc609fcc1576ce6101d67727d1aa9babc280d3afab6a3d5d385d2d16f6` matched receipt |
| Live request 2 | 23,609 bytes; independently recomputed digest `1787769072a6ac49c9639edc0bcd82f3bd47d72e3862611c44b43cff1bde6fde` matched receipt |

The live snapshots were returned by the owner's actual Mac listener without manual delivery. Private project links and captured logs are not published here. These are observations for the exact source workflow, not proof of availability across sleep, reboot, network outages, every shell command or other OSes.

## Release status

Prerelease source and packaging candidate. Linux v0.4 execution, Homebrew-installed LaunchAgent, upgrade/reinstall lifecycle, reboot and adversarial live requests require separate qualification. The background service is not started by package installation. Enable explicitly with `itr watch install`; designate a local command with `itr watch capture`. See [request relay](request-relay.md). Stop an existing packaged listener before upgrading its executable. No paid service, GitHub Actions or background remote execution dependency.
