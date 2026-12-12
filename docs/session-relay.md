# Session Relay — research candidate

ITR remains one installed CLI. One approved route registry is shared by all designated commands; each invocation has an independent durable session ID, exact output and exit status. A Git checkout's origin determines its authorized private issue. Aliases for the same destination are permitted; ambiguous destinations, unknown repositories and unsupported remotes hold. Commands launched outside a checkout may select a registered project explicitly.

## One-time enrollment (macOS, explicit consent)

    itr session enable --route alpha=OWNER/ALPHA#1 --route beta=OWNER/BETA#2 --consent --agent

The service uses a stable executable path and a shared local outbox. A subsequent invocation may add an authorized route but cannot remap an existing one. No new setup for every operation or terminal tab. The Mac worker is scheduled every 60 seconds; the Mac must be available. Existing v0.4 watch listeners are not automatically migrated.

## Routine use

    itr active -- python3 research.py
    itr active --project alpha -- python3 research.py
    itr session submit --project alpha receipt.json
    itr session status
    itr session pump

The first command auto-detects the Git origin; explicit project selection is for non-checkout invocations. The old local-only run command is unchanged. A completed designated command automatically queues exact captured output and an exit-status header. Nonzero exit is not a delivery failure. The queue persists across interruptions; verified delivery requires exact readback. Ambiguous network writes are not repeated automatically. To mark a previous uncertain delivery use session submit --uncertain.

No global shell history, clipboard access, remote execution or capture of commands outside the designated wrapper. Only noninteractive reviewed research output should be wrapped. Screening is heuristic, not comprehensive DLP. Large or sensitive-pattern captures remain local. Live remote per-session snapshots, interactive PTY capture, native LaunchAgent qualification, packaged upgrade/migration and all-project producer adoption remain open. Stop the loaded session worker with itr session stop (the plist is retained; this is not permanent removal or revocation of the enrollment).

## Qualification

14 tests executed on Linux with the exact inherited outbox/security modules, real Git repositories and real concurrent subprocesses. Network responses for delivery/readback are simulated. Native macOS, live GitHub delivery and Homebrew installation have not been qualified by this suite. No existing wire format changes. No production release promotion.
