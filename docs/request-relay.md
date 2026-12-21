# Request Relay (v0.4 development candidate)

The opt-in macOS LaunchAgent responds to one exact request posted by the locally authenticated GitHub account on an explicitly configured private issue. It uses ITR/2 verified transport and private local recovery journals. It does not access the clipboard, global terminal history, arbitrary files or remote commands. The capture is a UTF-8-rendered bounded tail of a command explicitly started locally with `itr watch capture -- COMMAND ARGS`. The last capture remains available after completion. Input is disabled for the child; use only noninteractive, sanitized research commands.

## Setup

From a pinned source checkout, run `python3 -m unittest -v`. Then `python3 itr.py watch install --repo OWNER/PRIVATE_REPO --issue NUMBER --consent`. The consent permits automatic release of that designated capture, not other data. GitHub CLI must already be authenticated. The service polls every ten seconds when running, verifies the private destination, requires the exact GitHub account ID and login, rejects edits, expired requests and previously claimed IDs. Post precisely:

```text
ITR/REQUEST 1
snapshot
```

The verified receipt contains a request-specific snapshot header. Unconfirmed delivery is never automatically retried. The latest fresh request supersedes older requests in the same poll. To stop and remove the LaunchAgent, run `python3 itr.py watch uninstall`. `watch status` shows the local configuration and durable delivery cursor. Captured data and recovery evidence remain local until removed separately.

This service requires the Mac to be awake, network access and authenticated GitHub CLI. It cannot retroactively recover pre-install terminal output. It will not start new remote jobs. The bounded tail and heuristic secret screening are not comprehensive DLP; do not capture commands handling private customer data or secrets. No remote command fields, arbitrary file paths or public destinations are accepted. macOS live installation and end-to-end delivery require owner qualification; this branch is not a qualified Homebrew release.

## Owner Mac continuity repair (TEP/3)

The owner build uses the existing Mac Python 3.15.3 and GitHub CLI. Build a new version directory with `python3 scripts/build_owner_relay.py ~/.itr/request-relay --repo OWNER/PRIVATE_REPO --issue NUMBER --account LOGIN --account-id ID` and bind the existing zsh function to its absolute `run` path. The launcher verifies the archive SHA-256 and exact Python version on every invocation. `itr on` uses the versioned LaunchAgent in the owner's GUI domain. If bootstrap fails, the owner can explicitly choose `itr on --session` from Terminal. That command runs in the foreground and ends when the Terminal session closes. Use a second Terminal for `itr status`, `itr capture -- COMMAND ARGS`, and `itr off`. The LaunchAgent is independent of Terminal and restarts failed workers within the same 15-minute consent lease. An explicit ON starts a new lease after expiry. This repair retains the earlier scoped capture and refuses requests from the ON second or earlier.

`LOCAL READY` means the worker owns the scope and can write private state. Transport can be checking, offline, or held for identity or delivery. `CONNECTED` means native authenticated polling of the private bridge succeeded. A verified receipt is separate evidence of a specific transfer. Offline polls back off to at most 20 seconds between attempts. On reconnect, the listener considers fresh, authorized exact requests posted after ON. The latest request supersedes older requests as before. The per-scope outbox durably stages the selected screened snapshot and digest before advancing the request cursor. Retried delivery uses the existing recovery journal, which refuses to resend ambiguous POSTs. Expired or revoked work stays on disk for inspection. OFF revokes consent, waits for the owned listener, and retains capture, outbox, cursor, and receipt evidence.

Any ordinary authenticated GitHub client using the pinned account can submit the exact request above on the private issue pinned into the owner build. Use `itr verify RECEIPT_ID --request REQUEST_ID` to verify the receipt author, issue, ITR/2 byte chain, digest, and request correlation. ITR RADIO is a client convention using the same wire protocol.

To roll back the dispatch, stop the versioned service with `itr off` and restore the prior zsh function path. The earlier runtime, LaunchAgent definition, scopes and recovery data remain available. Keep the shared cursor during rollback to preserve replay protection.
