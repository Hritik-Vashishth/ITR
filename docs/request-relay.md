# Request Relay (v0.4 release candidate)

The opt-in macOS LaunchAgent responds to one exact request posted by the locally authenticated GitHub account on an explicitly configured private issue. It uses ITR/2 verified transport and private local recovery journals. It does not access the clipboard, global terminal history, arbitrary files or remote commands. The capture is a UTF-8-rendered bounded tail of a command explicitly started locally with `itr watch capture -- COMMAND ARGS`. The last capture remains available after completion. Input is disabled for the child; use only noninteractive, sanitized research commands.

## Setup

From a pinned source checkout, run `python3 -m unittest -v`. Then `python3 itr.py watch install --repo OWNER/PRIVATE_REPO --issue NUMBER --consent`. The consent permits automatic release of that designated capture, not other data. GitHub CLI must already be authenticated. The service polls every ten seconds when running, verifies the private destination, requires the exact GitHub account ID and login, rejects edits, expired requests and previously claimed IDs. Post precisely:

```text
ITR/REQUEST 1
snapshot
```

The verified receipt contains a request-specific snapshot header. Unconfirmed delivery is never automatically retried. The latest fresh request supersedes older requests in the same poll. To stop and remove the LaunchAgent, run `python3 itr.py watch uninstall`. `watch status` shows the local configuration and durable delivery cursor. Captured data and recovery evidence remain local until removed separately.

This service requires the Mac to be awake, network access and authenticated GitHub CLI. It cannot retroactively recover pre-install terminal output. It will not start new remote jobs. The bounded tail and heuristic secret screening are not comprehensive DLP; do not capture commands handling private customer data or secrets. No remote command fields, arbitrary file paths or public destinations are accepted. Two live source-installed Mac request-response cycles have been observed and independently digest-checked. The Homebrew-installed LaunchAgent, reboot and upgrade lifecycle are not yet qualified. See [release qualification](release-v0.4.0-rc1.md).
