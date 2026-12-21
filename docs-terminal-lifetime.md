# Terminal-lifetime ITR consent

Native owner mode is explicitly ON until `itr off` or the owning Terminal
shell terminates. It is not refreshed by an AI agent, and has no fixed
15-minute expiry. The owner is bound to PID and process start identity;
the supervisor monitors parent identity and the runtime checks owner
liveness independently before transport. OFF revokes the active scope.
A disconnected network is not considered connected, and the existing
bounded backoff handles reconnection. Individual snapshot request expiry,
pinned account/repository, replay/edit rejection, durable claim, screened
capture, integrity verification, and ambiguous POST rules are unchanged.
LaunchAgent mode retains its existing 900-second lease and qualification
boundary. Ordinary native shell commands remain private unless designated
with `itr run -- ...`.

Migration: explicit owner `itr off`, then build the versioned owner-relay-3
archive from pinned source using scripts/install_session_owner.py. The
installer leaves owner-relay-2, captures, journals and prior shell backups
in place, pins the new local archive, and appends the reviewed native overlay
at end of .zshrc. It does not overwrite an existing owner-relay-3 release.
Rollback: OFF then restore the printed startup backup. No main merge.

Qualification: 68 workspace tests passed, including simulated 24-hour
session retention, owner loss and OFF, legacy launch expiry, and a native
zsh PTY fixture. Actual Mac install, long-duration live transport, and
owner-shell termination require owner verification. No NEXUS/ATS changes.
