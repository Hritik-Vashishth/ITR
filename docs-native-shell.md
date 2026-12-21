# Native owner zsh overlay

Preserves the verified owner-relay-2 transport and owner-console-1 fallback.
After one-time source-pinned install, `itr on` starts a background supervisor
owned by the current zsh PID, restores native interactive prompt immediately
after readiness, and adds green {ITR:ON} only on confirmed CONNECTED status.
Prompt refresh checks local status at each prompt (not continuously while idle).
Offline/readiness failure does not show green. A different active listener
is not taken over. `itr off` revokes the scope, stops the service, retains
evidence, and removes the indicator. Normal shell exit cleans up; supervisor
also monitors parent identity and the existing 15-minute lease remains bounded.

Unrelated native output is deliberately not intercepted. To relay an output,
use `itr run -- COMMAND ARGUMENTS` (or `itr capture -- ...`), then request
a snapshot via the existing protocol. `itr on --console` retains the previous
explicit capture console for a succession of designated shell commands.
Normal commands, interactive apps, shell history, and keystrokes are not
captured. No AI runtime or provider API is invoked. The source-pinned overlay
backs up the existing zsh startup file and refuses a displaced/different hook.

Qualification: 62 preceding tests plus 2 native-overlay tests; the new PTY
test exercises a real zsh process with a simulated transport, readiness,
green prompt, normal uncaptured command, explicit capture, OFF and shell exit.
Mac live qualification is pending; earlier nonempty Mac transport receipt
7921283328 remains intact. No NEXUS/ATS mutation.
