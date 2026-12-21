# ITR owner console 1 (TEP/3 follow-on)

Additive adapter over the exact existing owner-relay-2 archive. No replacement
of transport, journals, consent lease, credential screening, request format,
or pinned private bridge. The archive SHA-256 is intentionally pinned. An
archive upgrade is held until explicitly reviewed. No AI app is required.

After one-time owner installation with the verified source and launcher,
a new zsh terminal exposes `itr on`. This enters an explicitly scoped
interactive command console, supervising the foreground relay. Every
command entered into that console is designated for capture through the
existing screened bounded-output API. It does not read terminal history,
capture commands in other shells, capture stdin, or accept remote commands.
Commands run separately in noninteractive zsh; cd persists in the console,
and :begin/:end supports multiline commands. Do not enter secrets or
customer-data commands. Credential screening is heuristic, not DLP.
Only the most recent designated capture's bounded tail is offered by the
existing snapshot protocol. For normal interactive tools use another shell.

`ITR RADIO` is a client-side convention. Any authorized API/CLI client
can send the existing exact snapshot request independently of AI.
`itr off` or exit in the console requests shutdown and verifies worker exit.
The existing 15-minute consent lease is unchanged; re-enable explicitly
when expired. Existing active listeners must be stopped before start.
An offline local status is not a claim of network connectivity.

Installation appends an exact managed function at the end of .zshrc after
backing it up in ~/.itr/owner-console-1, preserving prior content and
using atomic replacement; symlinked startup files, different managed
hooks, and incompatible archive pins are held. To roll back, exit the
console and restore the backup in a fresh Terminal. This adapter is
an owner-bound overlay; no main merge or generic distribution claim.

Qualification: original 55 tests and 7 new console tests pass on the
workspace Linux Python runtime. Mac live transport independently passed
request 7920937632 and receipt 7920942679 (NO_CAPTURE). New console
installation, nonempty capture receipt and live OFF still require owner
Mac qualification. No NEXUS/ATS access.
