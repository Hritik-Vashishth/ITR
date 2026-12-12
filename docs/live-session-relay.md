# ITR live session retrieval — v0.5 research candidate

One installed utility, one persistent route registry, independent designated capture sessions. After session enrollment, opt in to live requests with `itr live enable --consent`. The authenticated GitHub account's numeric ID and login are pinned locally. New route enrollment extends this scope only with explicit local consent. The local service polls authorized private issue destinations every 60 seconds when available, with five-minute read-failure backoff. GitHub rate limits, Mac sleep, queued transfers and network conditions can delay responses.

Exact request comments (two lines, no other fields):

    ITR/REQUEST 2
    list

or:

    ITR/REQUEST 2
    snapshot SESSION_ID

SESSION_ID is the exact 32-character lowercase hex session identifier from the project-scoped list. Only fresh unedited requests from the pinned account, on the matching private issue, are accepted. Requests expire after ten minutes. Each response is persisted before queueing and uses existing exact-byte ITR verification. A repeated request never takes another snapshot. Only designated ITR captures are visible; a snapshot includes the bounded UTF-8 tail of the observed prefix, its digest, observed byte count, recorded capture status and timestamp. It is not a full live byte stream, physical process-liveness proof, or access to arbitrary files or terminal history. Prefixes exceeding the local size limit or matching heuristic secret rules are blocked. Never designate sensitive customer or credential output.

`itr live disable` stops accepting new live requests; existing queued evidence is not revoked. `itr session stop` persistently pauses the session worker, even if its plist loads again. `itr session resume` resumes it. These controls do not stop legacy separate listeners; migrate them deliberately after qualification. No automatic modification of shell startup files. Stable Homebrew executable paths are used for newly enrolled agents; actual upgrade and login-session behavior still require Mac verification.

## Scope of executed qualification

Linux: 18 new live-request tests and 14 inherited session tests passed (32 total), including actual live subprocess output, three concurrent Git project subprocesses, authorization rejection, cross-project isolation, immutable request replies, backoff and pause. Initial fixed startup timeout was replaced by an explicit release-marker fixture. GitHub responses in tests are simulated. Source candidate is not a native macOS, Homebrew-installation, remote-actor or production qualification. No old protocol changes.
