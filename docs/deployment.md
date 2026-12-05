# Deployment

ITR remains independent of products. Install from a reviewed pinned checkout using sh install.sh. The public CLI takes explicit source and destination; no product dependency or automatic delivery is necessary.

For an application that produces reports, invoke:
```sh
itr relay --source file:report.txt --destination 'github:OWNER/PRIVATE_REPO#1' --reviewed
```

Or use a local destination without network authorization. Applications should retain original reports and exit codes, configure private destinations explicitly, obtain human review, preserve receipts and never execute retrieved text. To bind approval to a specific byte sequence use --expected-sha256. Use --resume only for an inspected uncertain delivery.

The Mac-qualified baseline is dd8a3982491e11ae2b0a5718ad41370d322c8964. Product wrappers may pin this revision rather than an evolving branch. A separate integration branch is not production deployment; perform local synthetic smoke tests before installing in an active workflow.

## Qualification sequence

1. Run the full native suite on macOS and Linux, same exact commit; no hosted runner required.
2. On an explicitly designated private test repository with Actions disabled, run scripts/qualify_claim.py --repo OWNER/TEST_REPO --issue ISSUE --approved-dedicated-repo. This creates persistent reservation refs. The harness proves live independent-journal contention on one machine, not distinct host qualification.
3. For physical cross-host qualification, use the same synthetic report bytes on two authorized hosts, distinct private journals, and the same private destination. Both use recover --remote-claim --reviewed. Start both concurrently. Verify one owner, no loser comments, complete receipt chain and exact payload. Preserve both logs, journals and ref. Do not delete or force-update the claim.
4. Record source revision, platform and actual results. If a Linux machine or dedicated repository is unavailable, leave that gate open rather than substitute simulation.

## Security boundaries

The journal and snapshot are local private files, not encrypted at rest by ITR. Use a trusted account and OS storage protections. HMAC authenticates receipt metadata using a pre-shared secret; independent content reconstruction still matters. Screening is heuristic. GitHub refs are persistent reservations rather than transferable distributed leases; all participants must opt in. A malicious repository administrator can change refs or comments. No unattended takeover or automatic retransmission of ambiguous absent writes.
