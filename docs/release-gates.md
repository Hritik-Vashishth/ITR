# Universal ITR candidate release gates

Run python3 -m unittest -v on macOS arm64 and Linux using the same pinned revision. The installer test uses an isolated HOME. Preserve exact output and exit status. Tests use synthetic data and mock remote operations unless explicitly marked live.

## Live interruption
Use a new synthetic report and a new private local journal. On an authorized private test issue, instrument v2.post to call the real post and then raise an exception after its successful readback, before saving the checkpoint. Record the accepted comment ID. Resume with the original journal and --resume. Require exactly one matching part, reuse its ID, finish the transfer, and compare the fetched bytes. Repeat for a lost receipt response only if the first case passes. Never simulate failure by altering existing evidence.

## Cross-host contention
Use a designated private repository with Actions disabled and verified permissions. This test creates persistent itr-claims branches; do not run on a shared production repo without explicit approval. Use two independent journals and identical synthetic bytes, both clients opting into remote claims. Start both concurrently; require exactly one owner ref, no comment from the losing client, successful owner reconstruction, and no ref force updates. Simulate ambiguous response and journal loss separately. No automatic takeover. Two local processes with separate journals test contention but do not establish two-host qualification.

## Release
Existing v0.2 evidence stays intact. New tests and live checks must pass before labeling v0.3 qualified. Document actual platform coverage, credential screening limitations, shared-key trust model and service/storage constraints. Do not merge main or enable Actions. Product adapters must be exercised independently before claiming deployment. No paid services required.

The executable native qualification helpers are scripts/verify_receipts.py (independent decoder, supplied trusted receipt digests) and scripts/qualify_live.py (real private issue writes with explicit --approved-live, synthetic data only). The latter injects an exception after confirmed remote readback, for both a payload part and the receipt. It tests reuse of accepted IDs and exact reconstructed bytes. It is not a power-loss test, and does not modify or delete historical comments. Preserve the new test journals.
