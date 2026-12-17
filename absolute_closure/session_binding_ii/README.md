# ITR Automatic Session Binding II — partial, held at trusted origin

Base c4b8f25fe9903ef4f2815c9cb63e78f3d7c1a6f9. Additive only; no runtime or startup changes, no main merge, no new installations, no historical execution replay. G07/G09/G10 unchanged.

## Phase I independently verified

Authenticated GitHub connector fetched receipt and part for each owner-Mac run. Reconstructed identical 73-byte payloads: SHA256 e2e5a713a34adc3e53f2c9d9f7a1618e166e887b5db08598c065b1b77b6525a0. Independently recomputed issue-bound transfer IDs, checked owner identity 82317308, part linkage and length. Registry tree 7cb9fff955bd5c4a4d08c638bf17f25cab15dac8: three revoked records, revision 3, with matching issue provenance.

| Issue | Receipt | Part | Revoked registry blob |
|---|---|---|---|
| 5 | 7796798450 | 7796798014 | 13b4209a6beee56730aa21578743ed1cbcdb60ae |
| 6 | 7796798438 | 7796798012 | beb4934e4fb45296ba00869466b63d85f2873dca |
| 7 | 7796798414 | 7796797977 | 23788e589dc3bfb6ec78658e0abdc78ffeffa246 |

## Live origin negative evidence

Existing Chrome browser integration listed three saved ChatGPT conversations. A fresh automatically generated visible response marker was emitted in this conversation, with no user code entry. Access to each of the three conversation pages was denied by browser security policy. No marker visibility or originating conversation identity was established. Selected tab presence is not origin proof. No access restriction was bypassed; no live claims issued, no actual conversation binding qualified.

## Implementation

- audit.py: independently reconstructs the pinned owner receipts and verifies three revocations using authenticated GH read-only calls; rejects route, owner, part, payload and registry blob mismatch.
- origin_gate.py: separate provider proof verifier, not wired into the existing itr adapter. Requires a public key from a separately trusted origin provider, pinned out of band. Fresh 256-bit one-shot challenge, exact expected conversation/session/issue/action/audience, 30-second deadline, signature verification, current registry check and original atomic pairing. A provider must independently establish the **originating** conversation from trusted event metadata before signing; signing an echo of the expected target is not origin attestation. No live provider or key is shipped. Fixture signer is not a valid live identity authority. Expiry is checked before dispatch; in-flight GitHub mutations cannot be recalled.
- qualify.py: eleven synthetic proof controls, including three concurrent target claims, wrong origin/session/issue, unknown/unconfigured signer, forgery, replay, concurrent duplicate claim, registry replacement, expiry and clock rollback.
- owner.py: verifies source blobs, runs synthetic controls if existing OpenSSL is available, does authenticated read-only receipt and revocation audit, checks unconfigured gate denial. No bridge writes, no installation, no changes to shell setup.

**Current verdict:** exact itr on + ITR RADIO across three actual conversations is HELD, 0/3. Phase I remains the prior verified transport candidate; its existing pair API is not retroactively hardened by this experimental verifier. Do not enable or claim an exact-pairing runtime from Phase II until a supported, trusted origin provider is available and three real conversations pass. No tab-order or unique-pending fallback.
