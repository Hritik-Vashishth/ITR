# ITR v0.2 qualification

Candidate 3f8a85bc7afbb582aa6bf57c8e4dbd924300d1a6: owner Mac execution 14/14 tests in 0.047 seconds. Live journaled delivery repeated with identical receipt and byte-exact reconstruction.

The owner Mac demonstrated byte-exact synthetic and journaled roundtrips. Assistant retrieval of receipt metadata and encoded parts is not by itself independent cryptographic verification. Earlier assistant claims of independently executed decoding are withdrawn unless backed by an executed verifier.

| Evidence | Bytes | Parts | SHA-256 |
| --- | ---: | ---: | --- |
| Synthetic multipart | 93021 | 4 | e7f0d95016a09278602ec3bb766f05fc3c4b4552badb52e6ec105dc516948c03 |
| Regression capture | 1229 | 1 | cad95c57e632909d4dc826d9fbcaeb2360c111e343be94f5892916ca0f219d9e |
| Journaled delivery | 57601 | 3 | d9f367f3e7f1a68785b4e306f5ca0f565086203205a0cb7991f1a9efe9772b56 |

Private destination URLs are intentionally excluded from public documentation. These are historical observations, not results for subsequent revisions.

Candidate 51cf40f383d87afdaa8ee3dc89bcaad14112ae11: owner Mac receipt reports 17/17 tests in 0.079 seconds, exit status zero. Expanded recovery tests passed including local process locking. Pending: independent receipt reconstruction, live accepted-but-uncheckpointed interruption recovery, product adapter deployment, Linux recovery qualification and release review. Local journal locking is not distributed locking. An ambiguous absent remote post must stop rather than risk duplication. No guarantee of exactly-once delivery across journals or hosts.


## Universal v0.3 native qualification

Pinned candidate dd8a3982491e11ae2b0a5718ad41370d322c8964: owner Mac report records 36/36 regression tests passing in 1.191 seconds, exit status 0. Independent standard-library verifier executed on the Mac passed all four historical receipts (154721 bytes, nine parts), resolving the prior independent-verification evidence gap.

Two live synthetic experiments passed: real accepted payload part followed by injected exception before checkpoint, and real accepted final receipt followed by injected exception before checkpoint. Both reused accepted comment IDs, reconstructed exact bytes, and reused completed receipts. Digests respectively b4c6981556424c68d37cdac9618acf1245148b33929650c32402108803c5deb5 and 51d7a6709536e2b2ae833c7ed4dd9c7bd52e92d87cfe491f61fca6cdf7ddddef.

The 65 MiB test qualifies a local streaming snapshot, not remote throughput. Cross-host reservation tests used mocks. Live independent-host coordination, Linux execution, power-loss durability and product adapter deployment remain unqualified. The qualification report was retrieved by the assistant; native results are owner-executed, not assistant-executed. No source changes are made by this evidence update.


## Portable Universal native qualification

Pinned candidate 6f5f2bec0b2045abd02b12ba63f431129018c735: owner Mac report records 46/46 tests passing in 1.293 seconds, exit status 0, no skips reported. The suite includes portable archive execution, exact stdout bytes, latest capture source, mocked verified GitHub source and rejection of failed reconstruction, trusted adapter registration, local platform locking and private directory ownership checks. The earlier 36-test native baseline, four independently verified historical receipts and two live recovery experiments remain preserved.

The 6,130-byte qualification receipt reports SHA-256 0b5fa4cdc4c6fd572a6e17017530cc52bf2d9222576cc9d9bde564b162d606b8. The assistant retrieved its metadata and readable preview; this is owner-reported native execution, not an independently decoded receipt by the assistant. No new live remote recovery or cross-host result is inferred. Linux and Windows native execution, live independent-host coordination, and deployment in individual products remain pending. No source changes are made by this evidence update.


## Linux native qualification

Candidate 6f5f2bec0b2045abd02b12ba63f431129018c735: 46/46 tests passed in 6.700 seconds, no skips, Linux x86_64, Python 3.13.5, executed in the assistant's Linux sandbox as unprivileged uid 65534. All 25 source archive file Git blob hashes matched the GitHub tree at the pinned revision. Source ZIP SHA-256: 2e3a7d3e9f69193ab50ea68a0894e8eb4b7d172b4a083b56ded8002e6b7a2fc6.

Portable archive built and exercised with real local file and stdout destinations; both byte comparisons passed. Archive SHA-256: 349358269e8d33751fd207ccb7cf94cbdbfa03d0d0bb01057f9b8ce8354e7fce. Qualification log SHA-256: 0ffa9a7076f8f3b1c5521ac08fb228c5f9b6e11a0cd4222474b3ff16d3f45723.

No source changes, external package installation, hosted CI or live GitHub writes were needed for Linux execution. Remote test fixtures remain mocked. macOS and Linux regression qualification are now complete for this pinned revision. Windows native qualification, real cross-host coordination and individual product deployment remain separate gates.
