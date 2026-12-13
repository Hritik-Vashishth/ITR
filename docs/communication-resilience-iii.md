# Operation III — Communication Resilience (Option E)

Research only. No production imports, main merge, Homebrew, ERIP, LAN, Actions, paid infrastructure, dependencies, sudo, secret exposure or historical execution replay.

## Immutable inherited custody
- Operation I commit: 0514968494d9ec316546945e71701ada431823ac.
- Operation I owner receipt: https://github.com/Hritik-Vashishth/JDX/issues/1#issuecomment-7672287546 ; SHA256 94aba229c2e68d24c6b2fdce95b4772caf3ae1ba18ea8ea071b75bc9a40538fd. Previously reported 245/245; not replayed here.
- Operation II commit: 46c0b566cf03776ccfe495f1af506e3c7ee56b1c; original test unchanged.
- Operation II owner terminal supplied by owner: 6 tests, 1 failure, EXIT_STATUS=1, 0.233 s. Actual (3,3,2051), asserted (3,3,2052). Static census: 2048 + 1 actor transition + 1 route transition + 1 denial = 2051. This explains the mismatch; it does not change qualification.
- Operation II delivery output: No JDX test log found. No independently reconstructed Operation II receipt available in this operation.
- Owner-reported codec bytes raw 217045, zlib 225749, zlib-dict 212437; p95 ns 2791, 33834, 69000; 3072 observations; fixed synthetic dictionary, not trained.
- Scheduling: 2048 operations, 2098176 synthetic byte cost. Batch: 2048 rows, 16 transactions, 1762562.5 ns median, rollback true. Preserve as owner-supplied observations only.
- Operation II remains FAILED / RECEIPT_UNVERIFIED. No retroactive correction or promotion.

## Fresh experiments
Standalone test_resilience_lab.py, blob 724275338b5d46175a098e39b071985fd84775a5.
Linux execution of byte-identical source: 7/7 in 1.329 s.
- Session: 517 authorization events, 516 reads, 3 opens and closes. Additional bounded retry and revoked authorization tests.
- Codec: 768 fresh synthetic samples, 753763 raw-frame bytes versus 217832 adaptive-frame bytes, 348 compressed, adaptive roundtrip p95 40832 ns. Five frame mutation cases. Workload is deliberately repetitive versus random, not a representative internet corpus; no same-cohort raw timing baseline or WAN latency comparison. Selection requires attempted compression on eligible inputs. No Zstandard or dictionary admission.
- Durable local simulated remote: child exit 73 after actual first remote commit, before local ack; 129 unique identities, zero duplicate rows, zero pending after reopen. Independent identity calculation and mismatched-route acknowledgment rejection. This is SQLite on one machine; receipt is not independently authenticated and identical same-route events intentionally coalesce.
- Checkpoints: 257 valid, 771 rejected route/sequence/tag mutations; external trusted monotonic anchor required. Synthetic key only.
- No fresh dynamic scheduling, WAN transport, authenticated remote acknowledgment, power-loss or concurrency qualification. Prior mechanisms remain unchanged and unpromoted.
- Owner-Mac qualification and private receipt reconstruction pending. Use pinned repository itr.py with explicit source, destination, journal and expected SHA256; do not depend on installed itr wrapper.
