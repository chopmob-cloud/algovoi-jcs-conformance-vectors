# Attestation: jcs_edge_v2 addition (NFC/NFD café pair)

**Date:** 2026-12-12
**Set:** `jcs_edge_v2` (11 vectors, 3 pair invariants). The ten `jcs_edge_v1`
vectors, byte-identical and not re-embedded, plus the new
`jcs-edge-011-accented-nfd-literal`: `{"s":"café"}` in NFD decomposed form
(`63 61 66 65 cc 81`), 14 bytes, `sha256:
01e83133e8239890d58d0e1ec43f3c9312ea253fde7e8affb937003cdd450943`. The third
pair invariant, `nfc_and_nfd_differ`, ships with it. Published as a new
self-contained versioned set rather than an in-place v1 edit, so the v1
digests already anchored downstream (upstream manifest, Concordia retention
mirror, the A2A#2219 appendix PROVENANCE.json) stay valid.

**Result at publication:** Python `rfc8785` 0.1.4 (Trail of Bits) and the
inline pure-stdlib PHP JCS both reproduce **11/11 vectors + 3/3 pair
invariants byte-for-byte**; the repo gate passes **46/46** anchor-set digests.

| Run | Implementation | Result | Environment |
|---|---|---|---|
| pre-publication (thread) | chopmob-cloud preimage run | 011 reproduced: 13/14 bytes, `298ebe9d…` / `01e83133…` | local |
| pre-publication (thread) | kuangmi-bit: a2a-go `main@1f826801` + `rfc8785` 0.1.4 | pair reproduced, three edit arms measured | local |
| pre-publication (thread) | humuhumu33 | pair table produced, values independently confirmed | local |
| publication | Python `rfc8785` 0.1.4 (Trail of Bits) | 11/11 + 3/3 byte-for-byte | Python 3.12, local |
| publication | inline pure-stdlib PHP JCS (AlgoVoi-authored) | 11/11 byte-for-byte | PHP 8.4.20 (cli), local |
| publication | `tools/check_manifest_integrity.py` gate | PASS: 46 sets, 385 vectors, 46/46 digests | local |

Pre-publication runs are those cited in the a2aproject/A2A#1140 thread, where
the pair was proposed and its values confirmed before any bytes were published.

## Mutation checks (all four directions caught)

The gate was mutated in four directions; each was caught, and the restored
bytes pass again:

1. byte flip inside `vectors/jcs_edge_v2/jcs_edge_v2.json` → digest drift, exit 1
2. manifest version `0.39.0` → `0.38.0` → version drift, exit 1
3. `total_anchor_sets` 46 → 47 → anchor-set count mismatch, exit 1
4. v2 primary file removed → `primary_file missing on disk`, exit 1
5. restore → PASS, exit 0

## Independent review

Claude Code (`claude -p --model sonnet --effort medium`) returned
`verdict: clean, findings: []` on the whole-file packet (v2 JSON, generator,
both runners, README, v1 JSON, manifest, package.json, thread capture). The
reviewer was calibrated first with a planted mutant: a README copy claiming
"12 vectors" against 11 present was **blocked** with the correct finding, so
the clean verdict is earned, not default. The Mistral lane was skipped by
founder directive on 2026-12-12 ("skip mistral if claude is clean").

## Method

Each implementation recomputes `base64(JCS(preimage))` and
`sha256(JCS(preimage))` per vector and compares byte-for-byte against
`expected_jcs_bytes_b64` and `expected_sha256`. The expected values were
produced by the Python reference (`rfc8785`) and independently confirmed by
the runs cited in the thread before publication; the publication-time runs
re-produce them from the preimages alone.