# jcs_edge_v2

Continuation of the original jcs-edge development. `jcs_edge_v2` is
`jcs_edge_v1` plus one vector: the ten v1 vectors, **byte-identical** (the
generator imports them from the published v1 file rather than re-embedding
copies, so they cannot drift from the pinned set), plus
`jcs-edge-011-accented-nfd-literal` and the pair invariant
`nfc_and_nfd_differ`.

The addition was proposed by @humuhumu33 (Ilya) in
[a2aproject/A2A#1140](https://github.com/a2aproject/A2A/issues/1140) and
converged there: @kuangmi-bit measured three edit arms against this repo's own
gate and showed that an in-place addition to `jcs_edge_v1` would re-pin three
independent artifacts, so the pair lands as a self-contained corpus version
event instead. @chopmob-cloud ran both preimage shapes independently and
confirmed the byte counts and SHA-256 values before publication.

## What it pins

The same four RFC 8785 (JCS) edge classes as `jcs_edge_v1` — UTF-8 generation
(section 3.2.4), property ordering by UTF-16 code units (3.2.3), number form
(3.2.2.3), and the mandatory short escapes (3.2.2.2) — plus, in v2, the
no-normalisation property of section 3.2.4 made testable in **both
directions**:

- Vector `010` (inherited from v1): the precomposed spelling of "café"
  (U+00E9) serialises as literal UTF-8, `c3 a9`.
- Vector `011` (new): the decomposed spelling — base `e` plus combining acute
  accent U+0301 — serialises as literal UTF-8, `65 cc 81`.
- Pair invariant `nfc_and_nfd_differ` (`different_sha256` between 010 and
  011): JCS applies no Unicode normalisation, so the two encodings of the same
  word are different byte sequences and must hash differently. A serialiser
  that normalises, or a checker that conflates the forms, collapses the pair.

An application that needs one hash for every spelling of a text normalises to
NFC when it builds the payload, **before** canonicalisation; that stays out of
the spec and keeps the conformance vectors clean.

## Contents

11 vectors, 3 pair invariants. Each vector carries `preimage`,
`expected_jcs_bytes_b64` (base64 of the canonical UTF-8 bytes) and
`expected_sha256`, so an implementation checks itself against the bytes rather
than trusting a description. The file is pure ASCII: preimage strings use
`\u` escapes, and the canonical bytes appear only as base64, so no code page
can mangle the fixtures.

Pair invariants: `1.0 == 1` (equal SHA-256); the U+1F600 key precedes the
U+FFFF key in the canonical bytes (UTF-16, not code-point, ordering); and
`nfc_and_nfd_differ` (different SHA-256, new in v2).

## Provenance of vector 011

Expected values were produced by the reference implementation (Python
`rfc8785` 0.1.4, Trail of Bits) and independently reproduced **before
publication** by three runs cited in the thread: @chopmob-cloud's preimage
run, @kuangmi-bit's `a2a-go` (`main` @ `1f826801`, `a2acrypto.jcsMarshal`) and
`rfc8785` runs, and @humuhumu33's. The publication-time runs (reference
implementation, the corpus's own PHP serialiser, and the repo gate with both
mutation directions) are recorded in
[`_attestations/2026-12-12-jcs-edge-v2-addition.md`](../../_attestations/2026-12-12-jcs-edge-v2-addition.md).

| Preimage | JCS bytes | Length | SHA-256 |
|---|---|---|---|
| `{"s":"café"}` (010, NFC) | `7b2273223a22636166c3a9227d` | 13 | `298ebe9dfd0022919780451da01d6ff22cd701ae9f614b77522b751906ac2784` |
| `{"s":"cafe\u0301"}` (011, NFD) | `7b2273223a2263616665cc81227d` | 14 | `01e83133e8239890d58d0e1ec43f3c9312ea253fde7e8affb937003cdd450943` |

Recompute with the standard library only:

```python
import hashlib
for b in ('{"s":"caf\u00e9"}'.encode(), '{"s":"cafe\u0301"}'.encode()):
    print(len(b), hashlib.sha256(b).hexdigest())
```

## Run it

    pip install rfc8785 ; python runner_python.py
    php runner_php.php

`generate.py` reproduces `jcs_edge_v2.json` from the reference implementation,
importing the ten v1 vectors from the published v1 file; its asserts fail
before writing if the NFC/NFD hashes collide or the inherited vectors are not
the pinned ten.

## Licence

Apache-2.0 (see [LICENSE](./LICENSE)). Copyright 2026 AlgoVoi (chopmob@gmail.com).
Preserve the repository NOTICE attribution in any distribution.