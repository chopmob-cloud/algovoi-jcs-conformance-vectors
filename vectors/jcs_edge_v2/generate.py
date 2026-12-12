#!/usr/bin/env python3
# Copyright 2026 AlgoVoi (chopmob@gmail.com). Apache-2.0. See LICENSE at the repo root.
"""
jcs_edge_v2 generator.

jcs_edge_v2 is jcs_edge_v1 plus one vector. The ten v1 vectors are inherited
BYTE-IDENTICAL: this generator imports them from the published v1 file rather
than re-embedding copies, so they cannot drift from the pinned set.

The addition (agreed in a2aproject/A2A#1140, 2026-12-12):

  4. Unicode normalisation forms (RFC 8785 section 3.2.4): JCS applies NO
     Unicode normalisation. Vector 010 pins the precomposed (NFC) form of an
     accented character as literal UTF-8; vector 011 pins the decomposed (NFD)
     twin -- base 'e' plus combining acute accent U+0301 -- as literal UTF-8
     (65 cc 81). The two encodings of the same word are different byte
     sequences and must hash differently; a serialiser that normalises, or a
     checker that conflates the forms, collapses the pair.

The expected values for the new vector come from the reference implementation
(Python rfc8785, Trail of Bits) and were independently reproduced by three
parties before publication (see _attestations/2026-12-12-jcs-edge-v2-addition.md).

Source is pure ASCII: every special character is written as a Python escape so no
code page can mangle it. The vector file stores preimage strings as ASCII escapes
too; the canonical bytes appear only as base64.
"""
from __future__ import annotations
import base64, hashlib, json
from pathlib import Path
import rfc8785

HERE = Path(__file__).parent
OUT = HERE / "jcs_edge_v2.json"
V1_FILE = HERE.parent / "jcs_edge_v1" / "jcs_edge_v1.json"

EACUTE = chr(0xE9)            # precomposed e-acute (NFC), c3 a9 in UTF-8
COMBINING_ACUTE = chr(0x0301) # combining acute accent (NFD form), cc 81 in UTF-8


def enc(obj):
    b = rfc8785.dumps(obj)
    return b, base64.b64encode(b).decode("ascii"), hashlib.sha256(b).hexdigest()


# --- inherit the ten v1 vectors byte-identically ---------------------------
v1 = json.loads(V1_FILE.read_text(encoding="utf-8"))
assert v1["name"] == "jcs_edge_v1", "unexpected v1 file"
vectors = v1["vectors"]
assert len(vectors) == 10, f"expected 10 v1 vectors, got {len(vectors)}"
pair_invariants = v1["pair_invariants"]
assert len(pair_invariants) == 2, f"expected 2 v1 pair invariants, got {len(pair_invariants)}"

# --- the v2 addition --------------------------------------------------------
b, b64, sha = enc({"s": "caf" + EACUTE})
assert b == b'{"s":"caf\xc3\xa9"}', "NFC bytes not literal UTF-8 c3 a9"
nfd_b, nfd_b64, nfd_sha = enc({"s": "cafe" + COMBINING_ACUTE})

vectors.append({
    "vector_id": "jcs-edge-011-accented-nfd-literal",
    "description": "The decomposed (NFD) twin of vector 010: base 'e' plus combining acute accent U+0301 serialises as literal UTF-8 (65 cc 81). JCS applies no Unicode normalisation, so this is a different byte sequence from the precomposed form and must hash differently.",
    "rfc8785_section": "3.2.4",
    "expectation": "literal-utf8-nfd-accented",
    "preimage": {"s": "cafe" + COMBINING_ACUTE},
    "expected_jcs_bytes_b64": nfd_b64,
    "expected_sha256": nfd_sha,
    # Aliases so the corpus's existing generic base-language runners validate
    # this set unchanged; identical to preimage / expected_sha256 above.
    "receipt": {"s": "cafe" + COMBINING_ACUTE},
    "expected_content_hash": nfd_sha,
})

pair_invariants.append({
    "name": "nfc_and_nfd_differ",
    "a": "jcs-edge-010-accented-nfc-literal",
    "b": "jcs-edge-011-accented-nfd-literal",
    "relation": "different_sha256",
    "why": "The NFC (c3 a9) and NFD (65 cc 81) encodings of the same word are different byte sequences. A serialiser that Unicode-normalises, or a checker that conflates the two forms, collapses this pair into one hash. JCS emits the code points it is given as literal UTF-8, so the two vectors must hash differently.",
})

# --- invariants that must hold before the file is written -------------------
by_id = {v["vector_id"]: v for v in vectors}
nfc = by_id["jcs-edge-010-accented-nfc-literal"]
nfd = by_id["jcs-edge-011-accented-nfd-literal"]
assert nfc["expected_sha256"] != nfd["expected_sha256"], "NFC and NFD must not collide"
assert base64.b64decode(nfd["expected_jcs_bytes_b64"]) == b'{"s":"cafe\xcc\x81"}', \
    "NFD canonical bytes are not the literal UTF-8 form"
assert hashlib.sha256(base64.b64decode(nfc["expected_jcs_bytes_b64"])).hexdigest() \
    == nfc["expected_sha256"], "NFC b64 field does not decode to its declared hash"
assert hashlib.sha256(base64.b64decode(nfd["expected_jcs_bytes_b64"])).hexdigest() \
    == nfd["expected_sha256"], "NFD b64 field does not decode to its declared hash"
assert hashlib.sha256(base64.b64decode(nfc["expected_jcs_bytes_b64"])).hexdigest() != \
       hashlib.sha256(base64.b64decode(nfd["expected_jcs_bytes_b64"])).hexdigest(), \
    "decoded NFC and NFD bytes must hash differently"
assert by_id["jcs-edge-005-number-one-float"]["expected_sha256"] == \
       by_id["jcs-edge-006-number-one-int"]["expected_sha256"], "1.0 != 1"
b3 = base64.b64decode(by_id["jcs-edge-003-nonbmp-key-order"]["expected_jcs_bytes_b64"])
assert b3.index(b"\xf0\x9f\x98\x80") < b3.index(b"\xef\xbf\xbf"), "emoji key not first"

doc = {
    "name": "jcs_edge_v2",
    "license": "Apache-2.0",
    "copyright": "Copyright 2026 AlgoVoi (chopmob@gmail.com)",
    "spec": "RFC 8785 (JCS) canonicalisation edge cases",
    "spec_authorship": "jcs_edge_v2 continues the original jcs-edge development (jcs_edge_v1): the ten v1 vectors, byte-identical, plus the decomposed (NFD) twin of vector 010 proposed by @humuhumu33 in a2aproject/A2A#1140 and converged there. Normative reference: RFC 8785 sections 3.2.2.2, 3.2.2.3, 3.2.3, 3.2.4; the no-normalisation property of section 3.2.4 is testable in both directions.",
    "canon_version": "jcs-rfc8785-v1",
    "reference_impl": "Python rfc8785 0.1.4 (Trail of Bits)",
    "vectors": vectors,
    "pair_invariants": pair_invariants,
}

OUT.write_text(json.dumps(doc, ensure_ascii=True, indent=2) + "\n", encoding="ascii", newline="")
print(f"wrote {OUT} : {len(vectors)} vectors, {len(pair_invariants)} pair invariants")
print("source pure-ASCII:", Path(__file__).read_bytes().isascii())
print("output pure-ASCII:", OUT.read_bytes().isascii())
print(f"  {nfd['vector_id']:38s} sha={nfd['expected_sha256'][:16]}")
print(f"  inherited v1 vectors: {len(vectors) - 1} (byte-identical, imported from {V1_FILE.name})")