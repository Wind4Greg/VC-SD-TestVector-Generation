# SHoC specification issues

Issues found in the [VC-Data-Integrity](https://w3c.github.io/vc-data-integrity/) SHoC algorithms while implementing them and producing test vectors. Each entry gives the spec section, what we found, how we found it, and a suggested fix. Items 1–4 were reviewed against `w3c/vc-data-integrity` main at `2864e1c` (2026-11-12), and items 5–9 against main at `92f9c37` (2026-12-01), unless an entry says otherwise. Items 5–9 came from adding `mldsa65-sd-2024`, the first suite with a hash other than SHA-256. Item 10 is not a SHoC issue: it is in VC-DI's Cryptosuite Common Algorithms (non-SD), found while checking the VC-DI-EdDSA and VC-DI-ECDSA test vectors against them.

Status as of 2026-12-04: items 1, 3–9 and the VC-DI-Quantum-Resistant Hash column are resolved; item 10 is raised in #392, with follow-ups vc-di-eddsa#119, vc-di-ecdsa#109 and vc-di-quantum-resistant#55.

Status values: **open** (not yet raised), **raised** (link to the GitHub issue or PR), **resolved**, **no change** (reviewed, no spec change needed).

## 1. ParseDerived-SHoC gives the wrong type for the compressed label map

- **Section:** [ParseDerived-SHoC](https://w3c.github.io/vc-data-integrity/#ParseDerived-SHoC), the list of seven expected components.
- **Found:** the spec says `compressedLabelMap` is "a map of integers to byte arrays, each of length 32". That describes the SIC (HMAC-based) label map. For any cryptosuite other than `ecdsa-sd-2023`, the spec uses `createShuffledIdLabelMapFunction`, whose compressed label map maps integers to integers.
- **How:** reading the spec while planning `shoc/proofValue.js`. The current SHoC code here already parses an integer-to-integer map.
- **Suggested fix:** "a map of integers to integers (|compressedLabelMap|)".
- **Status:** resolved in #381 (SHoC-Merkle Edits).

## 2. The Merkle root alone does not bind `treeSize` (informative)

- **Section:** [VerifySubtreeProof](https://w3c.github.io/vc-data-integrity/#VerifySubtreeProof), the closing note; [SerializeBase-SHoC](https://w3c.github.io/vc-data-integrity/#SerializeBase-SHoC).
- **Found:** a subtree proof reconstructs the same root for many claimed tree sizes. With 20 leaves and leaves 0, 1, 7, 12 disclosed, every claimed `treeSize` from 17 to 32 gives the original root. All of those trees split at the root into leaves `[0, 16)` and an undisclosed right subtree, which is a single proof value whatever its size.
- **How:** a negative test in [tools/merkleCheck.js](../tools/merkleCheck.js) expected a wrong `treeSize` to fail. It didn't, and the check now demonstrates this behavior instead.
- **Assessment:** not a vulnerability. The spec signs `uint64be(treeSize)` with the root, and the note in VerifySubtreeProof says `treeSize` must be covered by the base signature.
- **Suggested fix:** add a concrete example to that note (like the one above), so implementers see why including `treeSize` in `toSign` is essential, not just tidy.
- **Status:** no change. The existing note is enough; kept here as background.

## 3. Redundant subtree proof length check in VerifyDerived-SHoC (editorial)

- **Section:** [VerifyDerived-SHoC](https://w3c.github.io/vc-data-integrity/#VerifyDerived-SHoC), the check that the subtree proof length matches the expected number of emitted hashes.
- **Found:** VerifySubtreeProof already rejects a proof that is too short (the proof cursor runs past the end) or too long (the proof is not fully used). The earlier length check catches nothing new, and it costs an extra traversal.
- **How:** implementing both in [merkle.js](merkle.js) (`expectedProofLength` and `verifySubtreeProof`). The negative tests for extra and missing proof values fail in `verifySubtreeProof` alone.
- **Suggested fix:** either drop the check, or keep it and say it is an optional early exit.
- **Status:** resolved in #381, which drops the check. A wrong-length proof is still rejected, by VerifySubtreeProof's cursor checks. The outcome changes from a raised `PROOF_VERIFICATION_ERROR` to `verified` = `false`, the same as any other reconstruction failure.

## 4. compressLabelMap and decompressLabelMap callers don't pass the cryptosuite

- **Section:** [compressLabelMap](https://w3c.github.io/vc-data-integrity/#compresslabelmap) and [decompressLabelMap](https://w3c.github.io/vc-data-integrity/#decompresslabelmap), and their callers: SerializeDerived-SHoC and ParseDerived-SHoC, and also the SIC serialize step.
- **Found:** both algorithms take `cryptosuite` as an input, and need it to choose between the integer→bytes form (`ecdsa-sd-2023`) and the integer→integer form. Only the SIC parse step passes it. The SIC serialize step and both SHoC calls ("passing |labelMap| as the parameter", "passing the existing sixth element of |components| as |compressedLabelMap|") leave it out. That leaves the SHoC branch unspecified.
- **How:** checking the issue #1 PR against the decompressLabelMap text (reviewed against `shoc-edits` at `c360124`).
- **Suggested fix:** add "and |cryptosuite|" to each call that leaves it out. Also make `cryptosuite` an input of SerializeDerived-SIC, ParseDerived-SIC, SerializeDerived-SHoC and ParseDerived-SHoC (none of them lists it), and pass `|proof|.cryptosuite` from the dispatch steps in Add Derived Proof and Verify Derived Proof.
- **Status:** resolved. #381 added `cryptosuite` to all four calls, and [#387](https://github.com/w3c/vc-data-integrity/pull/387) (merged 2026-12-04 as `af68593`) did the rest. It makes `cryptosuite` an input of SerializeDerived-SIC, ParseDerived-SIC, SerializeDerived-SHoC and ParseDerived-SHoC. It also covers CreateDisclosureData and both VerifyDerived algorithms, which use `|cryptosuite|` in the same way. Add Derived Proof and Verify Derived Proof pass it as `|proof|.|cryptosuite|`, and Verify Derived Proof now also says it passes `|proof|.|proofValue|` to ParseDerived. The same branch fixes the VerifyDerived algorithms' other inputs: they no longer take a `document` that was never passed, they return a boolean (Verify Derived Proof builds the verification result), and they get the public key from a new `|proof|` input's `verificationMethod` (SIC used an undefined `|options|`, SHoC named no key). Item 6 builds on this.

## 5. The salt seed length doesn't depend on the hash

- **Section:** [DeriveSaltsSD](https://w3c.github.io/vc-data-integrity/#DeriveSaltsSD) ("a byte string of 16–32 bytes"), [MerkleizeSD](https://w3c.github.io/vc-data-integrity/#MerkleizeSD) ("The seed MUST be 16–32 bytes (32 RECOMMENDED)"), and [ParseBase-SHoC](https://w3c.github.io/vc-data-integrity/#ParseBase-SHoC) ("|saltSeed| MUST be a byte string of 16–32 bytes").
- **Found:** the salt seed is the HMAC key for DeriveSaltsSD. With SHA-384 the hash output is 48 bytes, so even the largest allowed seed (32 bytes) is shorter than the output. RFC 2104 "strongly discourages" HMAC keys shorter than the hash output, and TransformSD already cites RFC 2104 to require the label map HMAC key to be the digest length.
- **How:** choosing the salt seed for `mldsa65-sd-2024` (SHA-384).
- **Suggested fix:** tie the seed length to the hash output length L. For example: "from L/2 to L bytes, L RECOMMENDED", which is 16–32 bytes for SHA-256 (as now) and 24–48 bytes for SHA-384. ParseBase-SHoC would then check against the cryptosuite's hash, which needs the fix in item 6.
- **Here:** [salts.js](salts.js) accepts L/2 to L bytes, and the SHA-384 test vectors use a 48-byte seed ([input/SaltSeed384.json](../input/SaltSeed384.json)).
- **Status:** resolved in [#388](https://github.com/w3c/vc-data-integrity/pull/388) (merged 2026-12-04 as `1c7f522`). It uses the suggested fix in DeriveSaltsSD, MerkleizeSD and ParseBase-SHoC, adds the SHA-384 salt length (24 bytes) next to SHA-256, and makes `cryptosuite` an input of DeriveSaltsSD, passed by MerkleizeSD and SerializeDerived-SHoC.

## 6. ParseBase-SHoC and ParseDerived-SHoC can't know the lengths they check

- **Section:** [ParseBase-SHoC](https://w3c.github.io/vc-data-integrity/#ParseBase-SHoC) and [ParseDerived-SHoC](https://w3c.github.io/vc-data-integrity/#ParseDerived-SHoC).
- **Found:** both validate lengths against the hash: "|merkleRoot| MUST be a byte string whose length equals the hash output length", "|hmacKey| MUST be a byte string whose length equals the hash output length", salts "of length appropriate to the salt size", and subtree proof values "of length corresponding to the hash size". But each algorithm's only input is the proof value, so the hash is not known. Every SHoC suite so far used SHA-256, so this didn't show up until now.
- **How:** parsing `mldsa65-sd-2024` proofs, whose roots and proof values are 48 bytes and salts 24 bytes.
- **Suggested fix:** the same as item 4. Make `cryptosuite` an input of both algorithms, and pass it from Add Derived Proof and Verify Derived Proof (`|proof|.cryptosuite`). The lengths then come from the cryptosuite's hash.
- **Here:** [proofValue.js](proofValue.js) takes the hash as an option.
- **Status:** resolved in [#388](https://github.com/w3c/vc-data-integrity/pull/388), together with item 5. ParseBase-SHoC takes `cryptosuite`, and Add Derived Proof passes it (for SHoC only; ParseBase-SIC checks no lengths). ParseDerived-SHoC already gets it from item 4. Both state their length checks in terms of the hash function and signature algorithm specified by `|cryptosuite|`. The SHoC hashing in MerkleizeSD, MTH and SerializeDerived-SHoC is tied to the cryptosuite by the definition in item 7.

## 7. "The same hash used by the signature algorithm, i.e., SHA-256 for a P-256 curve"

- **Section:** [TransformSD](https://w3c.github.io/vc-data-integrity/#TransformSD), [HashSD](https://w3c.github.io/vc-data-integrity/#HashSD), [CreateDisclosureData](https://w3c.github.io/vc-data-integrity/#CreateDisclosureData) and [CreateVerifyData](https://w3c.github.io/vc-data-integrity/#CreateVerifyData).
- **Found:** these choose the HMAC and proof hash as "the same hash algorithm used in the signature algorithm". That works for ECDSA, but it has no clear answer for ML-DSA, which hashes internally with SHAKE256 and SHAKE128, not SHA-2. VC-DI-Quantum-Resistant instead picks the hash by security strength (SHA-384 for ML-DSA-65). The SHoC sections already say "the cryptosuite-specified hash function".
- **How:** working out which hash `mldsa65-sd-2024` uses in each step.
- **Suggested fix:** say "the hash function specified by the cryptosuite" in all four places, keeping "e.g., SHA-256 for `ecdsa-sd-2023`" as an example. TransformSD's RFC 2104 sentence ("for SHA-256, this is 256 bits or 32 bytes") can stay as an example too.
- **Status:** resolved in [#389](https://github.com/w3c/vc-data-integrity/pull/389) (merged 2026-12-04 as `52c68e4`). A normative paragraph at the start of Selective Disclosure Algorithms defines the *cryptosuite-specified hash function*: the hash the cryptosuite specifies for a proof, which can depend on the key (`ecdsa-sd-2023` uses SHA-256 with P-256 and SHA-384 with P-384). It MUST be used for every hash, HMAC, salt derivation and Merkle tree computation. All four places now use it, with "SHA-256 for `ecdsa-sd-2023` with a P-256 key" as the example. TransformSD no longer says the hash is detected from the verification method. The existing SHoC uses of "cryptosuite-specified hash function" link to the definition. HashSD and CreateVerifyData use the defined term instead of taking a `cryptosuite` input.

## 8. HashSD and CreateVerifyData call hashMandatoryNQuads without a hasher (editorial)

- **Section:** [HashSD](https://w3c.github.io/vc-data-integrity/#HashSD) and [CreateVerifyData](https://w3c.github.io/vc-data-integrity/#CreateVerifyData).
- **Found:** [hashMandatoryNQuads](https://w3c.github.io/vc-data-integrity/#hashmandatorynquads) requires two inputs, the N-Quads and a hashing function (|hasher|). Both callers pass only the N-Quads.
- **Suggested fix:** add "and a hasher using the cryptosuite's hash function" to both calls.
- **Status:** resolved in [#389](https://github.com/w3c/vc-data-integrity/pull/389), together with item 7. Both calls pass the cryptosuite-specified hash function as `|hasher|`.

## 9. The SD algorithms don't say which hash RDF canonicalization uses

- **Section:** [TransformSD](https://w3c.github.io/vc-data-integrity/#TransformSD), [CreateDisclosureData](https://w3c.github.io/vc-data-integrity/#CreateDisclosureData) and [CreateVerifyData](https://w3c.github.io/vc-data-integrity/#CreateVerifyData), through canonicalizeAndGroup, labelReplacementCanonicalize and the canonicalization that builds the verifier label map.
- **Found:** RDFC-1.0 takes a hash algorithm as a parameter (SHA-256 by default), and it affects the canonical blank node labels. For the `employ` example, SHA-384 swaps the labels `c14n0` and `c14n2` compared with SHA-256. The issuer, holder and verifier must use the same one, or the label map won't line up and verification fails. The SD algorithms just say "any custom JSON-LD API options". VC-DI-Quantum-Resistant's non-SD `rdfc` suites use the suite's hash for RDFC-1.0 (`mldsa65-rdfc-2024` uses SHA-384).
- **How:** generating `mldsa65-sd-2024` test vectors. Supporting it here meant upgrading to jsonld 9 and di-sd-primitives 3.3 (rdf-canonize 5), since rdf-canonize 3 only supports SHA-256.
- **Suggested fix:** state that RDF canonicalization in the SD algorithms uses RDFC-1.0 with the cryptosuite's hash function, as in the non-SD cryptosuites.
- **Here:** the SHA-384 vectors use RDFC-1.0 with SHA-384 throughout. For the `employ` example, the HMAC shuffle happens to map the different canonical labels back to the same `b` labels, so the transformed N-Quads match the SHA-256 ones. The hashes, salts and everything after them still differ.
- **Status:** resolved in [#389](https://github.com/w3c/vc-data-integrity/pull/389), together with item 7. The same paragraph requires RDFC-1.0's hash algorithm parameter to be the cryptosuite-specified hash function wherever the SD algorithms apply it, including in canonicalizeAndGroup and labelReplacementCanonicalizeNQuads. CreateDisclosureData's verifier label map step and labelReplacementCanonicalizeNQuads also say so at the step. This matches vc-di-ecdsa's `canon-and-hash` rule (SHA-384 for RDFC-1.0 with P-384 keys), so `ecdsa-sd-2023` is unaffected.

## 10. The common algorithms dropped the JCS proof `@context` handling

- **Section:** [Cryptosuite Common Algorithms](https://w3c.github.io/vc-data-integrity/#CryptosuiteCommonAlgorithms): Create Proof and Verify Proof (the second "Verify Proof" heading, `#verify-proof-0`). Reviewed against `w3c/vc-data-integrity` main at `92f9c37` (2026-12-01).
- **Found:** before VC-DI-EdDSA and VC-DI-ECDSA switched to the common algorithms, their JCS suites (`eddsa-jcs-2022`, `ecdsa-jcs-2019`) had two `@context` steps, added as the JCS injection fix. Create Proof: "If `unsecuredDocument.@context` is present, set `proof.@context` to `unsecuredDocument.@context`." Verify Proof: "Check that the `securedDocument.@context` starts with all values contained in the `proofOptions.@context` in the same order. Otherwise, set `verified` to `false` and skip to the last step", then "Set `unsecuredDocument.@context` equal to `proofOptions.@context`." (quoted from vc-di-eddsa at `549929f`, before the refactor). VC-DI 1.1's common Create Proof just clones the proof options, and its common Verify Proof has no `@context` check. Neither the refactored VC-DI-EdDSA (main `13e7070`) nor VC-DI-ECDSA (main `59df72c`) restates them.
- **Effect:** the proof value doesn't change, because Proof Configuration sets `proofConfig.@context` to the document's `@context` before hashing either way. But the JCS signed credentials in both specs (`eddsa-jcs-2022/signedJCS.json`, `ecdsa-jcs-2019-p256/signedJCSECDSAP256.json`, `ecdsa-jcs-2019-p384/signedJCSECDSAP384.json`) have `proof.@context`, which the common Create Proof wouldn't produce, and VC-DI-ECDSA's JCS walkthrough still has the step "Set the proof options `@context` field to the value of the `unsecuredDocument.@context`". The verifier-side injection check is gone entirely.
- **How:** reproducing every non-SD test vector in VC-DI-EdDSA and VC-DI-ECDSA with the common algorithms in PQC-TestVectors' `lib/diCommon.js` (nine signed documents: transform, proof configuration, combined hash and proof value all match, and every spec document verifies). The only difference is the JCS `proof.@context`. VC-DI-Quantum-Resistant's JCS vectors, generated from the common algorithms, have no `proof.@context`.
- **Suggested fix:** decide which way to go:
  - restore both steps in the common algorithms for `canonScheme` `jcs` (Create Proof sets `proof.@context`; Verify Proof checks the prefix and sets `unsecuredDocument.@context`), which keeps the existing EdDSA and ECDSA vectors as they are. VC-DI-Quantum-Resistant's JCS signed credentials would then need `proof.@context` added; their proof values don't change, so nothing has to be re-signed (including SQIsign); or
  - leave the common algorithms as they are, and remove `proof.@context` from the EdDSA and ECDSA JCS signed credentials and the ECDSA walkthrough step, while making sure the injection concern is covered some other way.
- **Also in the common Verify Proof (editorial):** Proof Configuration is called with `|options|`, which is undefined there (should be `|proofOptions|`); it sets `|cryptosuiteName|` but passes `|cypherSuiteName|`; it uses `|proofEncode|` where Create Proof uses `|proofEncoding|`; and the transformation step's parameter list is garbled ("`|hashName| |proofOptions| passed as parameters`").
- **Status:** raised in [#390](https://github.com/w3c/vc-data-integrity/issues/390), as a question to the editors (keep the steps or not), with the editorial Verify Proof problems included. Still open, with no PR, as of 2026-12-04. dlongley replied (2026-12-02) that the steps were dropped by accident. Rather than branching on `jcs`, he proposed two cryptosuite-set flags in the common algorithms, both defaulting to false: one in Create Proof that copies the document's `@context` into the proof (context injection), and one in Verify Proof (`hoistContext`) that checks the prefix and copies the context back to the document. The JCS suites would set both. He suggested the same pattern could replace the special blank-node handling for `ecdsa-sd-2023`. If adopted, the EdDSA and ECDSA JCS vectors stay as they are, and VC-DI-Quantum-Resistant's JCS signed credentials need `proof.@context` added (no re-signing). The editorial problems are all still on VC-DI main at `52c68e4`, and `|cypherSuiteName|` also appears in Create Proof. PR [#392](https://github.com/w3c/vc-data-integrity/pull/392) (branch `common-jcs-context`, opened 2026-12-04) adds the two flags as `injectContext` and `hoistContext`, using the old `eddsa-jcs-2022` step wording, and fixes the editorial problems. It also passes `unsecuredDocument` to Proof Configuration, which uses it but didn't take it as an input. Follow-up PRs, opened 2026-12-04 to merge after #392: [vc-di-eddsa#119](https://github.com/w3c/vc-di-eddsa/pull/119) and [vc-di-ecdsa#109](https://github.com/w3c/vc-di-ecdsa/pull/109) say their JCS suites set both flags (no vector changes); #109 also fixes the ReSpec build error from #108 (a `[[[#canon-and-hash]]]` reference to a paragraph). [vc-di-quantum-resistant#55](https://github.com/w3c/vc-di-quantum-resistant/pull/55) does the same for the `*-jcs-2024` suites and adds `proof.@context` to its five JCS signed credentials (four regenerated with PQC-TestVectors, SQIsign by hand; no re-signing).

## VC-DI-Quantum-Resistant

Reviewed against `w3c/vc-di-quantum-resistant` main at `358e9ca`.

- **The SD cryptosuite table has no hash column.** The instantiate step for SD suites sets `approach`, `hashName`, `sigFunc` and `verifyFunc` "as indicated in the corresponding column in the [SDCryptosuiteTable]", but the table only has Name, SD Approach, Signature Algorithm, Signature Length and Details. Fix: add a Hash column (and the `mldsa65-sd-2024` row with SHA-384). **Status:** resolved in [#51](https://github.com/w3c/vc-di-quantum-resistant/pull/51) (merged 2026-12-04 as `a2a8749`), which adds the Hash column with SHA-256 for `mldsa44`, `slhdsa128`, `falcon512` and `sqisign1`, and the `mldsa65-sd-2024` row with SHA-384.
- **Commented-out table typo (mistaken):** this note said the `mldsa87-jcs-2024` row gives SHA-256 instead of SHA-512. **Status:** no change. Both commented-out `mldsa87` rows give SHA-512 at `358e9ca`, on main and on `update-test-vectors`, and no commit of `index.html` has SHA-256 there.

## Related, outside the spec

- [SimpleMerkle](https://github.com/Wind4Greg/SimpleMerkle) throws for `treeSize` 0 and 1, because `rootName` is never set when the tree has no internal node. The spec defines both cases, and [merkle.js](merkle.js) handles them.
