# Salted Hash of Claims (SHoC): post-quantum SD cryptosuites

Step-by-step generation of the selective disclosure test vectors for `mldsa44-sd-2024`, `slhdsa128-sd-2024`, `falcon512-sd-2024` and `mldsa65-sd-2024` in [VC-DI-Quantum-Resistant](https://github.com/w3c/vc-di-quantum-resistant). The SHoC algorithms themselves are in [VC-Data-Integrity](https://w3c.github.io/vc-data-integrity/).

Post-quantum signatures are long, so signing each claim individually (as SIC does) would make proofs very large. Instead, SHoC salts and hashes each non-mandatory N-Quad, and these salted hashes become the leaves of a Merkle tree. The issuer makes a single signature over the proof configuration hash, the mandatory hash, the number of leaves and the Merkle root.

The base proof carries a salt seed rather than the salts. The holder derives every salt from the seed, and the derived proof carries:

* the salts of the disclosed claims only;
* a *subtree proof*: the roots of the largest subtrees that contain no disclosed claims.

The verifier hashes each disclosed claim with its salt, rebuilds the Merkle root from those leaf hashes and the subtree proof, and checks the signature. The salt seed never reaches the verifier, since it would reveal the salts of the undisclosed claims.

**Draft on this branch: keyed padding shuffle.** Following the analysis in [../leakage/LeakageAnalysis.md](../leakage/LeakageAnalysis.md) (section 6), the issuer pads the non-mandatory statements with dummy leaves up to a tree size it chooses, and orders real and dummy leaves by a keyed shuffle from the HMAC key ([shuffle.js](shuffle.js), `ShuffleSD`). The shuffled blank node labels are padded the same way. This stops the derived proof from revealing the statement count, the blank node count, and anything that comes from sorted order (see [Keyed padding shuffle](#keyed-padding-shuffle-draft) below).

Each suite uses one hash throughout, chosen by the signature algorithm's security strength as in VC-DI-Quantum-Resistant: SHA-256 for `mldsa44-sd-2024`, `slhdsa128-sd-2024` and `falcon512-sd-2024`, and SHA-384 for `mldsa65-sd-2024`. The hash is used for RDF canonicalization (RDFC-1.0's message digest), the proof and mandatory hashes, the HMAC that shuffles blank node labels, salt derivation and the Merkle tree. Salts are half the hash output (16 or 24 bytes), and the HMAC key and salt seed are the full hash output (32 or 48 bytes). The suites and their hashes are listed in [suites.js](suites.js).

Run all steps with `npm run gen:shoc`, or run them individually in this order. Only the `employ` example is generated so far.

| Step | Script | Reads | Writes |
|:--|:--|:--|:--|
| 1. Add base proof | [AddBaseSteps.js](AddBaseSteps.js) | unsigned credential, mandatory pointers, [SHoCPadding.json](../input/SHoCPadding.json), [HMACKey.json](../input/HMACKey.json) and [SaltSeed.json](../input/SaltSeed.json) (SHA-256), [HMACKey384.json](../input/HMACKey384.json) and [SaltSeed384.json](../input/SaltSeed384.json) (SHA-384), `Keys{MLDSA,SLHDSA,FALCON}.json` | Shared by the suites with the same hash, in `output/common/<example>/` (SHA-256) or `output/common-sha384/<example>/` (SHA-384): `addBaseTransform.json`, `addShuffle.json`, `addSalts.json`, `addMerkleData.json`. Per suite, in `output/<suite>/<example>/`: `addProofConfig.json`, `addProofConfigCanon.txt`, `addHashData.json`, `addSignedSDBase.json` |
| 2. Derive proof | [DeriveSteps.js](DeriveSteps.js) | `addSignedSDBase.json`, selective pointers | per suite: `derivedRecoveredBaseData.json`, `derivedUnsignedReveal.json`, `derivedGroupIndexes.json`, `derivedSubtreeProof.json`, `derivedDisclosureData.json`, `derivedRevealDocument.json` |
| 3. Verify base proof | [VerifyBaseSteps.js](VerifyBaseSteps.js) | `addSignedSDBase.json` | (console only) |
| 4. Verify derived proof | [VerifyDeriveSteps.js](VerifyDeriveSteps.js) | `derivedRevealDocument.json` | (console only) |

The transformation, salts, leaf hashes and Merkle root don't depend on the signature algorithm, so they are computed once per hash and live in `output/common/` (SHA-256) and `output/common-sha384/` (SHA-384). Each suite then signs its hash's root with its own algorithm.

The intermediate files:

* `addShuffle.json`: the leaf order from `ShuffleSD`: for each slot, its statement or `dummy: true`, plus the real statement count, `treeSize` and `totalLabels`.
* `addSalts.json`: the salt seed and the salts derived from it.
* `addMerkleData.json`: the number of leaves (`treeSize`), every leaf hash, and the Merkle root.
* `addHashData.json`: `proofHash`, `mandatoryHash`, `treeSize`, `merkleRoot`, and `toSign`, the exact bytes signed.
* `derivedSubtreeProof.json`: the disclosed leaf positions (`leafIndexes` in the order sent, and `ascendingLeafIndexes`) and each subtree proof value, labeled with the tree node it is the root of. `N_a_b` covers leaves `a` to `b - 1` and `Leafj` is leaf `j`, the naming used in the spec and in [SimpleMerkle](https://github.com/Wind4Greg/SimpleMerkle).

Base proof verification (step 3) is a holder-side check, since the spec defines no base proof verification. The holder rebuilds the Merkle root from the salt seed and the document, then checks the signature.

## Algorithms

| File | Spec sections |
|:--|:--|
| [merkle.js](merkle.js) | [MTH](https://w3c.github.io/vc-data-integrity/#MTH), [ComputeTreeShape](https://w3c.github.io/vc-data-integrity/#ComputeTreeShape), [CreateSubtreeProof](https://w3c.github.io/vc-data-integrity/#CreateSubtreeProof), [VerifySubtreeProof](https://w3c.github.io/vc-data-integrity/#VerifySubtreeProof) |
| [shuffle.js](shuffle.js) | Draft `ShuffleSD`: padding to `treeSize` and the keyed leaf order; the holder's `leafIndexes` in the verifier's order; the verifier's sort by leaf index |
| [salts.js](salts.js) | [DeriveSaltsSD](https://w3c.github.io/vc-data-integrity/#DeriveSaltsSD): `salts[i]` is the first half of `HMAC-Hash(saltSeed, uint64be(i))`: 16 bytes for SHA-256, 24 for SHA-384 |
| [suites.js](suites.js) | the suites, their hashes and keys, and each hash's HMAC key, salt seed and shared output directory |
| [../lib/hashes.js](../lib/hashes.js) | the hashes by name, and an HMAC for any of them (di-sd-primitives only provides HMAC-SHA-256) |
| [proofValue.js](proofValue.js) | [SerializeBase-SHoC](https://w3c.github.io/vc-data-integrity/#SerializeBase-SHoC), [ParseBase-SHoC](https://w3c.github.io/vc-data-integrity/#ParseBase-SHoC), [SerializeDerived-SHoC](https://w3c.github.io/vc-data-integrity/#SerializeDerived-SHoC), [ParseDerived-SHoC](https://w3c.github.io/vc-data-integrity/#ParseDerived-SHoC) |

[merkle.js](merkle.js) is written from the spec text, and verification is sparse, as the spec requires: it never builds a tree of `treeSize` nodes. Two check scripts test these files:

* `npm run check:merkle` ([tools/merkleCheck.js](../tools/merkleCheck.js)) compares `merkle.js` against a local checkout of [SimpleMerkle](https://github.com/Wind4Greg/SimpleMerkle) over about ten thousand tree sizes and disclosure sets. It also checks the spec's examples and invariants, the empty and single-leaf trees, and malformed proofs. SimpleMerkle only uses SHA-256, so SHA-384 roots are compared against an independent implementation on Node's `crypto` module, and the spec-side checks are repeated with SHA-384. By default it looks for SimpleMerkle in `../SelectiveDisclosure/SimpleMerkle` beside this repo; use `--simple-merkle <dir>` to point elsewhere. Without SimpleMerkle the comparison is skipped and the other checks still run.
* `npm run check:shoc` ([tools/shocCheck.js](../tools/shocCheck.js)) checks the salt derivation against Node's own HMAC, round-trips both proof values, and checks that malformed proof values are rejected, for both SHA-256 and SHA-384 (salt and hash lengths, salt seed limits).

## Exporting to VC-DI-Quantum-Resistant

`npm run export:qr` ([tools/exportQRSpec.js](../tools/exportQRSpec.js)) writes the `employ` vectors to `shoc/output/qr-spec/`, laid out like the spec's `testVectors/` directory (`inputs/` and `pqc-sd/`). It splits each suite's outputs into a part common to the suites with the same hash (`pqc-sd/common-outputs/` for SHA-256, `pqc-sd/common-outputs-sha384/` for SHA-384) and signature-specific parts for every suite (`specificHashes.json` with `proofHash` and `toSign`, and `specificSignatures.json`). If the common parts are not identical within a hash group, it stops with an error. The SHA-384 inputs (`SaltSeed384.json`, `HMACKey384.json`) are exported to `inputs/`. `derivedUnsignedReveal.json` is the same for both hashes. To update the spec, export straight into it: `node tools/exportQRSpec.js --out <spec repo>/testVectors`. The spec also has SHoC vectors for `sqisign1-sd-2024`, which are maintained separately. `specificHashes.json` and `specificSignatures.json` are therefore merged: entries for other suites already in the target are kept. Don't `cp` `shoc/output/qr-spec/` over the spec, because that would drop them.

## Proof values

| Proof | Header bytes | CBOR components |
|:--|:--|:--|
| base | `0xd9 0x5d 0x12` | signature, hmacKey, saltSeed, treeSize, merkleRoot, mandatoryPointers, totalLabels |
| derived | `0xd9 0x5d 0x13` | signature, treeSize, leafIndexes (in the verifier's statement order), filteredSalts (disclosed claims only, same order), subtreeProof, compressedLabelMap, mandatoryIndexes |

The signed data is `toSign = proofHash || mandatoryHash || uint64be(treeSize) || merkleRoot`, signed as is (not hashed first). The salt seed is not signed; the salts are bound to the root through the leaf hashes. `treeSize` must be signed because the root alone doesn't fix it (see [SPEC_ISSUES.md](SPEC_ISSUES.md) #2).

A leaf hash is `H(0x00 || salt || statement)` and an internal node is `H(0x01 || left || right)`, where `H` is the suite's hash. SHoC uses the shuffled blank node label map, so the compressed label map maps integers to integers.

The spec calls the header bytes tentative. The earlier SHoC proofs (headers `0x10` / `0x11`, carrying every salt and salted hash) are no longer generated.

## Keyed padding shuffle (draft)

| Step | What changes |
|:--|:--|
| Issuer, TransformSD | The shuffled label map's ranks are padded to `totalLabels`: dummy values `"u" + base64url(HMAC("dummy-bnode" ‖ 0x00 ‖ uint64be(j)))` are ranked along with the real HMAC values ([../lib/labelMaps.js](../lib/labelMaps.js)). With `totalLabels` equal to the blank node count the labels are as before, so BBS is unaffected. |
| Issuer, MerkleizeSD | `treeSize` is the issuer's padded count, at least the number of non-mandatory statements. `ShuffleSD` orders statement *s* by `HMAC("statement" ‖ 0x00 ‖ UTF-8(s))` and dummy *j* by `HMAC("dummy" ‖ 0x00 ‖ uint64be(j))`, comparing the outputs as byte strings. A dummy leaf hashes the empty statement, `H(0x00 ‖ salt)`. |
| Issuer, SerializeBase | `totalLabels` is added as the seventh component, so the holder can recompute the labels. It isn't signed: a wrong value only makes the holder's derived proof fail. |
| Holder, SerializeDerived | The holder recomputes the shuffle, and lists `leafIndexes` (and the salts) in the order in which the verifier will see the disclosed statements: sorted, as label replacement canonicalization outputs them. `CreateSubtreeProof` still takes the indexes in ascending order. |
| Verifier, ParseDerived | `leafIndexes` must be distinct and within `treeSize`; they are no longer ascending. |
| Verifier, VerifyDerived | Statement *i* is hashed with salt *i*; the (leaf index, leaf hash) pairs are then sorted by index before `VerifySubtreeProof`. |

All HMACs use the base proof's HMAC key and the suite's hash. Every tagged input starts with an ASCII tag and a 0x00 byte, so none collides with another or with the label map's inputs (bare canonical labels like `c14n3`).

[input/SHoCPadding.json](../input/SHoCPadding.json) sets `treeSize` 32 and `totalLabels` 8 for the `employ` example, which has 20 non-mandatory statements and 3 blank nodes. In the derived proof the subtree proof grows from 6 to 13 hashes, because the disclosed leaves are scattered across the tree. Setting both values to the real counts gives a shuffle without padding.

`npm run check:shoc` tests `ShuffleSD`, the padded label map, and an end-to-end subtree proof with `leafIndexes` in the verifier's order, including that reordering the indexes makes verification fail. [../leakage/padAndShuffle.js](../leakage/padAndShuffle.js) is the earlier prototype used in the analysis; it differs only in the dummy leaves' content and sort-key inputs.

## Reproducibility

The salt seeds come from [input/SaltSeed.json](../input/SaltSeed.json) and [input/SaltSeed384.json](../input/SaltSeed384.json), so regenerating gives byte-identical files for all four suites. Signing passes `extraEntropy: false`, which makes ML-DSA and SLH-DSA signing deterministic, and the Falcon signatures here have also come out identical across runs. Real proofs must use a fresh random salt seed, as the spec requires.

## Specification issues

Issues found while implementing the SHoC algorithms are recorded in [SPEC_ISSUES.md](SPEC_ISSUES.md).
