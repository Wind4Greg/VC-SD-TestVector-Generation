# Salted Hash of Claims (SHoC): post-quantum SD cryptosuites

Step-by-step generation of the selective disclosure test vectors for `mldsa44-sd-2024`, `slhdsa128-sd-2024`, `falcon512-sd-2024` and `mldsa65-sd-2024` in [VC-DI-Quantum-Resistant](https://github.com/w3c/vc-di-quantum-resistant). The SHoC algorithms themselves are in [VC-Data-Integrity](https://w3c.github.io/vc-data-integrity/).

Post-quantum signatures are long, so signing each claim individually (as SIC does) would make proofs very large. Instead, SHoC salts and hashes each non-mandatory N-Quad, and these salted hashes become the leaves of a Merkle tree. The issuer makes a single signature over the proof configuration hash, the mandatory hash, the number of leaves and the Merkle root.

The base proof carries a salt seed rather than the salts. The holder derives every salt from the seed, and the derived proof carries:

* the salts of the disclosed claims only;
* a *subtree proof*: the roots of the largest subtrees that contain no disclosed claims.

The verifier hashes each disclosed claim with its salt, rebuilds the Merkle root from those leaf hashes and the subtree proof, and checks the signature. The salt seed never reaches the verifier, since it would reveal the salts of the undisclosed claims.

Each suite uses one hash throughout, chosen by the signature algorithm's security strength as in VC-DI-Quantum-Resistant: SHA-256 for `mldsa44-sd-2024`, `slhdsa128-sd-2024` and `falcon512-sd-2024`, SHA-384 for `mldsa65-sd-2024`, and SHA-512 for `mldsa87-sd-2024`. The hash is used for RDF canonicalization (RDFC-1.0's message digest), the proof and mandatory hashes, the HMAC that shuffles blank node labels, salt derivation and the Merkle tree. Salts are half the hash output (16, 24 or 32 bytes), and the HMAC key and salt seed are the full hash output (32, 48 or 64 bytes). The suites and their hashes are listed in [suites.js](suites.js).

Run all steps with `npm run gen:shoc`, or run them individually in this order. Only the `employ` example is generated so far.

| Step | Script | Reads | Writes |
|:--|:--|:--|:--|
| 1. Add base proof | [AddBaseSteps.js](AddBaseSteps.js) | unsigned credential, mandatory pointers, [HMACKey.json](../input/HMACKey.json) and [SaltSeed.json](../input/SaltSeed.json) (SHA-256), [HMACKey384.json](../input/HMACKey384.json) and [SaltSeed384.json](../input/SaltSeed384.json) (SHA-384), [HMACKey512.json](../input/HMACKey512.json) and [SaltSeed512.json](../input/SaltSeed512.json) (SHA-512), `Keys{MLDSA,SLHDSA,FALCON}.json` | Shared by the suites with the same hash, in `output/common/<example>/` (SHA-256), `output/common-sha384/<example>/` (SHA-384) or `output/common-sha512/<example>/` (SHA-512): `addBaseTransform.json`, `addSalts.json`, `addMerkleData.json`. Per suite, in `output/<suite>/<example>/`: `addProofConfig.json`, `addProofConfigCanon.txt`, `addHashData.json`, `addSignedSDBase.json` |
| 2. Derive proof | [DeriveSteps.js](DeriveSteps.js) | `addSignedSDBase.json`, selective pointers | per suite: `derivedRecoveredBaseData.json`, `derivedUnsignedReveal.json`, `derivedGroupIndexes.json`, `derivedSubtreeProof.json`, `derivedDisclosureData.json`, `derivedRevealDocument.json` |
| 3. Verify base proof | [VerifyBaseSteps.js](VerifyBaseSteps.js) | `addSignedSDBase.json` | (console only) |
| 4. Verify derived proof | [VerifyDeriveSteps.js](VerifyDeriveSteps.js) | `derivedRevealDocument.json` | (console only) |

The transformation, salts, leaf hashes and Merkle root don't depend on the signature algorithm, so they are computed once per hash and live in `output/common/` (SHA-256), `output/common-sha384/` (SHA-384) and `output/common-sha512/` (SHA-512). Each suite then signs its hash's root with its own algorithm.

The intermediate files:

* `addSalts.json`: the salt seed and the salts derived from it.
* `addMerkleData.json`: the number of leaves (`treeSize`), every leaf hash, and the Merkle root.
* `addHashData.json`: `proofHash`, `mandatoryHash`, `treeSize`, `merkleRoot`, and `toSign`, the exact bytes signed.
* `derivedSubtreeProof.json`: the disclosed leaf positions and each subtree proof value, labeled with the tree node it is the root of. `N_a_b` covers leaves `a` to `b - 1` and `Leafj` is leaf `j`, the naming used in the spec and in [SimpleMerkle](https://github.com/Wind4Greg/SimpleMerkle).

Base proof verification (step 3) is a holder-side check, since the spec defines no base proof verification. The holder rebuilds the Merkle root from the salt seed and the document, then checks the signature.

## Algorithms

| File | Spec sections |
|:--|:--|
| [merkle.js](merkle.js) | [MTH](https://w3c.github.io/vc-data-integrity/#MTH), [ComputeTreeShape](https://w3c.github.io/vc-data-integrity/#ComputeTreeShape), [CreateSubtreeProof](https://w3c.github.io/vc-data-integrity/#CreateSubtreeProof), [VerifySubtreeProof](https://w3c.github.io/vc-data-integrity/#VerifySubtreeProof) |
| [salts.js](salts.js) | [DeriveSaltsSD](https://w3c.github.io/vc-data-integrity/#DeriveSaltsSD): `salts[i]` is the first half of `HMAC-Hash(saltSeed, uint64be(i))`: 16 bytes for SHA-256, 24 for SHA-384, 32 for SHA-512 |
| [suites.js](suites.js) | the suites, their hashes and keys, and each hash's HMAC key, salt seed and shared output directory |
| [../lib/hashes.js](../lib/hashes.js) | the hashes by name, and an HMAC for any of them (di-sd-primitives only provides HMAC-SHA-256) |
| [proofValue.js](proofValue.js) | [SerializeBase-SHoC](https://w3c.github.io/vc-data-integrity/#SerializeBase-SHoC), [ParseBase-SHoC](https://w3c.github.io/vc-data-integrity/#ParseBase-SHoC), [SerializeDerived-SHoC](https://w3c.github.io/vc-data-integrity/#SerializeDerived-SHoC), [ParseDerived-SHoC](https://w3c.github.io/vc-data-integrity/#ParseDerived-SHoC) |

[merkle.js](merkle.js) is written from the spec text, and verification is sparse, as the spec requires: it never builds a tree of `treeSize` nodes. Two check scripts test these files:

* `npm run check:merkle` ([tools/merkleCheck.js](../tools/merkleCheck.js)) compares `merkle.js` against a local checkout of [SimpleMerkle](https://github.com/Wind4Greg/SimpleMerkle) over about ten thousand tree sizes and disclosure sets. It also checks the spec's examples and invariants, the empty and single-leaf trees, and malformed proofs. SimpleMerkle only uses SHA-256, so SHA-384 and SHA-512 roots are compared against an independent implementation on Node's `crypto` module, and the spec-side checks are repeated with SHA-384 and SHA-512. By default it looks for SimpleMerkle in `../SelectiveDisclosure/SimpleMerkle` beside this repo; use `--simple-merkle <dir>` to point elsewhere. Without SimpleMerkle the comparison is skipped and the other checks still run.
* `npm run check:shoc` ([tools/shocCheck.js](../tools/shocCheck.js)) checks the salt derivation against Node's own HMAC, round-trips both proof values, and checks that malformed proof values are rejected, for SHA-256, SHA-384 and SHA-512 (salt and hash lengths, salt seed limits).

## Exporting to VC-DI-Quantum-Resistant

`npm run export:qr` ([tools/exportQRSpec.js](../tools/exportQRSpec.js)) writes the `employ` vectors to `shoc/output/qr-spec/`, laid out like the spec's `testVectors/` directory (`inputs/` and `pqc-sd/`). It splits each suite's outputs into a part common to the suites with the same hash (`pqc-sd/common-outputs/` for SHA-256, `pqc-sd/common-outputs-sha384/` for SHA-384, `pqc-sd/common-outputs-sha512/` for SHA-512) and signature-specific parts for every suite (`specificHashes.json` with `proofHash` and `toSign`, and `specificSignatures.json`). If the common parts are not identical within a hash group, it stops with an error. The SHA-384 and SHA-512 inputs (`SaltSeed384.json`, `HMACKey384.json`, `SaltSeed512.json`, `HMACKey512.json`) are exported to `inputs/`. `derivedUnsignedReveal.json` is the same for every hash. To update the spec, export straight into it: `node tools/exportQRSpec.js --out <spec repo>/testVectors`. The spec also has SHoC vectors for `sqisign1-sd-2024`, which are maintained separately. `specificHashes.json` and `specificSignatures.json` are therefore merged: entries for other suites already in the target are kept. Don't `cp` `shoc/output/qr-spec/` over the spec, because that would drop them.

## Proof values

| Proof | Header bytes | CBOR components |
|:--|:--|:--|
| base | `0xd9 0x5d 0x12` | signature, hmacKey, saltSeed, treeSize, merkleRoot, mandatoryPointers |
| derived | `0xd9 0x5d 0x13` | signature, treeSize, leafIndexes, filteredSalts (disclosed claims only), subtreeProof, compressedLabelMap, mandatoryIndexes |

The signed data is `toSign = proofHash || mandatoryHash || uint64be(treeSize) || merkleRoot`, signed as is (not hashed first). The salt seed is not signed; the salts are bound to the root through the leaf hashes. `treeSize` must be signed because the root alone doesn't fix it (see [SPEC_ISSUES.md](SPEC_ISSUES.md) #2).

A leaf hash is `H(0x00 || salt || statement)` and an internal node is `H(0x01 || left || right)`, where `H` is the suite's hash. SHoC uses the shuffled blank node label map, so the compressed label map maps integers to integers.

The spec calls the header bytes tentative. The earlier SHoC proofs (headers `0x10` / `0x11`, carrying every salt and salted hash) are no longer generated.

## Reproducibility

The salt seeds come from [input/SaltSeed.json](../input/SaltSeed.json) and [input/SaltSeed384.json](../input/SaltSeed384.json), so regenerating gives byte-identical files for all four suites. Signing passes `extraEntropy: false`, which makes ML-DSA and SLH-DSA signing deterministic, and the Falcon signatures here have also come out identical across runs. Real proofs must use a fresh random salt seed, as the spec requires.

## Specification issues

Issues found while implementing the SHoC algorithms are recorded in [SPEC_ISSUES.md](SPEC_ISSUES.md).
