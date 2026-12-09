# Signed Individual Claims (SIC): `ecdsa-sd-2023` and `ecdsa-sd-2026`

Step-by-step generation of the selective disclosure test vectors for the `ecdsa-sd-2023` and `ecdsa-sd-2026` cryptosuites in [VC-DI-ECDSA](https://w3c.github.io/vc-di-ecdsa/).

In the SIC approach the issuer signs each non-mandatory N-Quad individually, with a proof-specific key on the same curve as the issuer's key. The base signature covers the proof configuration hash, the proof-specific public key and the hash of the mandatory N-Quads. A derived proof carries the base signature and the signatures of the disclosed claims only. This approach suits signature algorithms with short signatures.

Test vectors are generated for three suites, defined in [suites.js](suites.js). Each uses one hash throughout, chosen by the curve: RDF canonicalization, the proof and mandatory hashes, the HMAC blank node labels, and the ECDSA message digests.

| Suite | Cryptosuite | Curve and hash | Key material | Output directory |
|:--|:--|:--|:--|:--|
| `ecdsa-sd-2023` | `ecdsa-sd-2023` | P-256, SHA-256 | [SDKeyMaterial.json](../input/SDKeyMaterial.json) | `output/ecdsa-sd-2023/` |
| `ecdsa-sd-2026-p384` | `ecdsa-sd-2026` | P-384, SHA-384 | [SDKeyMaterialP384.json](../input/SDKeyMaterialP384.json) | `output/ecdsa-sd-2026-p384/` |
| `ecdsa-sd-2026-p521` | `ecdsa-sd-2026` | P-521, SHA-512 | [SDKeyMaterialP521.json](../input/SDKeyMaterialP521.json) | `output/ecdsa-sd-2026-p521/` |

The `ecdsa-sd-2026` issuer keys are the P-384 and P-521 keys of the `ecdsa-2026` full disclosure test vectors. The HMAC key is the hash output length (32, 48 or 64 bytes). Signatures are 64, 96 or 132 bytes.

Run all steps with `npm run gen:sic`, or run them individually in this order (each takes `--suite` and `--example`, repeatable or comma separated; the defaults are all three suites and all of `wind`, `employ` and `prc`):

| Step | Script | Reads | Writes to `output/<suite>/<example>/` |
|:--|:--|:--|:--|
| 1. Add base proof | [AddBaseSteps.js](AddBaseSteps.js) | unsigned credential, mandatory pointers, the suite's key material | `addProofConfig.json`, `addProofConfigCanon.txt`, `addBaseTransform.json`, `addBaseDocCanon.json`, `addBaseDocHMACCanon.json`, `addHashData.json`, `addRawBaseSignatureInfo.json`, `addSignedSDBase.json` |
| 1a. Check pointers | [PointerCheck.js](PointerCheck.js) | unsigned credential, mandatory pointers | `addPointerValues.json` (the value each mandatory pointer selects) |
| 2. Derive proof | [DeriveSteps.js](DeriveSteps.js) | `addSignedSDBase.json`, selective pointers | `derivedRecoveredBaseData.json`, `derivedUnsignedReveal.json`, `derivedAdjSignatures.json`, `derivedDisclosureData.json`, `derivedRevealDocument.json` |
| 3. Verify base proof | [VerifyBaseSteps.js](VerifyBaseSteps.js) | `addSignedSDBase.json` | (console only) |
| 4. Verify derived proof | [VerifyDeriveSteps.js](VerifyDeriveSteps.js) | `derivedRevealDocument.json` | (console only) |

The two end results are `addSignedSDBase.json` (the issuer's signed base credential) and `derivedRevealDocument.json` (the holder's selectively disclosed credential). The other files are intermediate values for implementers to check their work against.

`addBaseDocCanon.json` and `addBaseDocHMACCanon.json` are for illustration only. They show the canonical N-Quads before and after the HMAC blank node relabeling, and are not inputs to any later step.

## Proof values

[proofValue.js](proofValue.js) implements the spec's `serializeBaseProofValue`, `parseBaseProofValue`, `serializeDerivedProofValue` and `parseDerivedProofValue`:

| Proof | Header bytes | CBOR components |
|:--|:--|:--|
| base | `0xd9 0x5d 0x00` | baseSignature, publicKey, hmacKey, signatures, mandatoryPointers |
| derived | `0xd9 0x5d 0x01` | baseSignature, publicKey, signatures, compressedLabelMap, mandatoryIndexes |

SIC uses the HMAC-based blank node label map (labels are base64url HMAC values), for both `ecdsa-sd-2023` and `ecdsa-sd-2026`. The other approaches use the shuffled label map. The derived proof's compressed label map values are the HMAC digests, so they are the hash output length.

All outputs are deterministic: ECDSA signatures here are deterministic, so regenerating gives byte-identical files.
