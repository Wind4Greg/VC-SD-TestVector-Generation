# SHoC keyed padding shuffle: summary of the draft changes

This draft carries out item 3 of the suggestions in [../leakage/LeakageAnalysis.md](../leakage/LeakageAnalysis.md) (w3c/vc-data-integrity#386). The plan for each approach is:

* **SIC:** keep the HMAC label map. No change is needed.
* **SHoC:** add the keyed padding shuffle described here.
* **BBS:** keep the sorted order and the shuffled label map. Document the leaks instead of changing the algorithms.

The changes are on two branches, both named `shoc-pad-shuffle`:

* **Test vectors:** this repository.
* **Spec:** VC-Data-Integrity, based on `main` at 821842f.

## Test vectors (this repository)

| File | What changed |
|---|---|
| [shuffle.js](shuffle.js) (new) | `ShuffleSD`: pads the leaves up to `treeSize` and orders them by keyed HMAC sort keys. It also produces the holder's `leafIndexes`, listed in the verifier's order, and the verifier's sort back into index order. |
| [../lib/labelMaps.js](../lib/labelMaps.js), [../lib/sdCommon.js](../lib/sdCommon.js) | An optional `totalLabels` pads the shuffled label map's ranks. Without it the labels are exactly as before, so SIC and BBS are unaffected. |
| [proofValue.js](proofValue.js) | The base proof gets a seventh component, `totalLabels`. The derived proof's `leafIndexes` must be distinct and within `treeSize`, but no longer ascending. |
| `AddBaseSteps.js`, `DeriveSteps.js`, `VerifyBaseSteps.js`, `VerifyDeriveSteps.js` | The issuer, the holder and both verifiers use the shuffle. |
| [../input/SHoCPadding.json](../input/SHoCPadding.json) | `treeSize` 32 and `totalLabels` 8. The `employ` example has 20 non-mandatory statements and 3 blank nodes. |
| [../tools/shocCheck.js](../tools/shocCheck.js), [../tools/exportQRSpec.js](../tools/exportQRSpec.js), [README.md](README.md) | New checks, `addShuffle.json` and `SHoCPadding.json` added to the export, and documentation. |

Results:

* **Tests:** `npm test`, `npm run check:shoc` (93 checks) and `npm run check:merkle` (114,400 checks) pass. The new checks include that swapping two `leafIndexes` makes root reconstruction fail.
* **Other outputs:** SIC and BBS outputs regenerate byte-identical.
* **Size:** in the `employ` example the subtree proof grows from 6 to 13 hashes, about 240 more bytes in the derived proof. This is because the disclosed leaves are scattered across the tree.
* **Labels:** the blank node labels become `b0`, `b2` and `b6`, out of a range of 0–7.

## Spec (VC-Data-Integrity)

* **New section `ShuffleSD`:** the algorithm, an informative note on why it is needed and what it costs, and an editor's note pointing to #386.
* **Updated algorithms:**
  * Create Base Proof;
  * TransformSD;
  * CreateDisclosureData;
  * MerkleizeSD;
  * SerializeBase-SHoC, ParseBase-SHoC, SerializeDerived-SHoC and ParseDerived-SHoC;
  * VerifyDerived-SHoC, including its order-stability note;
  * `createShuffledIdLabelMapFunction`.
* **Intro table:** the SHoC row is updated.
* **Build:** ReSpec builds the spec with errors and warnings treated as failures (`respec -e -w`).

## How it works

| Party | Steps |
|---|---|
| Issuer | 1. Pads the label ranks to `totalLabels`.<br>2. Pads the non-mandatory statements to `treeSize` leaves.<br>3. Orders all the leaves by `HMAC("statement" ‖ 0x00 ‖ N-Quad)` or `HMAC("dummy" ‖ 0x00 ‖ uint64be(j))`.<br>4. Carries `totalLabels` in the base proof. |
| Holder | 1. Recomputes the same order from the HMAC key.<br>2. Lists `leafIndexes` and the salts in the order in which the verifier will see the disclosed statements, which is sorted N-Quad order. |
| Verifier | 1. Hashes statement *i* with salt *i*.<br>2. Sorts the (leaf index, leaf hash) pairs by index.<br>3. Runs `VerifySubtreeProof` unchanged. |

All HMACs use the base proof's HMAC key and the cryptosuite's hash. Every tagged input starts with an ASCII tag and a 0x00 byte. As a result, no tagged input collides with another or with the label map's inputs, which are bare canonical labels such as `c14n3`.

## Design choices to discuss

1. **Dummy leaves hash an empty statement.** A dummy leaf hash is `H(0x00 ‖ salt)`. The analysis prototype ([../leakage/padAndShuffle.js](../leakage/padAndShuffle.js)) gave each dummy its own HMAC value instead. Using the empty statement saves one HMAC tag and some spec text. No real statement is empty, and a verifier only hashes presented statements, so a dummy can never be disclosed.
2. **`totalLabels` isn't signed**, the same as `hmacKey`. A wrong value only makes the holder's own derived proof fail.
3. **The header bytes stay `0x12`/`0x13`**, even though the base proof format changed. The spec already calls them tentative.
4. **Choosing the padding sizes.** The spec says issuers SHOULD fix `treeSize` and `totalLabels` per credential type or ecosystem profile. Values derived from a credential's own size would reveal that size. Setting both to the real counts gives a shuffle without padding.
5. **Sort order of the disclosed statements.** The holder sorts them the way di-sd-primitives' label replacement canonicalization does, by UTF-16 code units. That library's own comments say this should be Unicode code points.

## Not done yet

* The vc-di-quantum-resistant test vectors and text. To update the vectors, export with `node tools/exportQRSpec.js --out <spec repo>/testVectors`.
* A question that already exists, separate from this change: TransformSD and CreateDisclosureData choose the HMAC label map only for `ecdsa-sd-2023`. They should probably also cover `ecdsa-sd-2026`.
