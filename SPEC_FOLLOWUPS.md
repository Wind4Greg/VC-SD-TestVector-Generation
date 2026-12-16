# Spec follow-ups (loose ends)

Open items across the spec repositories that aren't tracked in [shoc/SPEC_ISSUES.md](shoc/SPEC_ISSUES.md) or [bbs/SPEC_ISSUES.md](bbs/SPEC_ISSUES.md). Last updated 2026-12-16. Done: w3c/vc-data-integrity#390 closed 2026-12-11 (fixed by #392); the leakage analysis links in #386 point to `main`; the `proofEncoding` rename (below).

## proofEncoding: `base64` → `base64url`

This comes from w3c/vc-di-quantum-resistant#53, question 1. The reply on 2026-12-07 promised two changes:

* rename the token in VC-DI and in the QR spec;
* define the `proofEncoding` values in one place in VC-DI.

| Item | Status | Next step |
|---|---|---|
| VC-DI: "Proof Encodings" section and the rename | Done: w3c/vc-data-integrity#394 merged 2026-12-16 (`5151aec`) | None |
| QR spec: set `proofEncoding` to `base64url`, and describe `proofValue` with the new section | Done: w3c/vc-di-quantum-resistant#66 merged 2026-12-14 | None |
| Close vc-di-quantum-resistant#53 | Question 1 is done | Answer question 2 (below) first, then close it |

## Unanswered questions

* **vc-di-quantum-resistant#53, question 2.** In the signed vectors, the issuer is a `did:key` starting `zDna…`, while `proof.verificationMethod` is the post-quantum `did:key:u…`. Is the difference intended? The 2026-12-07 reply only answered question 1. The authors are discussing fixes; wait for them. This is related to vc-di-quantum-resistant#56 (open): the bare-DID `verificationMethod` has no fragment, so it doesn't dereference to a verification method.

## Other

* **The TransformSD and CreateDisclosureData label map rule.** VC-DI picks the HMAC label map only when the cryptosuite is `ecdsa-sd-2023`. `ecdsa-sd-2026` also uses the HMAC label map (this repo's `sic/` vectors do), so the rule should probably cover it. Raise this as an issue, or include it in a related PR.
* **SHoC keyed padding shuffle** (branches `shoc-pad-shuffle`, for the 2026-12-14 meeting). After review, update the vc-di-quantum-resistant SHoC test vectors and text. To export the vectors, run `node tools/exportQRSpec.js --out <spec repo>/testVectors`. See [shoc/PAD_SHUFFLE_CHANGES.md](https://github.com/Wind4Greg/vc-sd-testvector-generation/blob/shoc-pad-shuffle/shoc/PAD_SHUFFLE_CHANGES.md), on that branch.
* **BBS.** Rewriting the paused feature scripts waits on feedback to w3c/vc-di-bbs#207. See [bbs/README.md](bbs/README.md).
