## A concrete proposal

Since I opened this issue, the CFRG drafts that the optional features depend on have moved on:

- Blind BBS is at `draft-irtf-cfrg-bbs-blind-signatures-05`.
- Pseudonyms is now `draft-irtf-cfrg-bbs-per-verifier-linkability-05`.

In both, the operation signatures and the proof formats have changed. So every feature section, and every feature test vector, has to be redone whatever we decide here. Baseline proofs aren't affected. That makes now a cheap time to restructure. Here is a concrete proposal.

### 1. Signal the feature once, inside the proof value

- **Header bytes:** use `0xd9 0x5d 0x02` (base proof) and `0xd9 0x5d 0x03` (derived proof) for every `bbs-2023` proof, and retire `0x04` through `0x09`.
- **Baseline:** the CBOR component array stays exactly as it is today (five components), so baseline proofs and test vectors don't change at all.
- **Features:** a feature proof adds one final component, a CBOR map called `featureData`. It holds `featureOption` (a text string) plus the entries that feature defines.
- **Parsing:** five components means baseline. Six means read `featureOption` from `featureData`. An unknown `featureOption` raises a `PROOF_VERIFICATION_ERROR`.

Today the feature is signalled twice, by the header bytes and by the component list. The two already disagree: the text gives `0x06`/`0x07` for `pseudonym`, but the test vectors use `0x08`/`0x09` for both pseudonym features. And with the current approach, each new feature needs new header bytes plus edits to all four serialize/parse algorithms. Named map entries also make the feature's components self-describing, instead of depending on their position.

### 2. A fixed template that each feature fills in

Each optional feature gets one subsection that defines exactly these items:

| Item | What the feature defines |
|---|---|
| Name and operations | The `featureOption` value, the CFRG document, and the `api_id` |
| Pre-issuance | What the holder generates, what it sends to the issuer, and what it keeps |
| Issuance | Extra issuer inputs, the operation used instead of `Sign`, and the base proof's `featureData` entries |
| Holder receipt | The operation used instead of `Verify` to check the base proof, and any values the holder keeps from it |
| Derived proof | Extra holder inputs, the operation used instead of `ProofGen` and how its inputs map, and the derived proof's `featureData` entries |
| Verification | Extra verifier inputs and checks, and the operation used instead of `ProofVerify` and how its inputs map |

The core algorithms then need just one generic step each. For example, Base Proof Serialization would say: "If `featureOption` is `baseline`, compute `bbsSignature` using `Sign`; otherwise use the issuance operation of the feature named by `featureOption`." The serialize and parse functions would have no feature-specific branches. The Optional Feature Summary tables would become one table built from the feature subsections.

The "holder receipt" item fills a gap we have today. The core BBS draft (-15) now says the prover MUST verify the signature when it receives it, but our spec has no step where the holder checks a base proof. I'd add a generic "Verify Base Proof" holder step. Baseline would use `Verify`; the features would use `VerifyBlindSign` or `VerifyFinalizeWithNym`.

### 3. The current features, filled in against the current drafts

In the table below:

- `bbsHeader`, `bbsMessages` and `selectiveIndexes` are as in the baseline algorithms.
- "Issuer disclosures" means `DISCLOSE` at each index in `selectiveIndexes` and `HIDE` everywhere else.
- On the verifier side, the disclosed messages and `message_disclosures` are built from `selectiveIndexes` in the same way.

| Item | `anonymous_holder_binding` (Blind BBS -05) | `pseudonym` (Pseudonyms -05) |
|---|---|---|
| Pre-issuance | The holder picks `holderSecret`. It runs `Commit(blind_messages = [holderSecret])`, sends `commitment_with_proof`, and keeps `secret_prover_blind`. | The holder picks the vector `prover_nyms`, of length N. It runs `CommitWithNym(blind_messages = [], prover_nyms)`, sends `commitment_with_proof`, and keeps `secret_prover_blind`. |
| Issuance | `BlindSign(SK, PK, commitment_with_proof, bbsHeader, bbsMessages)`. Base `featureData`: nothing beyond `featureOption`. | The issuer picks `signer_nym_entropy` and runs `BlindSignWithNym(SK, PK, commitment_with_proof, N, signer_nym_entropy, bbsHeader, bbsMessages)`. Base `featureData`: `signerNymEntropy`. |
| Holder receipt | `VerifyBlindSign(…, blind_messages = [holderSecret], secret_prover_blind)` | `VerifyFinalizeWithNym(…)`, which outputs `nym_secrets`; the holder keeps them. |
| Derived proof | `BlindProofGen(…, bbsMessages, [holderSecret], issuer disclosures, [HIDE], secret_prover_blind)`. Derived `featureData`: `issuerKnownMessages` = `length(bbsMessages)`. | `ProofGenWithNym(…, nym_secrets, contextId, bbsMessages, [], issuer disclosures, [], secret_prover_blind)`, which outputs `(bbsProof, pseudonym)`. Derived `featureData`: `contextId`, `pseudonym`, `lengthNymVector` (N), and `issuerKnownMessages`. |
| Verification | `BlindProofVerify(PK, bbsProof, bbsHeader, ph, issuerKnownMessages, disclosed messages, message_disclosures)` | `ProofVerifyWithNym(PK, bbsProof, bbsHeader, ph, pseudonym, contextId, lengthNymVector, issuerKnownMessages, disclosed messages, message_disclosures)`. If the verifier chose the context, it also checks that `contextId` matches the one it expects. |

`holder_binding_pseudonym` is `pseudonym` with `blind_messages = [holderSecret]` and `blind_message_disclosures = [HIDE]`.

This also clears up several problems in the current text:

- **Holder inputs:** the derived proof steps refer to inputs that never reach Derived Proof Serialization.
- **Component counts:** the stated counts don't match the lists that follow them.
- **Table 4:** it omits `lengthBBSMessages`.
- **Renamed term:** `nym_domain` is now called `context_id` in the draft.

### 4. Open questions

1. **Holder binding with pseudonyms:** should `holder_binding_pseudonym` stay a separate `featureOption`? With the current drafts it differs from `pseudonym` only in `blind_messages`, so one subsection could cover both. But the verifier needs to know whether holder binding was enforced. So I'd keep two `featureOption` values, described in a single subsection.
2. **`contextId` in the proof:** should it be carried in the derived proof, as `nym_domain` is today, or supplied out of band? I'd carry it, because it's needed when the holder chooses the context. When the verifier chooses the context, the verifier compares the carried value with its own.
3. **The pseudonym vector length N:** the draft ties N to "limited everlasting unlinkability": pseudonyms stay unlinkable for up to N different contexts. I'd let the holder choose N, carry it as `lengthNymVector`, and use N = 1 in the test vectors to keep them small.
4. **Ciphersuite:** the spec only says the SHA-256 variant SHOULD be used. A verifier can't tell which ciphersuite a proof used, and the feature `api_id`s depend on it. I'd make SHA-256 a MUST for `bbs-2023`.

### 5. Future features

The two candidates in the issue description fit this template without touching the core algorithms:

- **Committed disclosure:** this needs `COMMIT` entries in the disclosure arrays, and it carries `add_zkp_info` in the derived `featureData`.
- **Device binding:** this adds holder inputs and a derived proof component of its own.

### Suggested PR sequence

1. References and editorial fixes, and removing the stale test vector files.
2. The structure: header bytes, `featureData`, the feature template, the generic steps, and the holder-receipt verification step.
3. Anonymous holder binding, against Blind BBS -05.
4. Pseudonyms, against `draft-irtf-cfrg-bbs-per-verifier-linkability-05`.
5. Regenerated test vectors.

PRs 3 to 5 depend on agreeing to the structure in PR 2, so comments on sections 1 and 2 matter most.
