# BBS Spec Issues

Issues found in the CFRG BBS drafts while updating BBSLibrary, this repo's
BBS generator and vc-di-bbs, with draft issue text for filing upstream.

## 1. KeyGen `key_dst` default not covered by the test vectors

- **Spec:** BBS core, draft-irtf-cfrg-bbs-signatures-15 (repo `bbs-signature`, 140c3a2)
- **Status:** raised in [decentralized-identity/bbs-signature#352](https://github.com/decentralized-identity/bbs-signature/issues/352)
- **Impact:** low; only affects reproducing an SK from `key_material` across implementations
- **Local note:** BBSLibrary's `keyGen()` defaults to `api_id || "KEYGEN_DST_"`,
  not the spec's default. Fix once the issue settles.

### Issue text

**Title:** KeyGen: test vectors use a `key_dst` other than the default, and no vector covers the default

**Body:**

The KeyGen operation (Section "Secret Key") says:

```
- key_dst (OPTIONAL), an octet string representing the domain separation
                      tag. Defaults to the octet string
                      ciphersuite_id || "KEYGEN_DST_" if not supplied.
```

The key pair test vectors for both ciphersuites instead pass an explicit
`key_dst` "defined by `api_id || KEYGEN_DST_`". The fixtures' `keyDst` values
decode to:

- SHA-256: `BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_H2G_HM2S_KEYGEN_DST_`
- SHAKE-256: `BBS_BLS12381G1_XOF:SHAKE-256_SSWU_RO_H2G_HM2S_KEYGEN_DST_`

The default in the text, which is also the default in `tooling/keygen`
(`KEYGEN_DST`), is:

- SHA-256: `BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_KEYGEN_DST_`
- SHAKE-256: `BBS_BLS12381G1_XOF:SHAKE-256_SSWU_RO_KEYGEN_DST_`

This causes two problems:

1. **No vector checks the default.** An implementation that gets the default
   wrong still passes every test vector.
2. **The vectors look like the default.** Because the vectors' value differs
   from the default only by `H2G_HM2S_`, implementers can easily take it for
   the default. I made exactly this mistake in my own implementation: it
   defaults to `api_id || "KEYGEN_DST_"` and passes all the vectors.

Low impact: `key_dst` is only used by KeyGen, so this only affects
reproducing an SK from `key_material` across implementations. Signatures and
proofs are unaffected.

KeyGen is defined at the ciphersuite level, not per interface, so
`ciphersuite_id` looks like the right default. If so, I'd suggest one of the
following:

- **(a)** Change the key pair test vectors to omit `key_dst`, so they use the
  default `ciphersuite_id || "KEYGEN_DST_"`. This changes the vector SK and PK.
- **(b)** Keep the current vectors and add one vector per ciphersuite that
  uses the default `key_dst`. Also add a sentence explaining that the
  existing vectors deliberately supply a non-default `key_dst`.

If the intended default is actually `api_id || "KEYGEN_DST_"`, then the
KeyGen text and `tooling/keygen` need updating instead. KeyGen also doesn't
currently take `api_id` as an input or parameter.
