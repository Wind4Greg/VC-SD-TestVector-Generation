# Information Leakage in Selective Disclosure: Labels, Order, and Size

Draft analysis for [w3c/vc-data-integrity#386](https://github.com/w3c/vc-data-integrity/issues/386)
("Add Information Leakage in the Selective Disclosure Case to Threat Model").
The numbers below come from [`LeakageDemo.js`](LeakageDemo.js) in this folder.

## Summary

* The RDFC-1.0 canonical blank node labels and statement order depend on the
  whole credential, including the parts that are not disclosed. If these
  labels or positions are revealed, a verifier can tell credentials apart and
  can sometimes narrow down undisclosed values with a dictionary attack.
* Both HMAC-based label maps (the HMAC map in `ecdsa-sd-*`, the shuffled map
  in `bbs-2023` and SHoC) hide changes to undisclosed *values* that reach the
  order only through blank node labels.
* They do not hide values that reach the order directly. A property with
  several literal values is sorted by value. With absolute indexes (BBS,
  SHoC), the position of a disclosed value shows how many undisclosed values
  sort before it (section 3).
* Neither label map hides the *amount* of undisclosed data. How much leaks
  depends on the selective disclosure approach:
  * SIC: nothing in the derived proof carries the statement count. With the
    HMAC label map the blank node count is hidden as well.
  * SHoC: the signed leaf count is revealed exactly.
  * BBS: the message count is revealed exactly.
  * Shuffled label map, in any approach: the label ranks reveal information
    about the number of blank nodes.
* Padding works only when:
  * all the credentials being compared fall in the same bucket;
  * the dummy items are mixed into the order *uniformly*, with real and
    dummy items shuffled together. Appending dummies, or interleaving them
    with real items that keep their sorted order, still leaks.
  * the label ranks are padded separately.
  Padding costs derived-proof bytes. For SHoC a full shuffle also removes the
  locality that keeps subtree proofs small. The shuffle itself costs nothing
  extra in the derived proof.
* A prototype keyed padding shuffle, `padAndShuffle`, meets all three
  conditions. With it, the example credentials are indistinguishable to the
  verifier. It fits into the existing Data Integrity and bbs-2023 algorithms
  as a few added steps (section 6).
* For BBS, hiding undisclosed data and unlinkability pull in opposite
  directions. The disclosed indexes and labels are fixed at issuance, so
  they form a fingerprint that links presentations of one credential.
  * Every algorithmic mitigation tested makes that fingerprint more
    distinctive: a full shuffle (about 1 000×), a keyed order within nodes
    (4–20×), and wrapping values in objects (about 50×).
  * None of these is suitable as a mandatory part of BBS (section 7).
  * SHoC presentations are linkable anyway, so the shuffle costs SHoC
    nothing in linkability.
* Careful credential design can give BBS both properties: issuer-assigned
  IRIs that are the same for every holder, a fixed number of slots, and
  slots that do not depend on undisclosed values. In the example this hides
  undisclosed values and cuts the fingerprint from 48 to 2 (section 8).

## Glossary

**Statement.** Selective disclosure in Data Integrity works on a credential
converted from JSON-LD into a list of simple statements (RDF quads) of the
form *node, property, value*, for example "sail 3, size, 7.0". The holder
discloses or withholds individual statements.

**Node.** Each JSON object in the credential becomes a node, the thing
statements are about. In the sail example (variant A) there are six nodes:
the credential itself, the `credentialSubject` object, and the four sails.

**Blank node and blank node label.** A JSON object without an `id` still
needs a name so that its statements can refer to it. It gets a temporary name
called a *blank node label*, such as `_:c14n3`. In typical credentials many
of the objects, and often all of them, are blank nodes.

**Canonicalization (RDFC-1.0) and canonical labels.** Canonicalization
assigns the blank node labels `_:c14n0`, `_:c14n1`, … deterministically and
sorts the statements, so that issuer and verifier get the same list. Which
object gets which number is decided by hashing the object's content and its
neighbours. As a result the canonical labels, and the statement order that
follows from them, depend on all the data, including undisclosed data
(section 3).

**Label map.** To avoid revealing canonical labels, the issuer renames each
blank node using an HMAC keyed by a secret that is shared with the holder but
never with the verifier. The derived proof tells the verifier the issuer's
names for the disclosed blank nodes.

| Label map | How a node is renamed | Example | Used by |
|---|---|---|---|
| HMAC label map | The new name is the HMAC output itself | `_:u4YIOZn1MHES…` (long, random-looking) | `ecdsa-sd-2023`, `ecdsa-sd-2026` |
| Shuffled label map | All HMAC outputs are computed and sorted; each node is named by its position in that sorted list | `_:b0`, `_:b1`, … `_:b5` | `bbs-2023`, SHoC |

**Label rank.** The number after `b` in a shuffled-map label: the node's
position in the sorted list of HMAC values. With *n* blank nodes the ranks
are always exactly 0 through *n*−1, assigned in a random-looking way.
Because the ranks are consecutive, they leak size. If a disclosed node is
labelled `_:b6`, the credential has at least seven blank nodes, i.e., at
least seven objects, whether disclosed or not. Variant A (six nodes) never
produces a label above `b5`; variant C (seven nodes) can produce `b6`. The
HMAC label map has no such problem, because its labels carry no counting
information, but its long unique labels make presentations linkable.

**Padded ranks.** A possible fix (section 5): assign each blank node a
distinct number drawn at random from a larger fixed range, for example 0–15,
instead of exactly 0 to *n*−1. A label such as `_:b12` then no longer implies
at least 13 nodes.

**Mandatory statement.** A statement the issuer requires to be disclosed in
every presentation. In the demo these are the credential's type and its
`credentialSubject` link.

**SIC, SHoC, BBS.** The three selective disclosure approaches:
* *SIC* (Sign Individual Claims, `ecdsa-sd-*`) signs each statement
  separately.
* *SHoC* (Salted Hashes of Claims) signs the root of a Merkle tree of salted
  statement hashes; each statement is a *leaf*.
* *BBS* (`bbs-2023`) signs all statements at once as BBS *messages*.

**Absolute and relative indexes.** At signing time the issuer relabels the
blank nodes, sorts all the statements, and numbers them 0, 1, 2, …. A
statement's *absolute index* is its number in that complete list, which
includes the statements the holder later withholds. A *relative index* is a
statement's position among only the revealed statements. Which kind the
verifier sees is set by the selective disclosure approach, not by the label
map:

| Approach | Indexes the verifier sees | Why |
|---|---|---|
| SIC | Relative only | Each statement has its own signature and is checked on its own. The derived proof marks the mandatory statements by their positions among the revealed ones. |
| BBS | Absolute (BBS message indexes) | One signature covers the whole message list, and `ProofVerify` needs the slot each disclosed message came from. |
| SHoC | Absolute (Merkle leaf positions) | The path from a leaf to the root encodes the leaf's position. |

BBS and SHoC number only the non-mandatory statements. The mandatory
statements are covered separately: by the BBS header, or by the
`mandatoryHash` in SHoC. In the demo the credential's type and
`credentialSubject` statements are mandatory, so A has 16 non-mandatory
statements and C has 20.

Absolute indexes leak the amount of undisclosed data, whichever label map is
used. Both label maps put the nodes in a random order. But each node's
statements share its label, so they stay together in the sorted list. The
verifier sees where the disclosed statements fall, and so can count the
undisclosed statements that sort before or between them:

* **Gaps.** The gap between two disclosed groups is the total size of the
  undisclosed nodes sorted in between.
* **Range.** An index of 16 or more cannot occur in a credential with 16
  non-mandatory statements.
* **Offsets inside a node.** The `credentialSubject` node's `:sails` links
  are sorted by the labels of the sails they point to. So the disclosed
  link's offset inside that node is the number of sails sorted before the
  disclosed sail. The node's total length is the number of sails.

Undisclosed data stays hidden only when it all sorts after the last disclosed
statement. For variants A and C (section 2) the TVD of the absolute indexes
is about 0.67 under either label map (estimated from 20000 samples). If no
statement were mandatory, so that all 18 or 22 statements were indexed, it
would be exactly 17/21 ≈ 0.81. Relative indexes carry none of this
information.

**Named node and IRI.** A JSON object with an `id` becomes a *named node*,
identified by that IRI (for example `urn:example:sail:3`) rather than by a
blank node label. Canonicalization keeps IRIs as they are, so the issuer
controls them. Blank node labels written in the input (`"id": "_:s0"`) are
discarded and relabelled, so they cannot be used to fix the order.

**Fingerprint.** In BBS the message order is fixed when the credential is
signed, so every presentation of one credential that discloses the same
claims shows the same indexes and labels. That pattern can link the
presentations. Its strength is measured by how many equally likely
patterns there are across issuances: the more there are, the more
distinctive each one is.

**Verifier's view.** Everything the verifier receives in a presentation; see
section 1.

**TVD.** Total variation distance, the measure of leakage used here; see
section 1.

## 1. What "information leakage" means here

The intuitive notion is that *the verifier can infer something about a claim
that was not disclosed*. To make that testable we use the standard approach
from the structured and searchable encryption literature, a **leakage
profile**.

* **Verifier's view**: everything the verifier receives in a presentation:
  the revealed document, the derived proof (signatures, label map, indexes,
  counts, hashes, …) and the sizes of all of these.
* **Leakage profile** 𝓛: a function of the credential that states what the
  approach is *allowed* to reveal beyond the disclosed and mandatory claims,
  for example "the number of statements" or "nothing".
* **Information leakage** is anything the verifier can learn about the
  non-disclosed part of a credential beyond what follows from the disclosed
  claims and 𝓛. This covers values, the existence of statements and their
  number.
* An approach **meets its leakage profile** if, for any two credentials with
  the same disclosed claims and the same value of 𝓛, a verifier cannot
  distinguish their presentations (*indistinguishability*). Equivalently,
  the verifier's view can be simulated from the disclosed claims and 𝓛.

How the two notions relate:

* Indistinguishability implies "no inference". Any way of inferring an
  undisclosed property gives a way to tell apart two credentials that differ
  in that property.
* The inference notion covers more than values. "This holder has another
  item they did not show" is an inference about undisclosed data.
* The verifier is assumed to know the credential's schema and context. This
  prior knowledge is what makes dictionary attacks possible.
* Leakage is quantified with the total variation distance (TVD), defined in
  the next subsection.

### Measuring leakage: total variation distance (TVD)

The **total variation distance** measures how different two probability
distributions are. Here they are the distributions of what a verifier sees
for credential A and for credential C:

  TVD(P, Q) = ½ · Σₓ |P(x) − Q(x)|

That is, for every possible observation x, take the gap between how often it
occurs under A and how often under C, add up the gaps, and halve the total.

* **0**: the distributions are identical, and nothing the verifier sees
  helps it tell A from C.
* **1**: the distributions never overlap, and every observation reveals
  which credential it came from, as with an unpadded message count.

TVD ties directly to guessing. If A and C are equally likely beforehand, the
best possible strategy for guessing which one a presentation came from is
right with probability (1 + TVD)/2:

| TVD | Best guess accuracy |
|---|---|
| 0 | 50% (a coin flip) |
| 0.28 (shuffled label ranks, A vs C) | 64% |
| 0.67 (absolute indexes as in BBS and SHoC, either label map, A vs C) | 83% |
| 1 | 100% |

The demo only has samples, not the exact probabilities, so it estimates TVD
from observed frequencies. Two caveats follow:

* **The estimate is above zero even for identical distributions.** The
  tables therefore include an *A vs A′* column, which compares two
  independent samples of A and shows the noise floor. A result is meaningful
  only when it is clearly above that floor.
* **In section 5 the estimates are lower bounds.** There the TVD is computed
  on summary features of the view, such as the maximum disclosed position.
  Summarizing can only discard information, so the TVD of the full view is at
  least as large.

### Related but separate properties

* **Linkability**: telling whether two presentations come from the same
  credential. HMAC labels allow perfect linkage while leaking nothing about
  undisclosed content. SIC presentations are linkable through their
  signatures in any case.
* **Holder choice**: *which* claims the holder chooses to disclose can itself
  say something. This lies outside the cryptosuites and is not analyzed here.

## 2. The experiment

The demo uses the windsurf-sail credential from the
[vc-di-bbs data leakage section](https://w3c.github.io/vc-di-bbs/#selective-disclosure-and-data-leakage).
The holder always discloses the same claim, the 7.8 sail. The credential
type and `credentialSubject` statements are treated as mandatory.

The vc-di-bbs example also discusses disclosing the 7.0 sail. In JSON, `7.0`
is the integer 7, which canonicalizes as `"7"^^xsd:integer`, and the demo's
selection only matches the 7.8 sail. All the results here are for disclosing
the 7.8 sail.

| Variant | Credential | Statements | Blank nodes |
|---|---|---|---|
| A | sails 5.5, 6.1, 7.0, 7.8; 6.1 sail year 2023 | 18 | 6 |
| B | as A, but the undisclosed 6.1 sail year is 2022 | 18 | 6 |
| C | as A, plus an undisclosed 4.7 sail | 22 | 7 |

* **A vs B** asks whether a change of an undisclosed *value* leaks.
* **A vs C** asks whether a change in the *amount* of undisclosed data leaks.
* **A vs A′** compares two independent samples of A and gives the
  sampling-noise floor.

Each trial uses a fresh HMAC key, which models a fresh issuance. The runs
below used 5000 trials per variant and SHA-256 unless stated otherwise.

What the verifier sees depends on the approach:

| Approach | Positions revealed | Counts revealed |
|---|---|---|
| SIC (`ecdsa-sd-*`) | only relative indexes of the mandatory statements among the revealed ones | none |
| SHoC | absolute leaf positions of the disclosed non-mandatory statements | signed leaf count (non-mandatory statements) |
| BBS (`bbs-2023`) | absolute message indexes of the disclosed non-mandatory statements | message count (non-mandatory statements) |

In every approach the verifier also receives the label map, i.e., the
issuer's labels for the disclosed blank nodes.

## 3. Canonical labels and order depend on the content

This is stated in [RDF-CANON §6 Privacy Considerations](https://www.w3.org/TR/rdf-canon/#privacy-considerations):
"the canonical labels and the sorted order of quads" correlate with the input
dataset. That section leaves the post-processing to Data Integrity.

**Raw labels (no cryptosuite uses these).** A and B produce the same
disclosed claims but different views. The `credentialSubject` node is
`_:c14n4` in A and `_:c14n5` in B. The disclosed `sails` link is at index 11
in A and 14 in B (counting all statements).

**Dictionary attack.** The secret is the 6.1 sail's year, 2023. The verifier
recomputes the view for every candidate year from 2000 to 2026 and keeps the
candidates that match:

| RDFC hash | Label map only (SIC) | Labels and positions (BBS/SHoC) |
|---|---|---|
| SHA-256 | 8 of 27 years | 8 of 27 years |
| SHA-384 | 22 of 27 years | 22 of 27 years |

The leak is real but uneven. How much it narrows the value depends on how the
hash happens to split the candidates.

**With HMAC-based label maps** the verifier cannot recompute labels without
the key, so the dictionary attack fails. Over 5000 fresh keys:

| What the verifier observes | Label map | Where it occurs | A vs A′ | A vs B | A vs C |
|---|---|---|---|---|---|
| Labels only | HMAC | SIC (`ecdsa-sd-*`) | n/a | n/a | n/a |
| Labels only (ranks) | Shuffled | SIC with the shuffled map | 0.017 | 0.022 | **0.287** |
| Absolute indexes | Shuffled | BBS, SHoC | 0.029 | 0.029 | **0.667** |
| Absolute indexes | HMAC | none; a control | 0.033 | 0.035 | **0.673** |

* **HMAC labels only.** No TVD is given. The labels are fresh random strings
  for every key, so no two samples match, and the estimate is 1 even for
  A vs A′. Their distribution is the same for every credential, so they leak
  nothing about undisclosed data. They do make presentations of one
  credential linkable.
* **Undisclosed values.** A change of an undisclosed value is hidden in
  every row: A vs B is at the noise floor.
* **Size.** A change in size is not hidden once label ranks or absolute
  indexes are visible.
* **The two absolute-index rows match.** Both label maps put the nodes in a
  uniformly random order, so the TVD is the same for both, about 0.67. The
  leak comes from revealing absolute indexes, not from either label map (see
  *Absolute and relative indexes* in the glossary). No cryptosuite pairs the
  HMAC map with absolute indexes; the row is there to show this.

### Multi-valued literal properties

Label maps rename blank nodes only. Literal values stay as they are, and
canonicalization sorts the statements of a node that share a property by
their values. So a property with several literal values, such as a list of
skills, is ordered by those values.

Section 7 of the demo adds a `skills` property to the credential. The holder
discloses the 7.8 sail and the skill `slalom`. The two credentials have the
same size (21 statements) and differ only in undisclosed values:

| Credential | Skills | Undisclosed skills sorting before `slalom` |
|---|---|---|
| X | foil, freestyle, slalom | 2 |
| Y | slalom, wave, wingfoil | 0 |

TVD, X vs Y, shuffled label map, 5000 trials (SHA-384 gave the same
picture):

| Order of the signed statements | Observable | X vs X′ | X vs Y |
|---|---|---|---|
| Sorted (BBS and SHoC today) | all disclosed positions | 0.040 | **1.000** |
| Sorted (BBS and SHoC today) | max position | 0.010 | **0.509** |
| Keyed shuffle (`padAndShuffle`, no padding) | max / min position, adjacent pairs | ≤ 0.021 | ≤ 0.026 |

(For the keyed shuffle, the TVD on all disclosed positions is about 0.71 for
both X vs X′ and X vs Y. That is sampling noise from the large number of
possible outcomes, so the table shows the scalar features.)

The verifier can tell X from Y every time. In the sorted order:

1. The disclosed sail's position gives the sizes of the nodes that sort
   before it: three statements per sail, plus seven for the
   `credentialSubject` node if it comes first. Every combination gives a
   different total.
2. This, together with the disclosed `sails` link, fixes where the
   `credentialSubject` node starts.
3. The offset of `slalom` within that node then gives the exact number of
   undisclosed skills that sort before it.

The verifier learns something about undisclosed *values* (here, how many
skills come alphabetically before `slalom`) even though the credentials have
the same size and a label map is in use.

* **Mitigation.** A keyed statement shuffle orders statements independently
  of their values, which removes the leak (section 6), even without padding.
* **Approaches not affected.** SIC reveals no absolute indexes, so it is not
  affected.
* **Named nodes.** Giving the node that holds the property an IRI does not
  help, because the leak does not involve labels. Giving each *value* its
  own IRI-identified object, in slots that do not depend on the values,
  does help (section 8).

## 4. Credential size leakage by approach

| Approach | Leakage profile 𝓛 beyond the disclosed and mandatory claims (unpadded) |
|---|---|
| SIC + HMAC label map | nothing found |
| SIC + shuffled label map | blank node count (through the label ranks) |
| SHoC + shuffled label map | exact non-mandatory statement count (signed leaf count), positions that depend on node sizes, the order of disclosed literal values among undisclosed values of the same property, blank node count |
| BBS + shuffled label map | exact non-mandatory statement count (message count), positions that depend on node sizes, the order of disclosed literal values among undisclosed values of the same property, blank node count |
| Raw RDFC labels | essentially arbitrary content (section 3) |

Notes:

* **SHoC.** Data Integrity requires the leaf count to be signed and sent,
  because the verifier must not infer the tree size (see
  [Merkle Tree Proofs](https://w3c.github.io/vc-data-integrity/#merkle-tree-proofs)).
  The tree shape follows from that count.
* **BBS.** The message count is inherent to the scheme. With the BLS12-381
  ciphersuites the proof carries one 32-byte scalar per undisclosed message,
  about 272 + 32·U bytes, where U is the number of undisclosed messages.
  [CFRG-BBS](https://datatracker.ietf.org/doc/draft-irtf-cfrg-bbs-signatures/)
  and vc-di-bbs recommend padding the number of messages.

## 5. Padding experiments (BBS and SHoC)

Dummy messages or leaves are added up to a bucket size and placed in one of
three ways:

* **append**: the issuer's sorted order, with the dummies after the real
  items.
* **interleave**: the issuer's sorted order, with the dummies at uniformly
  random positions.
* **shuffle**: real and dummy items together in a uniformly random, keyed
  order.

Buckets used:

* **pow2**: the next power of two.
* **fixed32**: a fixed size of 32.

In this example both approaches sign the non-mandatory statements: 16 for A
and 20 for C (BBS messages or SHoC leaves).

The TVD is estimated on scalar features of the view (count, maximum and
minimum disclosed position, and adjacent disclosed pairs), so it is a
*lower bound* on how distinguishable the full view is. The table shows the
strongest feature. The size column is the part of the derived proof that
depends on undisclosed data:

* BBS: 272 + 32·U bytes;
* SHoC: subtree proof hashes × 32 bytes, excluding salts and the signature.

| Approach / bucket / placement | Strongest feature | A vs A′ | A vs C | Size A / C (bytes) |
|---|---|---|---|---|
| BBS / none | count | 0.000 | **1.000** | 656 / 784 |
| BBS / pow2 / any | count | 0.000 | **1.000** | 656 / 1168 |
| BBS / fixed32 / append | max position | 0.017 | **0.579** | 1168 / 1168 |
| BBS / fixed32 / interleave | adjacent pairs | 0.022 | **0.128** | 1168 / 1168 |
| BBS / fixed32 / shuffle | (none above noise) | ≈ 0.01 | ≈ 0.01 | 1168 / 1168 |
| SHoC / none | count | 0.000 | **1.000** | 150 / 179 |
| SHoC / pow2 / any | count | 0.000 | **1.000** | 150–206 / 206–319 |
| SHoC / fixed32 / append | max position | 0.017 | **0.579** | 182 / 206 |
| SHoC / fixed32 / interleave | adjacent pairs | 0.006 | **0.126** | 256 / 245 |
| SHoC / fixed32 / shuffle | (none above noise) | 0.007 | 0.029 | 319 / 320 |

Label ranks (shuffled label map), maximum disclosed rank:

| Ranks | A vs A′ | A vs C |
|---|---|---|
| ranks 0..n−1 (current shuffled map) | 0.009 | **0.287** |
| padded: distinct random values in 0..15 | 0.028 | 0.023 |

Observations:

1. **Padding has to cover every credential that should look alike.**
   Power-of-two buckets put A (16) and C (20) in different buckets, so the
   count still separates them, for BBS and SHoC alike. A bucket is effectively part of 𝓛:
   padding replaces "exact count" with "bucket", nothing more.
2. **Where the dummies go matters.**
   * *Appending* leaves the disclosed positions bounded by the real count.
   * *Interleaving* still leaks, because the real statements keep their
     sorted order and each node's statements stay together; the number of
     adjacent disclosed positions gives this away.
   * Only a *full shuffle* removes it. In theory, the disclosed positions are
     then a uniformly random subset of the bucket, independent of the real
     count, so they reveal only the bucket and the number disclosed.
3. **A full shuffle has protocol consequences.**
   * Today the verifier pairs the revealed statements with indexes by
     sorting both, which works because the issuer's order is a sorted order.
     After a shuffle that no longer works. The fix costs nothing: the holder
     lists the indexes in the order the verifier will sort the revealed
     statements, instead of in ascending order (section 6). An earlier
     version of this analysis wrongly estimated k·log₂k extra bits.
   * For SHoC, a shuffle scatters the disclosed leaves across the tree. That
     enlarges the subtree proof (about 180 → 320 bytes here), because
     locality is what keeps Merkle proofs small.
4. **Padding statements does not hide the blank node count.** The shuffled
   label map's ranks need their own padding. Drawing distinct values from a
   padded range, which is equivalent to adding dummy blank nodes before
   ranking, removes this leak at the cost of slightly larger integers in the
   compressed label map.
5. **Cost.** BBS padding costs 32 bytes per dummy in *every* presentation
   (656 → 1168 bytes for A here). SHoC padding is cheap unless it is combined
   with a shuffle.
6. **Which layer to pad at.** The experiment pads at the cryptographic layer
   (dummy messages or leaves). Padding at the data layer (dummy claims in the
   credential) would also change the blank node count and the canonical
   form, and those dummies would have to be indistinguishable from real
   claims under the schema the verifier knows.

## 6. A keyed padding shuffle (prototype)

[`padAndShuffle.js`](padAndShuffle.js) prototypes a primitive that BBS and
SHoC could share. Section 6 of the demo runs it.

### The algorithm

Inputs: the HMAC key already in the base proof, the hash function, the list
of non-mandatory statements (after blank node relabelling), and `totalSize`.

1. If `totalSize` is smaller than the number of statements *n*, return an
   error. Setting `totalSize` = *n* gives a shuffle without padding.
2. Give each real statement the sort key
   `HMAC(key, "statement" ‖ 0x00 ‖ nquad)`. Give each dummy *j* (for *j* from
   0 to `totalSize` − *n* − 1) the sort key
   `HMAC(key, "dummy-order" ‖ 0x00 ‖ j)`.
3. Sort all items by sort key. This is a keyed pseudorandom permutation that
   the holder can recompute from the credential and the key.
4. Dummy *j* carries the value `HMAC(key, "dummy-value" ‖ 0x00 ‖ j)`: the
   octets of a BBS message, or the statement input to a SHoC leaf hash.
   Undisclosed messages and leaves are never shown to the verifier, so
   derived values cannot be told apart from real ones.

The tags and the 0x00 byte separate the uses of the key. The existing label
map input, the bare canonical label `c14nX`, cannot collide with them,
because canonical labels contain no 0x00 byte.

Two companion functions:

* **Padded shuffled label map.** Rank the real labels' HMAC values together
  with `totalLabels` − *n* dummy values
  `HMAC(key, "dummy-bnode" ‖ 0x00 ‖ j)`. The ranks then fall in
  0..`totalLabels` − 1 and no longer bound the number of blank nodes.
* **Index pairing.** The holder lists the disclosed indexes in the order the
  verifier will sort the revealed statements. The verifier pairs its sorted
  statements with the indexes in the order received, then sorts the pairs by
  index. The derived proof does not grow.

### Results (SHA-256, 5000 trials)

The demo checked 800 arrangements. In each, the holder recomputed the
issuer's order and dummies from the key, and the verifier paired every
revealed statement with its issuer position.

| Approach / total size | A vs A′ | A vs B | A vs C | Size A / C (bytes) |
|---|---|---|---|---|
| BBS / shuffle only | 0.000 | 0.000 | **1.000** (count) | 656 / 784 |
| BBS / padded to 32 | 0.030 | 0.034 | 0.041 | 1168 / 1168 |
| SHoC / shuffle only | 0.000 | 0.000 | **1.000** (count) | 206 / 244 |
| SHoC / padded to 32 | 0.030 | 0.034 | 0.041 | 320 / 319 |
| Padded label ranks (16 slots) | 0.029 | 0.024 | 0.035 | — |

* Shuffling without padding hides value changes and removes the effects of
  sorted order (gaps, contiguity, offsets, and the multi-valued literal leak
  in section 3), but the count remains.
* Padding to 32 with padded ranks puts every observable at the noise floor.
  A run with SHA-384 (48-byte hashes, so larger SHoC proofs) gave the same
  result.

### Where it fits in the algorithms

Mandatory statements are not padded or shuffled. They are always disclosed,
so their count is known anyway.

**Create base proof** (DI Create Base Proof; bbs-2023 Create Base Proof):

* In TransformSD, for the SHoC and BBS approaches, use the padded shuffled
  label map instead of `createShuffledIdLabelMapFunction`.
* After TransformSD has separated `mandatory` from `nonMandatory`, replace
  `nonMandatory` with the output of `padAndShuffle`.
* Everything downstream then works on the padded list:
  * SHoC: MerkleizeSD sets `treeSize` to the padded count, and salts and
    leaves are computed by position as today.
  * BBS: the `bbsMessages` are the padded list.
* `totalSize` and `totalLabels` are issuer inputs, best fixed per credential
  type or by an ecosystem profile rather than per credential. The holder needs
  both to recompute the list:
  * SHoC already carries `treeSize` in the base proof.
  * bbs-2023 would need to carry them, or derive them from a policy
    identifier.

**Create derived proof** (DI Add Derived Proof and CreateDisclosureData;
bbs-2023 Add Derived Proof):

* In CreateDisclosureData, recompute the padded, shuffled list from the HMAC
  key, using the same label map as at issuance.
* `selectiveIndexes` become positions in that list, listed in the verifier's
  sorted order rather than ascending.
* Steps that need the full list use the padded one:
  * BBS `ProofGen` takes all messages, dummies included.
  * SHoC computes leaf hashes and `CreateSubtreeProof` over all
    `treeSize` leaves.

**Verify derived proof** (DI CreateVerifyData; bbs-2023 Verify Derived
Proof):

* Pair the verifier's sorted non-mandatory statements with
  `selectiveIndexes` in the order received, and sort the pairs by index
  before BBS `ProofVerify` or `VerifySubtreeProof`. For SHoC, compute each
  leaf hash with its salt before sorting, because the salts arrive in the
  same order as the indexes. This is the only change for the verifier.
* Nothing else changes, because the shuffled labels are already just
  numbers.

**SIC.** No change is needed. Its derived proof carries no absolute indexes
or counts, and its HMAC label map carries no ranks.

### Worked example: SHoC subtree proofs after a shuffle

The Merkle tree algorithms do not change. The shuffle only decides which
statement goes in which leaf *slot*. The tree is built over slots 0 to
`treeSize`−1, so the verifier only needs each revealed statement's slot. The
derived proof already carries that in `leafIndexes`; only the order in which
they are listed changes.

| Party | Knows the shuffle? | How it gets the order |
|---|---|---|
| Issuer | Yes | Computes it from the HMAC key (`padAndShuffle`) |
| Holder | Yes | Receives the HMAC key in the base proof and recomputes the same order |
| Verifier | No | Canonicalizes the revealed document, which gives the revealed statements in sorted order, and uses the indexes in the derived proof |

Take five real statements s0 to s4 (in sorted order), padded to
`treeSize` = 8 with three dummies d0 to d2, and suppose the keyed shuffle
gives:

```text
slot:   0    1    2    3    4    5    6    7
item:   d1   s3   s0   d0   s4   s1   d2   s2
```

**Issuer.** It computes the eight leaf hashes in slot order, each from the
slot's salt and the statement or dummy value in that slot. It builds the root
with MTH and signs it, as today.

**Holder**, revealing s1 and s3:

1. It recomputes the shuffle, so it knows that s1 is in slot 5 and s3 in
   slot 1.
2. It runs `CreateSubtreeProof(8, [1, 5], leafHashes)` over all eight leaf
   hashes, with the indexes ascending as today. Dummies are never disclosed,
   so they are absorbed into the hashes of undisclosed subtrees. The proof is
   `[Leaf0, N_2_4, Leaf4, N_6_8]`.
3. The one new step: in the derived proof it lists the indexes in the order
   in which the verifier will see the statements. That is sorted order, s1
   then s3, so it sends `leafIndexes` = `[5, 1]` rather than `[1, 5]`
   (`indexesForVerifier`). The salts follow the same order:
   `[salt5, salt1]`.

**Verifier:**

1. It canonicalizes the revealed document and gets the sorted statements
   `[s1, s3]`.
2. It pairs them by position with what it received:
   * s1 with index 5 and salt5, giving leaf hash h5;
   * s3 with index 1 and salt1, giving leaf hash h1.
3. It sorts the pairs by index: `[(1, h1), (5, h5)]` (`pairWithIndexes`).
4. It runs `VerifySubtreeProof(8, [1, 5], [h1, h5], proof)` unchanged. The
   walk splits 8 into 4 + 4, then 2 + 2, then 1 + 1, and takes `Leaf0`,
   `N_2_4`, `Leaf4` and `N_6_8` from the proof in that order. It recomputes
   the root and checks the signature against it.

**The order is binding.** The order of the indexes states which statement
sits in which slot. If the holder pairs a statement with the wrong slot, that
slot gets the wrong leaf hash, the reconstructed root does not match the
signed one, and verification fails. This costs no extra bytes: it is the same
*k* indexes, in a different order.

**Scattering costs proof size.** Without the shuffle the same five
statements fill a 5-leaf tree, with s1 and s3 at slots 1 and 3. Disclosing
them needs `[Leaf0, Leaf2, Leaf4]`, three hashes instead of four. Sorted
order keeps related statements next to each other, so they share subtrees.
The shuffle breaks that up, which is where the larger SHoC proofs in the
results above come from. The padding itself adds little, because the dummies
only ever sit inside undisclosed subtrees.

### Open design points

* **The `treeSize` policy bound.** DI requires a configured upper bound on
  `treeSize`. Padding raises `treeSize`, so the bound has to allow for the
  padded size.
* **The cost of a fixed bucket.** BBS pays 32 bytes per dummy in every
  presentation. SHoC pays in subtree proof size because of the scattering.
  A per-type bucket keeps the cost predictable.
* **Size versus ordering.** Whether to shuffle without padding: it removes
  the leaks that come from sorted order, including the multi-valued literal
  leak, at almost no cost, but SHoC subtree proofs still grow.
* **BBS unlinkability.** For BBS a shuffle makes the disclosure fingerprint
  far more distinctive (section 7). It fits SHoC, whose presentations are
  linkable anyway, but it should not be mandatory for BBS.

## 7. Unlinkability: the BBS disclosure fingerprint

BBS is meant to make presentations unlinkable. But the message order is
fixed when the credential is signed, so every presentation of a credential
that discloses the same claims shows the same disclosed indexes and the
same labels. That pattern is a fingerprint. vc-di-bbs discusses it as the
C(n, k) linkage argument.

Section 8 of the demo measures how distinctive the fingerprint is across
independent issuances of the same credential shape (variant A, disclosing
the 7.8 sail: 4 of 16 messages). The measure is the collision probability
*p*, the chance that two issuances show the same fingerprint. *1/p* is the
effective number of equally likely fingerprints; the larger it is, the
easier it is to link presentations. *p* is estimated without bias from the
number of equal pairs.

| Order of the BBS messages | Fingerprint | Effective set | Bits | Uniform C(N, k) |
|---|---|---|---|---|
| Sorted order, shuffled label map (today) | indexes | 20 | 4.3 | |
| | indexes + labels | 48 | 5.6 | |
| `padAndShuffle`, no padding | indexes | 1 825 | 10.8 | 1 820 |
| | indexes + labels | 57 066 | 15.8 | |
| `padAndShuffle` to 32, padded ranks | indexes | 36 975 | 15.2 | 35 960 |
| | indexes + labels | ≈ 8.7 million | ≈ 23 | |

The last value comes from a run with 20 000 issuances. It agrees with
C(32, 4) × 16 × 15 ≈ 8.6 million, the number of index sets times the
possible padded ranks of the two disclosed blank nodes.

* **Today.** The shuffled label map randomizes only the *node* order, and
  each node's statements stay together, so only a few dozen patterns occur.
* **A statement-level shuffle** spreads the indexes uniformly over
  C(N, k), the most distinctive they can be. Padding and padded ranks
  enlarge the space further.

### Orders in between

Section 9 of the demo tests two ways to remove the multi-valued literal leak
(section 3) while staying closer to today's order. Credential X lists its
skills as literals; the wrapped version gives each skill its own object.

| Order of the BBS messages | X vs X′ | X vs Y (literal leak) | A vs C (size) | Fingerprint A | Fingerprint X |
|---|---|---|---|---|---|
| Sorted (today) | 0.03 | **1.00** | 0.65 | 48 | 48 |
| Keyed order within each node (`shuffleWithinNodes`) | 0.14 | 0.15 | 0.66 | 181 | 949 |
| Full shuffle, no padding | 0.70 | 0.70 | 0.70 | 57 066 | 328 882 |
| Sorted, each skill wrapped in an object | 0.23 | 0.24 | — | — | 2 315 |

The TVDs are on all disclosed positions, and X vs X′ is the noise floor for
each row.

* **Keyed order within each node.** Nodes keep their sorted order and stay
  together; only the statements inside a node are ordered by an HMAC. This
  removes the literal leak, but the disclosed statements' offsets inside
  their node become independent random values, which grows the fingerprint
  (about 4× for A and 20× for X).
* **Wrapping each value in an object** (`{"name": "slalom"}`) needs no
  algorithm change and also removes the literal leak. But the disclosed
  value's node then gets a random rank too, so the fingerprint grows about
  50× for X.
* **Neither changes the size leak.**

The pattern behind all these results: each mitigation hides undisclosed
content by making the disclosed positions depend on per-issuance randomness
instead of on content. Per-issuance randomness is exactly what a
fingerprint is made of. Today's shuffled label map already makes this trade
at the node level.

## 8. Credential design for unlinkability

BBS can have both properties only if the disclosed positions and labels
are *the same for every holder*. That is a matter of credential design, not
of the cryptosuite. Canonicalization keeps IRIs as they are. If every
holder's credential uses the same issuer-assigned IRIs in the same slots,
the statements about those nodes sort the same way for everyone. Blank node
labels written in the input do not help, because canonicalization discards
them.

Section 10 of the demo gives each sail an IRI (`urn:example:sail:0` …
`urn:example:sail:3`) and, in some variants, each skill too. It uses
today's sorted order and shuffled label map.

| Comparison | TVD |
|---|---|
| FA vs FA′ (noise floor) | 0.002 |
| FA vs FB: an undisclosed value changes | 0.017 |
| FA vs FC: one more undisclosed sail (5 slots instead of 4) | **1.000** |
| Skills X vs Y, slots assigned in alphabetical order | **1.000** |
| Skills X vs Y, slots that do not depend on the values | 0.001 |

| Fingerprint (indexes + labels or IRIs) | Effective set |
|---|---|
| A, blank nodes (today) | 48 |
| FA, common IRIs | 2 |
| FA with skills, common IRIs | 2 |
| Unique IRIs (`urn:uuid:…`), 1 000 credentials | > 499 500 (every one distinct) |

The remaining fingerprint of 2 is the rank of the one remaining blank node,
the `credentialSubject` object.

Design rules this suggests for credentials that need BBS unlinkability:

1. **Use issuer-assigned IRIs that are the same for every holder** for the
   objects that might be disclosed. IRIs unique to a credential, such as
   `urn:uuid:…`, make every presentation linkable.
2. **Fix the number of slots.** An extra item moves the disclosed item to
   another slot, and both its IRI and its positions show it. Credentials
   with fewer items need dummy entries, which is padding at the data layer.
3. **Assign slots independently of undisclosed values.** Slots in
   alphabetical order put the disclosed value's rank into its IRI, which is
   the literal leak again.
4. **Avoid multi-valued literal properties** whose values may be disclosed
   one at a time. Use one slot (an IRI-identified object) per value
   instead.
5. **Keep the remaining blank nodes few**, because their ranks are part of
   the fingerprint.

These rules come from one small example. They show what has to hold, not
that it is easy: fixed slots suit credentials with a regular structure
better than free-form ones.

## 9. What the specifications say today

| Specification | Status |
|---|---|
| RDF-CANON §6 | States that labels and order correlate with the input; defers the details to Data Integrity. |
| vc-di-bbs, "Selective Disclosure and Data Leakage" | Explicit explanation with an example. Covers the HMAC mitigation, the trade-off of the shuffled map, the C(n, k) linkage argument, and BBS message-count padding. Informative. |
| vc-data-integrity | Only implied: a note under `createHmacIdLabelMapFunction` refers to "minimizing unrevealed data leakage". SHoC "can leak information about the total number of signed claims". Privacy Considerations says nothing about labels, order, or padding, even though RDF-CANON points there. |
| vc-di-ecdsa | Only informative test-vector prose ("to avoid potential information leakage from the blank node id ordering"). |
| vc-di-quantum-resistant | No discussion of label or order leakage, or of size. |

## 10. Suggestions and open questions for the group

1. Add a leakage-profile framing to the Data Integrity threat model, and have
   each selective disclosure approach state its 𝓛, unpadded and padded.
2. Move the explanation of label and order leakage from vc-di-bbs into Data
   Integrity, where RDF-CANON already points, and reference it from the
   cryptosuites.
3. SHoC: consider the keyed shuffle from section 6, with optional padding
   to an issuer-chosen total size. SHoC is not yet standardized, so this
   breaks nothing, and SHoC presentations are linkable anyway.
4. BBS: make no ordering change mandatory. Every mitigation tested makes the
   disclosure fingerprint more distinctive (section 7). Instead:
   * document the size and literal-order leaks and the trade-off in the
     privacy considerations;
   * give credential design guidance for unlinkability (section 8).
5. Appending dummies does not hide the count, and dummies interleaved with
   statements that keep their sorted order still leak; any padding needs a
   full shuffle.
6. The label-map choice for each approach (HMAC map for SIC; shuffled map
   for SHoC and BBS) matches these results. SIC loses nothing in linkability
   by using the HMAC map, and gains the fact that the blank node count is
   hidden. None of the suggestions above adds a label map.

## 11. Limitations

* One small credential and one disclosure choice. The numbers illustrate the
  mechanisms; they do not measure real credentials.
* The TVD on scalar features is a lower bound on distinguishability. An
  "≈ noise" result is evidence, not a proof. The full-shuffle result is
  supported by the argument in section 5, observation 2.
* The verifier is the only adversary considered. A verifier colluding with
  the issuer, timing, and transport sizes are out of scope.
* The SHoC and BBS observables are modelled from the specifications rather
  than produced with the real proof algorithms. The `padAndShuffle`
  prototype has not been integrated with real BBS or SHoC implementations.
* The fingerprint measurements vary only the issuance key, for credentials
  of one shape. Differing credential content would make fingerprints more
  distinctive, not less.
* The value-independent slot rule in section 8 is chosen for the example; a
  real schema would need its own rule.
* The mandatory statements in the demo are the credential's type and
  `credentialSubject` link. The index results depend on that choice: with no
  mandatory statements the absolute-index TVD is 17/21 ≈ 0.81 instead of
  about 0.67.

## Reproducing

From the repository root:

```
node leakage/LeakageDemo.js [--hash sha256|sha384] [--trials N]
```

A run with the default 5000 trials takes about 15–20 seconds; `--trials 1000` takes about 5.

## References

* D. Fuller et al., "SoK: Cryptographically Protected Database Search,"
  IEEE S&P 2017. https://arxiv.org/abs/1703.02014 (a readable taxonomy of
  leakage)
* M. Chase and S. Kamara, "Structured Encryption and Controlled Disclosure,"
  ASIACRYPT 2010. https://eprint.iacr.org/2011/010 (leakage functions)
* R. Curtmola, J. Garay, S. Kamara and R. Ostrovsky, "Searchable Symmetric
  Encryption: Improved Definitions and Efficient Constructions," CCS 2006.
  https://eprint.iacr.org/2006/210
* D. Cash, P. Grubbs, J. Perry and T. Ristenpart, "Leakage-Abuse Attacks
  Against Searchable Encryption," CCS 2015. https://eprint.iacr.org/2016/718
  (allowed leakage combined with prior knowledge)
* D. Boneh and V. Shoup, *A Graduate Course in Applied Cryptography*,
  chapter 2. https://toc.cryptobook.us/ (semantic security, statistical
  distance)
* Y. Lindell, "How To Simulate It – A Tutorial on the Simulation Proof
  Technique." https://eprint.iacr.org/2016/046
* RDF Dataset Canonicalization, §6 Privacy Considerations.
  https://www.w3.org/TR/rdf-canon/#privacy-considerations
* Data Integrity BBS Cryptosuites, Selective Disclosure and Data Leakage.
  https://w3c.github.io/vc-di-bbs/#selective-disclosure-and-data-leakage
* The BBS Signature Scheme (CFRG draft), Privacy Considerations.
  https://datatracker.ietf.org/doc/draft-irtf-cfrg-bbs-signatures/
