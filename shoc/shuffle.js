/*
    ShuffleSD: the keyed padding shuffle for SHoC, proposed in
    leakage/LeakageAnalysis.md (section 6) and drafted for VC-Data-Integrity.

    The issuer pads the non-mandatory statements with dummy leaves up to a
    tree size it chooses, and puts real and dummy leaves in a pseudorandom
    order keyed by the base proof's HMAC key. The holder recomputes the same
    order from the key and the document. The verifier never sees the key; it
    learns each disclosed statement's leaf slot from leafIndexes.

    Sort keys, all HMAC-Hash(hmacKey, ...) with the cryptosuite's hash:
      real statement s:  "statement" || 0x00 || UTF-8(s)
      dummy leaf j:      "dummy" || 0x00 || uint64be(j)
    Keys are compared as byte strings. Every tagged input starts with an
    ASCII tag and a 0x00 byte, so none collides with another, nor with the
    label map's HMAC inputs (bare canonical labels such as "c14n3", which
    contain no 0x00 byte).

    A dummy leaf has no statement: its leaf hash is H(0x00 || salt), the
    leaf hash of an empty statement. No real statement is empty (an N-Quad
    ends with a newline), and a verifier only hashes statements from the
    presented document, so a dummy leaf can never be disclosed.
*/
import { hmac } from '@noble/hashes/hmac.js'
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js'
import { getHash } from '../lib/hashes.js'
import { uint64be } from './salts.js'

const TAG_STATEMENT = utf8ToBytes('statement')
const TAG_DUMMY = utf8ToBytes('dummy')
const SEPARATOR = Uint8Array.of(0x00)

function compareBytes (a, b) {
  const n = Math.min(a.length, b.length)
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i] - b[i]
  }
  return a.length - b.length
}

/**
 * ShuffleSD: pad the non-mandatory statements to treeSize leaves and order
 * real and dummy leaves by their keyed sort keys.
 * @param {object} options
 * @param {Uint8Array} options.hmacKey - the base proof's HMAC key
 * @param {string} options.hash - the cryptosuite's hash ('sha256', 'sha384')
 * @param {string[]} options.statements - the non-mandatory N-Quads
 * @param {number} options.treeSize - the padded leaf count, at least the
 *   number of statements; equal to it for a shuffle without padding
 * @returns {{leaves: (string|null)[], positionOf: Map<string, number>}}
 *   leaves[j] is the statement in leaf slot j, or null for a dummy leaf;
 *   positionOf maps each statement to its slot.
 */
export function shuffleSD ({ hmacKey, hash, statements, treeSize }) {
  const { fn } = getHash(hash)
  const n = statements.length
  if (new Set(statements).size !== n) {
    throw new Error('statements must be distinct')
  }
  if (!Number.isInteger(treeSize) || treeSize < n) {
    throw new Error(`treeSize ${treeSize} is smaller than the ${n} non-mandatory statements`)
  }
  const entries = statements.map(statement => ({
    sortKey: hmac(fn, hmacKey, concatBytes(TAG_STATEMENT, SEPARATOR, utf8ToBytes(statement))),
    statement
  }))
  for (let j = 0; j < treeSize - n; j++) {
    entries.push({
      sortKey: hmac(fn, hmacKey, concatBytes(TAG_DUMMY, SEPARATOR, uint64be(j))),
      statement: null
    })
  }
  entries.sort((a, b) => compareBytes(a.sortKey, b.sortKey))
  const leaves = entries.map(e => e.statement)
  const positionOf = new Map()
  leaves.forEach((s, j) => { if (s !== null) positionOf.set(s, j) })
  return { leaves, positionOf }
}

/**
 * The statement whose leaf hash a slot gets: the statement itself, or the
 * empty string for a dummy leaf.
 * @param {string|null} leaf
 * @returns {string}
 */
export const leafStatement = leaf => leaf === null ? '' : leaf

// The order the verifier's statements come in: labelReplacementCanonicalize
// sorts the relabelled N-Quads with JavaScript's default sort (UTF-16 code
// units; di-sd-primitives notes it should be code points). The holder must
// sort the same way.
const byStringOrder = (a, b) => a < b ? -1 : a > b ? 1 : 0

/**
 * Holder: the leaf indexes for the derived proof, listed in the order in
 * which the verifier will see the disclosed statements (sorted, as the
 * verifier's canonicalization produces them), not in ascending order.
 * @param {Map<string, number>} positionOf - from shuffleSD
 * @param {string[]} disclosed - the disclosed non-mandatory statements
 * @returns {number[]}
 */
export function leafIndexesForVerifier (positionOf, disclosed) {
  return [...disclosed].sort(byStringOrder).map(s => {
    if (!positionOf.has(s)) throw new Error(`not a signed statement: ${s}`)
    return positionOf.get(s)
  })
}

/**
 * Verifier: pair the disclosed leaf hashes (computed in the verifier's
 * statement order) with leafIndexes, and return both in ascending leaf
 * order, as CreateSubtreeProof and VerifySubtreeProof take them.
 * @param {number[]} leafIndexes - in the order received
 * @param {Uint8Array[]} disclosedLeafHashes - in the same order
 * @returns {{leafIndexes: number[], leafHashes: Uint8Array[]}}
 */
export function sortByLeafIndex (leafIndexes, disclosedLeafHashes) {
  if (leafIndexes.length !== disclosedLeafHashes.length) {
    throw new Error('leafIndexes and leaf hashes differ in length')
  }
  const pairs = leafIndexes.map((index, i) => ({ index, hash: disclosedLeafHashes[i] }))
    .sort((a, b) => a.index - b.index)
  return { leafIndexes: pairs.map(p => p.index), leafHashes: pairs.map(p => p.hash) }
}
