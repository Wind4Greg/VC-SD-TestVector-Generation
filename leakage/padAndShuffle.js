/*
  Prototype of a keyed padding shuffle for the SHoC and BBS selective
  disclosure approaches, plus a padded variant of the shuffled label map.

  Everything is derived from the HMAC key that the base proof already shares
  between issuer and holder, so the holder can recompute the issuer's order
  and the dummy values. The verifier never sees the key.

  Domain separation: every HMAC input starts with a distinct ASCII tag and a
  0x00 byte. The real blank node labels in the label map keep the existing
  Data Integrity input (the bare canonical label, e.g. "c14n3"), which cannot
  collide with a tagged input because canonical labels contain no 0x00 byte.
*/
import { createHmac } from 'node:crypto'

const TAG_STATEMENT = 'statement'
const TAG_DUMMY_ORDER = 'dummy-order'
const TAG_DUMMY_VALUE = 'dummy-value'
const TAG_DUMMY_BNODE = 'dummy-bnode'

function prf (key, hash, tag, data) {
  return createHmac(hash, key).update(tag).update('\u0000').update(String(data)).digest()
}

/**
 * Pad a list of statements with dummies up to totalSize and put real and
 * dummy items in a uniformly random order derived from the HMAC key.
 *
 * Real statements are ordered by HMAC(key, "statement" || 0x00 || nquad) and
 * dummy j by HMAC(key, "dummy-order" || 0x00 || j), so the order is a keyed
 * pseudorandom permutation that the holder can recompute from the credential.
 * Dummy j carries the value HMAC(key, "dummy-value" || 0x00 || j): the octets
 * of a BBS message, or the input to a SHoC leaf hash.
 *
 * @param {object} options
 * @param {Buffer} options.key - The HMAC key from the base proof.
 * @param {string} options.hash - 'sha256' or 'sha384'.
 * @param {string[]} options.statements - The statements (N-Quads, after
 *   blank node relabelling) that become BBS messages or SHoC leaves.
 * @param {number} options.totalSize - The padded size (BBS message count or
 *   SHoC leaf count). Use the statement count for a shuffle without padding.
 * @returns {{items: object[], positionOf: Map<string, number>}} items[i] is
 *   {statement} or {dummy: j, value}; positionOf maps a statement to its slot.
 */
export function padAndShuffle ({ key, hash, statements, totalSize }) {
  const n = statements.length
  if (new Set(statements).size !== n) {
    throw new Error('statements must be distinct')
  }
  if (!Number.isInteger(totalSize) || totalSize < n) {
    throw new Error(`totalSize ${totalSize} is smaller than the ${n} statements`)
  }
  const entries = statements.map(statement => ({
    sortKey: prf(key, hash, TAG_STATEMENT, statement),
    item: { statement }
  }))
  for (let j = 0; j < totalSize - n; j++) {
    entries.push({
      sortKey: prf(key, hash, TAG_DUMMY_ORDER, j),
      item: { dummy: j, value: prf(key, hash, TAG_DUMMY_VALUE, j) }
    })
  }
  entries.sort((a, b) => Buffer.compare(a.sortKey, b.sortKey))
  const items = entries.map(e => e.item)
  const positionOf = new Map()
  items.forEach((item, i) => { if ('statement' in item) positionOf.set(item.statement, i) })
  return { items, positionOf }
}

/**
 * Shuffled label map with padded ranks. Like the shuffled label map, each
 * blank node gets 'b' + its rank among sorted HMAC values, but the ranking
 * also includes totalLabels - n dummy values HMAC(key, "dummy-bnode" || 0x00
 * || j). The ranks then lie in 0..totalLabels-1 and no longer reveal the
 * number of blank nodes, only that it is at most totalLabels.
 *
 * @param {object} options
 * @param {Buffer} options.key - The HMAC key.
 * @param {string} options.hash - 'sha256' or 'sha384'.
 * @param {string[]} options.labels - Canonical blank node labels ("c14nX").
 * @param {number} options.totalLabels - The padded number of blank nodes.
 * @returns {Map<string, string>} canonical label -> 'b' + padded rank.
 */
export function paddedShuffledLabelMap ({ key, hash, labels, totalLabels }) {
  if (totalLabels < labels.length) {
    throw new Error(`totalLabels ${totalLabels} is smaller than the ${labels.length} blank nodes`)
  }
  const values = labels.map(label => ({
    label,
    digest: createHmac(hash, key).update(label).digest()
  }))
  for (let j = 0; j < totalLabels - labels.length; j++) {
    values.push({ label: null, digest: prf(key, hash, TAG_DUMMY_BNODE, j) })
  }
  values.sort((a, b) => Buffer.compare(a.digest, b.digest))
  const map = new Map()
  values.forEach((v, rank) => { if (v.label !== null) map.set(v.label, 'b' + rank) })
  return map
}

const byString = (a, b) => a < b ? -1 : a > b ? 1 : 0

/**
 * Holder: the indexes to put in the derived proof, listed in the order of
 * the revealed statements as the verifier will sort them (not ascending).
 * This replaces the "sort both lists" pairing, at no extra size.
 */
export function indexesForVerifier (positionOf, revealedStatements) {
  return [...revealedStatements].sort(byString).map(s => {
    if (!positionOf.has(s)) throw new Error(`not a signed statement: ${s}`)
    return positionOf.get(s)
  })
}

/**
 * Verifier: pair the sorted revealed statements with the received indexes
 * and return them in ascending index order, which is what BBS ProofVerify
 * and the SHoC root reconstruction take.
 */
export function pairWithIndexes (revealedStatements, indexes) {
  const sorted = [...revealedStatements].sort(byString)
  if (sorted.length !== indexes.length) throw new Error('length mismatch')
  if (new Set(indexes).size !== indexes.length) throw new Error('repeated index')
  return sorted.map((statement, i) => ({ index: indexes[i], statement }))
    .sort((a, b) => a.index - b.index)
}

const TAG_WITHIN_NODE = 'within-node'

/**
 * Keep the sorted order of nodes, but order the statements within each node
 * (statements with the same subject) by HMAC(key, "within-node" || 0x00 ||
 * nquad) instead of by property and value. Each node's statements stay
 * together, so disclosed positions stay about as constrained as with sorted
 * order, but values no longer decide positions within a node.
 *
 * @param {object} options
 * @param {Buffer} options.key - The HMAC key from the base proof.
 * @param {string} options.hash - 'sha256' or 'sha384'.
 * @param {string[]} options.statements - Sorted N-Quads (after relabelling).
 * @returns {string[]} The statements in the new order.
 */
export function shuffleWithinNodes ({ key, hash, statements }) {
  const subject = q => q.slice(0, q.indexOf(' '))
  const groups = []
  let current = null
  for (const q of [...statements].sort(byString)) {
    if (!current || subject(current[0]) !== subject(q)) {
      current = []
      groups.push(current)
    }
    current.push(q)
  }
  return groups.flatMap(group => group
    .map(q => ({ q, sortKey: prf(key, hash, TAG_WITHIN_NODE, q) }))
    .sort((a, b) => Buffer.compare(a.sortKey, b.sortKey))
    .map(e => e.q))
}
