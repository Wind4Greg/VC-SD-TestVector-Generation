/*
    Check the SHoC salt derivation and proof value encoding.

    Usage:
      node tools/shocCheck.js

    1. deriveSalts (DeriveSaltsSD) matches an independent computation with
       Node's crypto HMAC, using the fixed test seed in input/SaltSeed.json,
       and prints the first salts as test values.
    2. Base (0xd9 0x5d 0x12) and derived (0xd9 0x5d 0x13) proof values round
       trip through serialize and parse.
    3. Malformed proof values are rejected by the parse functions.
    4. SHA-384 (mldsa65-sd-2024): salts match Node's HMAC-SHA-384 using
       input/SaltSeed384.json, salt seed length limits, the any-hash HMAC
       in lib/hashes.js, and proof values with 24-byte salts and 48-byte
       hashes round trip and are checked against the hash's lengths.
    5. The keyed padding shuffle (shoc/shuffle.js, draft): ShuffleSD's
       output, the padded shuffled label map, and an end-to-end subtree
       proof whose leafIndexes are listed in the verifier's statement order.
       Reordering leafIndexes makes root reconstruction fail.

    Exits non-zero if any check fails.
*/
import { createHmac } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js'
import { createHmac as createHmacAnyHash } from '../lib/hashes.js'
import { repoPath } from '../lib/paths.js'
import { serializeProofValue } from '../lib/proofValue.js'
import { createSubtreeProof, leafHash, mth, verifySubtreeProof } from '../shoc/merkle.js'
import { leafIndexesForVerifier, leafStatement, shuffleSD, sortByLeafIndex } from '../shoc/shuffle.js'
import { createShuffledIdLabelMapFunction } from '../lib/labelMaps.js'
import {
  MAX_TREE_SIZE, parseBaseProofValue, parseDerivedProofValue,
  serializeBaseProofValue, serializeDerivedProofValue
} from '../shoc/proofValue.js'
import { deriveSalts, SALT_LENGTH, saltLength, uint64be } from '../shoc/salts.js'

let passed = 0
let failed = 0
function check (condition, description) {
  if (condition) {
    passed++
  } else {
    failed++
    console.log(`FAIL: ${description}`)
  }
}
function throws (fn) {
  try { fn() } catch { return true }
  return false
}
// Deep equality good enough for CBOR-decoded values: bytes, arrays, maps,
// strings and numbers.
function same (a, b) {
  if (a instanceof Uint8Array && b instanceof Uint8Array) return bytesToHex(a) === bytesToHex(b)
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, i) => same(x, b[i]))
  if (a instanceof Map && b instanceof Map) return a.size === b.size && [...a].every(([k, v]) => same(v, b.get(k)))
  return a === b
}

// 1. Salt derivation
const { saltSeedString } = JSON.parse(await readFile(repoPath('input/SaltSeed.json')))
const saltSeed = hexToBytes(saltSeedString)
check(saltSeed.length === 32, 'test salt seed is 32 bytes')

check(bytesToHex(uint64be(0)) === '0000000000000000', 'uint64be(0)')
check(bytesToHex(uint64be(258)) === '0000000000000102', 'uint64be(258)')
check(bytesToHex(uint64be(2 ** 32 + 1)) === '0000000100000001', 'uint64be(2^32 + 1) has no 32-bit overflow')

const count = 40
const salts = deriveSalts(saltSeed, count)
const independent = [...Array(count).keys()].map(i => {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(i))
  return createHmac('sha256', Buffer.from(saltSeed)).update(counter).digest().subarray(0, 16)
})
check(salts.length === count, `deriveSalts gives ${count} salts`)
check(salts.every(s => s.length === SALT_LENGTH), 'every salt is 16 bytes')
check(salts.every((s, i) => bytesToHex(s) === independent[i].toString('hex')),
  'deriveSalts matches node:crypto HMAC-SHA-256(saltSeed, uint64be(i))[0:16]')
check(deriveSalts(saltSeed, 0).length === 0, 'count 0 gives no salts')
check(same(deriveSalts(saltSeed, 5), salts.slice(0, 5)), 'salts[i] depends only on (saltSeed, i)')
check(deriveSalts(saltSeed.slice(0, 16), 1).length === 1, '16-byte seed accepted')
check(throws(() => deriveSalts(saltSeed.slice(0, 15), 1)), '15-byte seed rejected')
check(throws(() => deriveSalts(new Uint8Array(33), 1)), '33-byte seed rejected')
check(throws(() => deriveSalts(saltSeed, -1)), 'negative count rejected')

console.log('Test values, salt seed from input/SaltSeed.json:')
for (let i = 0; i < 3; i++) console.log(`  salts[${i}] = ${bytesToHex(salts[i])}`)

// Sample data for the proof values: 10 statements, leaves 1, 4, 5, 6 disclosed.
const treeSize = 10
const statements = [...Array(treeSize).keys()].map(j => `statement ${j}\n`)
const treeSalts = deriveSalts(saltSeed, treeSize)
const leafHashes = statements.map((s, j) => leafHash(treeSalts[j], s))
const merkleRoot = mth(leafHashes)
const leafIndexes = [1, 4, 5, 6]
const subtreeProof = createSubtreeProof(treeSize, leafIndexes, leafHashes)
const filteredSalts = leafIndexes.map(j => treeSalts[j])
const signature = sha256(new TextEncoder().encode('stand-in signature'))
const hmacKey = hexToBytes('00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF')
const mandatoryPointers = ['/issuer', '/credentialSubject/name']
const labelMap = new Map([['c14n0', 'b2'], ['c14n1', 'b0'], ['c14n2', 'b1']])
const compressedLabelMap = new Map([[0, 2], [1, 0], [2, 1]])
const mandatoryIndexes = [0, 2, 3]

// 2. Round trips
const base = { signature, hmacKey, saltSeed, treeSize, merkleRoot, mandatoryPointers, totalLabels: 8 }
const baseProof = serializeBaseProofValue(base)
const parsedBase = parseBaseProofValue(baseProof)
check(Object.keys(base).every(k => same(parsedBase[k], base[k])), 'base proof value round trips')

const derived = { signature, treeSize, leafIndexes, filteredSalts, subtreeProof, labelMap, mandatoryIndexes }
const derivedProof = serializeDerivedProofValue(derived)
const parsedDerived = parseDerivedProofValue(derivedProof)
check(same(parsedDerived.signature, signature) && parsedDerived.treeSize === treeSize &&
  same(parsedDerived.leafIndexes, leafIndexes) && same(parsedDerived.salts, filteredSalts) &&
  same(parsedDerived.subtreeProof, subtreeProof) &&
  same(parsedDerived.compressedLabelMap, compressedLabelMap) &&
  same(parsedDerived.mandatoryIndexes, mandatoryIndexes), 'derived proof value round trips')

const emptyBase = { ...base, treeSize: 0, merkleRoot: mth([]) }
check(parseBaseProofValue(serializeBaseProofValue(emptyBase)).treeSize === 0, 'empty tree base proof accepted')
const emptyDerived = { ...derived, treeSize: 0, leafIndexes: [], filteredSalts: [], subtreeProof: [] }
check(parseDerivedProofValue(serializeDerivedProofValue(emptyDerived)).treeSize === 0, 'empty tree derived proof accepted')

// 3. Malformed proof values
const baseArray = b => [b.signature, b.hmacKey, b.saltSeed, b.treeSize, b.merkleRoot, b.mandatoryPointers, b.totalLabels]
const badBase = (changes, description, header = 0x12) => check(
  throws(() => parseBaseProofValue(serializeProofValue(header, baseArray({ ...base, ...changes })))),
  `base: ${description} rejected`)
badBase({}, 'old 0x10 header', 0x10)
badBase({}, 'derived 0x13 header', 0x13)
check(throws(() => parseBaseProofValue(serializeProofValue(0x12, baseArray(base).slice(0, 6)))), 'base: 6 components (no totalLabels) rejected')
check(throws(() => parseBaseProofValue(baseProof.slice(1))), 'base: missing multibase prefix rejected')
badBase({ saltSeed: saltSeed.slice(0, 15) }, '15-byte saltSeed')
badBase({ saltSeed: new Uint8Array(33) }, '33-byte saltSeed')
badBase({ treeSize: -1 }, 'negative treeSize')
badBase({ treeSize: 1.5 }, 'non-integer treeSize')
badBase({ merkleRoot: merkleRoot.slice(0, 31) }, '31-byte merkleRoot')
badBase({ hmacKey: hmacKey.slice(0, 16) }, '16-byte hmacKey')
badBase({ mandatoryPointers: ['/issuer', 7] }, 'non-string mandatory pointer')
badBase({ signature: 'not bytes' }, 'non-byte signature')
badBase({ totalLabels: -1 }, 'negative totalLabels')
badBase({ totalLabels: 2.5 }, 'non-integer totalLabels')

const derivedArray = d => [d.signature, d.treeSize, d.leafIndexes, d.filteredSalts, d.subtreeProof,
  d.compressedLabelMap ?? compressedLabelMap, d.mandatoryIndexes]
const badDerived = (changes, description, header = 0x13, options) => check(
  throws(() => parseDerivedProofValue(serializeProofValue(header, derivedArray({ ...derived, ...changes })), options)),
  `derived: ${description} rejected`)
badDerived({}, 'old 0x11 header', 0x11)
badDerived({}, 'base 0x12 header', 0x12)
check(throws(() => parseDerivedProofValue(serializeProofValue(0x13, derivedArray(derived).slice(0, 6)))), 'derived: 6 components rejected')
badDerived({ treeSize: MAX_TREE_SIZE + 1 }, 'treeSize over the 2^24 policy bound')
badDerived({}, 'treeSize over a configured bound of 8', 0x13, { maxTreeSize: 8 })
check(same(parseDerivedProofValue(serializeDerivedProofValue({ ...derived, leafIndexes: [5, 1, 6, 4] })).leafIndexes, [5, 1, 6, 4]),
  'derived: leafIndexes in any order accepted (the verifier\'s statement order)')
badDerived({ leafIndexes: [1, 4, 4, 6] }, 'duplicate leafIndexes')
badDerived({ leafIndexes: [1, 4, 5, 10] }, 'leafIndex equal to treeSize')
badDerived({ leafIndexes: [1, 4, 5] }, 'fewer leafIndexes than salts')
badDerived({ filteredSalts: [...filteredSalts.slice(0, 3), new Uint8Array(15)] }, '15-byte salt')
badDerived({ subtreeProof: [...subtreeProof.slice(1), new Uint8Array(31)] }, '31-byte subtree proof value')
badDerived({ compressedLabelMap: new Map([[0, new Uint8Array(32)]]) }, 'label map with a byte-array value (the SIC form)')
badDerived({ mandatoryIndexes: [0, 'two'] }, 'non-integer mandatory index')
check(parseDerivedProofValue(derivedProof, { maxTreeSize: 10 }).treeSize === 10, 'derived: treeSize equal to a configured bound accepted')

// 4. SHA-384
{
  const hash = 'sha384'
  const { saltSeedString: seed384String } = JSON.parse(await readFile(repoPath('input/SaltSeed384.json')))
  const seed384 = hexToBytes(seed384String)
  const { hmacKeyString: key384String } = JSON.parse(await readFile(repoPath('input/HMACKey384.json')))
  const key384 = hexToBytes(key384String)
  check(seed384.length === 48 && key384.length === 48, 'SHA-384 test salt seed and HMAC key are 48 bytes')
  check(saltLength(hash) === 24, 'SHA-384 salt length is 24 bytes')

  const salts384 = deriveSalts(seed384, count, hash)
  check(salts384.every((s, i) => {
    const counter = Buffer.alloc(8)
    counter.writeBigUInt64BE(BigInt(i))
    return bytesToHex(s) === createHmac('sha384', Buffer.from(seed384)).update(counter).digest().subarray(0, 24).toString('hex')
  }), 'deriveSalts matches node:crypto HMAC-SHA-384(saltSeed, uint64be(i))[0:24]')
  check(bytesToHex(deriveSalts(seed384.slice(0, 32), 1, hash)[0]) !== bytesToHex(deriveSalts(seed384.slice(0, 32), 1)[0]),
    'the same seed gives different salts for SHA-256 and SHA-384')
  check(deriveSalts(seed384.slice(0, 24), 1, hash).length === 1, 'SHA-384: 24-byte seed accepted')
  check(throws(() => deriveSalts(seed384.slice(0, 23), 1, hash)), 'SHA-384: 23-byte seed rejected')
  check(throws(() => deriveSalts(new Uint8Array(49), 1, hash)), 'SHA-384: 49-byte seed rejected')
  check(throws(() => deriveSalts(seed384, 1)), 'SHA-256: 48-byte seed rejected')

  const message = new TextEncoder().encode('c14n0')
  check(bytesToHex(await createHmacAnyHash({ key: key384, hash }).sign(message)) ===
    createHmac('sha384', Buffer.from(key384)).update(message).digest('hex'), 'lib/hashes.js HMAC-SHA-384 matches node:crypto')
  check(bytesToHex(await createHmacAnyHash({ key: hmacKey }).sign(message)) ===
    createHmac('sha256', Buffer.from(hmacKey)).update(message).digest('hex'), 'lib/hashes.js HMAC-SHA-256 matches node:crypto')
  check(throws(() => createHmacAnyHash({ key: hmacKey, hash })), 'SHA-384 HMAC with a 32-byte key rejected')

  console.log('Test values, salt seed from input/SaltSeed384.json:')
  for (let i = 0; i < 3; i++) console.log(`  salts[${i}] = ${bytesToHex(salts384[i])}`)

  // Proof values: 10 statements, leaves 1, 4, 5, 6 disclosed, as above
  const treeSalts384 = deriveSalts(seed384, treeSize, hash)
  const leafHashes384 = statements.map((st, j) => leafHash(treeSalts384[j], st, hash))
  const root384 = mth(leafHashes384, hash)
  const proof384 = createSubtreeProof(treeSize, leafIndexes, leafHashes384, hash)
  const base384 = { signature, hmacKey: key384, saltSeed: seed384, treeSize, merkleRoot: root384, mandatoryPointers, totalLabels: 8 }
  const baseProof384 = serializeBaseProofValue(base384)
  const parsedBase384 = parseBaseProofValue(baseProof384, { hash })
  check(Object.keys(base384).every(k => same(parsedBase384[k], base384[k])), 'SHA-384 base proof value round trips')
  check(throws(() => parseBaseProofValue(baseProof384)), 'SHA-384 base proof value rejected when parsed as SHA-256')
  check(throws(() => parseBaseProofValue(baseProof, { hash })), 'SHA-256 base proof value rejected when parsed as SHA-384')

  const derived384 = {
    signature,
    treeSize,
    leafIndexes,
    filteredSalts: leafIndexes.map(j => treeSalts384[j]),
    subtreeProof: proof384,
    labelMap,
    mandatoryIndexes
  }
  const derivedProof384 = serializeDerivedProofValue(derived384)
  const parsedDerived384 = parseDerivedProofValue(derivedProof384, { hash })
  check(same(parsedDerived384.salts, derived384.filteredSalts) && same(parsedDerived384.subtreeProof, proof384) &&
    parsedDerived384.salts.every(x => x.length === 24) && parsedDerived384.subtreeProof.every(x => x.length === 48),
  'SHA-384 derived proof value round trips with 24-byte salts and 48-byte proof values')
  check(throws(() => parseDerivedProofValue(derivedProof384)), 'SHA-384 derived proof value rejected when parsed as SHA-256')
  check(throws(() => parseDerivedProofValue(derivedProof, { hash })), 'SHA-256 derived proof value rejected when parsed as SHA-384')

  const badBase384 = (changes, description) => check(
    throws(() => parseBaseProofValue(serializeProofValue(0x12, baseArray({ ...base384, ...changes })), { hash })),
    `SHA-384 base: ${description} rejected`)
  badBase384({ hmacKey }, '32-byte hmacKey')
  badBase384({ merkleRoot }, '32-byte merkleRoot')
  badBase384({ saltSeed: seed384.slice(0, 23) }, '23-byte saltSeed')
  const badDerived384 = (changes, description) => check(
    throws(() => parseDerivedProofValue(serializeProofValue(0x13, derivedArray({ ...derived384, ...changes })), { hash })),
    `SHA-384 derived: ${description} rejected`)
  badDerived384({ filteredSalts: [...derived384.filteredSalts.slice(0, 3), new Uint8Array(16)] }, '16-byte salt')
  badDerived384({ subtreeProof: [...proof384.slice(1), new Uint8Array(32)] }, '32-byte subtree proof value')
}

// 5. Keyed padding shuffle
for (const hash of ['sha256', 'sha384']) {
  const key = hash === 'sha256' ? hmacKey : hexToBytes(JSON.parse(await readFile(repoPath('input/HMACKey384.json'))).hmacKeyString)
  const seed = hash === 'sha256' ? saltSeed : hexToBytes(JSON.parse(await readFile(repoPath('input/SaltSeed384.json'))).saltSeedString)
  const real = ['_:b0 <p> "c" .\n', '_:b0 <p> "a" .\n', '_:b1 <q> "z" .\n', '_:b0 <p> "b" .\n', '_:b2 <r> _:b0 .\n']
  const size = 12
  const { leaves, positionOf } = shuffleSD({ hmacKey: key, hash, statements: real, treeSize: size })
  check(leaves.length === size && leaves.filter(l => l === null).length === size - real.length,
    `${hash} ShuffleSD: ${size} slots, ${size - real.length} of them dummies`)
  check(real.every(st => leaves[positionOf.get(st)] === st) && new Set(leaves.filter(l => l !== null)).size === real.length,
    `${hash} ShuffleSD: every statement in exactly one slot, positionOf agrees`)
  check(same(shuffleSD({ hmacKey: key, hash, statements: [...real].reverse(), treeSize: size }).leaves, leaves),
    `${hash} ShuffleSD: the order depends only on the key and the statements, not their input order`)
  const otherKey = key.map(b => b ^ 1)
  check(!same(shuffleSD({ hmacKey: otherKey, hash, statements: real, treeSize: size }).leaves, leaves),
    `${hash} ShuffleSD: a different key gives a different order`)
  const noPad = shuffleSD({ hmacKey: key, hash, statements: real, treeSize: real.length }).leaves
  check(noPad.every(l => l !== null) && noPad.length === real.length, `${hash} ShuffleSD: treeSize = n gives a shuffle without dummies`)
  check(throws(() => shuffleSD({ hmacKey: key, hash, statements: real, treeSize: real.length - 1 })), `${hash} ShuffleSD: treeSize < n rejected`)
  check(throws(() => shuffleSD({ hmacKey: key, hash, statements: [...real, real[0]], treeSize: size })), `${hash} ShuffleSD: repeated statement rejected`)

  // End to end: holder lists leafIndexes in the verifier's (sorted) order,
  // verifier pairs, sorts by index and reconstructs the root.
  const salts = deriveSalts(seed, size, hash)
  const allLeafHashes = leaves.map((l, j) => leafHash(salts[j], leafStatement(l), hash))
  const root = mth(allLeafHashes, hash)
  const disclosed = [real[2], real[0], real[4]]
  const idx = leafIndexesForVerifier(positionOf, disclosed)
  const ascending = [...idx].sort((a, b) => a - b)
  check(!same(idx, ascending), `${hash} the test disclosure's leafIndexes are not ascending`)
  const proof = createSubtreeProof(size, ascending, allLeafHashes, hash)
  const verifierStatements = [...disclosed].sort()
  const saltsSent = idx.map(j => salts[j])
  const reconstruct = indexes => {
    const hashes = verifierStatements.map((st, i) => leafHash(saltsSent[i], st, hash))
    const sorted = sortByLeafIndex(indexes, hashes)
    return verifySubtreeProof(size, sorted.leafIndexes, sorted.leafHashes, proof, hash)
  }
  check(same(reconstruct(idx), root), `${hash} root reconstructed from leafIndexes in the verifier's order`)
  const swapped = [idx[1], idx[0], ...idx.slice(2)]
  check(!same(reconstruct(swapped), root), `${hash} swapping two leafIndexes breaks root reconstruction`)
  check(leaves.some((l, j) => l === null && bytesToHex(allLeafHashes[j]) === bytesToHex(leafHash(salts[j], '', hash))),
    `${hash} a dummy leaf hash is H(0x00 || salt)`)
}

// Padded shuffled label map
{
  const hmac = createHmacAnyHash({ key: hmacKey })
  const canonicalIdMap = new Map([['x', 'c14n0'], ['y', 'c14n1'], ['z', 'c14n2']])
  const silence = console.log
  console.log = () => {} // the label map function logs each label
  const plain = await createShuffledIdLabelMapFunction({ hmac })({ canonicalIdMap })
  const unpadded = await createShuffledIdLabelMapFunction({ hmac, totalLabels: 3 })({ canonicalIdMap })
  const padded = await createShuffledIdLabelMapFunction({ hmac, totalLabels: 16 })({ canonicalIdMap })
  const tooFew = await createShuffledIdLabelMapFunction({ hmac, totalLabels: 2 })({ canonicalIdMap }).then(() => false, () => true)
  console.log = silence
  check(same(unpadded, plain), 'label map: totalLabels = n gives the same labels as no padding (BBS unchanged)')
  const ranks = [...padded.values()].map(v => parseInt(v.slice(1)))
  check(new Set(ranks).size === 3 && ranks.every(r => r >= 0 && r < 16), 'label map: padded ranks are distinct and in [0, totalLabels)')
  const order = m => [...m.keys()].sort((a, b) => parseInt(m.get(a).slice(1)) - parseInt(m.get(b).slice(1))).join()
  check(order(padded) === order(plain), 'label map: padding keeps the relative order of the real ranks')
  check(tooFew, 'label map: totalLabels < number of blank nodes rejected')
}

console.log(`\n${passed} checks passed, ${failed} failed.`)
if (failed > 0) process.exit(1)
