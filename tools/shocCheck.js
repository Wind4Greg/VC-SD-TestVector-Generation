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

    Exits non-zero if any check fails.
*/
import { createHmac } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js'
import { createHmac as createHmacAnyHash } from '../lib/hashes.js'
import { repoPath } from '../lib/paths.js'
import { serializeProofValue } from '../lib/proofValue.js'
import { createSubtreeProof, leafHash, mth } from '../shoc/merkle.js'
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
const base = { signature, hmacKey, saltSeed, treeSize, merkleRoot, mandatoryPointers }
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
const baseArray = b => [b.signature, b.hmacKey, b.saltSeed, b.treeSize, b.merkleRoot, b.mandatoryPointers]
const badBase = (changes, description, header = 0x12) => check(
  throws(() => parseBaseProofValue(serializeProofValue(header, baseArray({ ...base, ...changes })))),
  `base: ${description} rejected`)
badBase({}, 'old 0x10 header', 0x10)
badBase({}, 'derived 0x13 header', 0x13)
check(throws(() => parseBaseProofValue(serializeProofValue(0x12, baseArray(base).slice(0, 5)))), 'base: 5 components rejected')
check(throws(() => parseBaseProofValue(baseProof.slice(1))), 'base: missing multibase prefix rejected')
badBase({ saltSeed: saltSeed.slice(0, 15) }, '15-byte saltSeed')
badBase({ saltSeed: new Uint8Array(33) }, '33-byte saltSeed')
badBase({ treeSize: -1 }, 'negative treeSize')
badBase({ treeSize: 1.5 }, 'non-integer treeSize')
badBase({ merkleRoot: merkleRoot.slice(0, 31) }, '31-byte merkleRoot')
badBase({ hmacKey: hmacKey.slice(0, 16) }, '16-byte hmacKey')
badBase({ mandatoryPointers: ['/issuer', 7] }, 'non-string mandatory pointer')
badBase({ signature: 'not bytes' }, 'non-byte signature')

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
badDerived({ leafIndexes: [1, 5, 4, 6] }, 'unsorted leafIndexes')
badDerived({ leafIndexes: [1, 4, 4, 6] }, 'duplicate leafIndexes')
badDerived({ leafIndexes: [1, 4, 5, 10] }, 'leafIndex equal to treeSize')
badDerived({ leafIndexes: [1, 4, 5] }, 'fewer leafIndexes than salts')
badDerived({ filteredSalts: [...filteredSalts.slice(0, 3), new Uint8Array(15)] }, '15-byte salt')
badDerived({ subtreeProof: [...subtreeProof.slice(1), new Uint8Array(31)] }, '31-byte subtree proof value')
badDerived({ compressedLabelMap: new Map([[0, new Uint8Array(32)]]) }, 'label map with a byte-array value (the SIC form)')
badDerived({ mandatoryIndexes: [0, 'two'] }, 'non-integer mandatory index')
check(parseDerivedProofValue(derivedProof, { maxTreeSize: 10 }).treeSize === 10, 'derived: treeSize equal to a configured bound accepted')

// 4. SHA-384 and SHA-512
for (const [hash, bits, len] of [['sha384', 384, 48], ['sha512', 512, 64]]) {
  const seed = hexToBytes(JSON.parse(await readFile(repoPath(`input/SaltSeed${bits}.json`))).saltSeedString)
  const key = hexToBytes(JSON.parse(await readFile(repoPath(`input/HMACKey${bits}.json`))).hmacKeyString)
  check(seed.length === len && key.length === len, `SHA-${bits} test salt seed and HMAC key are ${len} bytes`)
  check(saltLength(hash) === len / 2, `SHA-${bits} salt length is ${len / 2} bytes`)

  const salts = deriveSalts(seed, count, hash)
  check(salts.every((s, i) => {
    const counter = Buffer.alloc(8)
    counter.writeBigUInt64BE(BigInt(i))
    return bytesToHex(s) === createHmac(hash, Buffer.from(seed)).update(counter).digest().subarray(0, len / 2).toString('hex')
  }), `deriveSalts matches node:crypto HMAC-SHA-${bits}(saltSeed, uint64be(i))[0:${len / 2}]`)
  check(bytesToHex(deriveSalts(seed.slice(0, 32), 1, hash)[0]) !== bytesToHex(deriveSalts(seed.slice(0, 32), 1)[0]),
    `the same seed gives different salts for SHA-256 and SHA-${bits}`)
  check(deriveSalts(seed.slice(0, len / 2), 1, hash).length === 1, `SHA-${bits}: ${len / 2}-byte seed accepted`)
  check(throws(() => deriveSalts(seed.slice(0, len / 2 - 1), 1, hash)), `SHA-${bits}: ${len / 2 - 1}-byte seed rejected`)
  check(throws(() => deriveSalts(new Uint8Array(len + 1), 1, hash)), `SHA-${bits}: ${len + 1}-byte seed rejected`)
  check(throws(() => deriveSalts(seed, 1)), `SHA-256: ${len}-byte seed rejected`)

  const message = new TextEncoder().encode('c14n0')
  check(bytesToHex(await createHmacAnyHash({ key, hash }).sign(message)) ===
    createHmac(hash, Buffer.from(key)).update(message).digest('hex'), `lib/hashes.js HMAC-SHA-${bits} matches node:crypto`)
  check(bytesToHex(await createHmacAnyHash({ key: hmacKey }).sign(message)) ===
    createHmac('sha256', Buffer.from(hmacKey)).update(message).digest('hex'), 'lib/hashes.js HMAC-SHA-256 matches node:crypto')
  check(throws(() => createHmacAnyHash({ key: hmacKey, hash })), `SHA-${bits} HMAC with a 32-byte key rejected`)

  console.log(`Test values, salt seed from input/SaltSeed${bits}.json:`)
  for (let i = 0; i < 3; i++) console.log(`  salts[${i}] = ${bytesToHex(salts[i])}`)

  // Proof values: 10 statements, leaves 1, 4, 5, 6 disclosed, as above
  const treeSalts = deriveSalts(seed, treeSize, hash)
  const leafHashes = statements.map((st, j) => leafHash(treeSalts[j], st, hash))
  const root = mth(leafHashes, hash)
  const proof = createSubtreeProof(treeSize, leafIndexes, leafHashes, hash)
  const base = { signature, hmacKey: key, saltSeed: seed, treeSize, merkleRoot: root, mandatoryPointers }
  const baseProofValue = serializeBaseProofValue(base)
  const parsedBase = parseBaseProofValue(baseProofValue, { hash })
  check(Object.keys(base).every(k => same(parsedBase[k], base[k])), `SHA-${bits} base proof value round trips`)
  check(throws(() => parseBaseProofValue(baseProofValue)), `SHA-${bits} base proof value rejected when parsed as SHA-256`)
  check(throws(() => parseBaseProofValue(baseProof, { hash })), `SHA-256 base proof value rejected when parsed as SHA-${bits}`)

  const derived = {
    signature,
    treeSize,
    leafIndexes,
    filteredSalts: leafIndexes.map(j => treeSalts[j]),
    subtreeProof: proof,
    labelMap,
    mandatoryIndexes
  }
  const derivedProofValue = serializeDerivedProofValue(derived)
  const parsedDerived = parseDerivedProofValue(derivedProofValue, { hash })
  check(same(parsedDerived.salts, derived.filteredSalts) && same(parsedDerived.subtreeProof, proof) &&
    parsedDerived.salts.every(x => x.length === len / 2) && parsedDerived.subtreeProof.every(x => x.length === len),
  `SHA-${bits} derived proof value round trips with ${len / 2}-byte salts and ${len}-byte proof values`)
  check(throws(() => parseDerivedProofValue(derivedProofValue)), `SHA-${bits} derived proof value rejected when parsed as SHA-256`)
  check(throws(() => parseDerivedProofValue(derivedProof, { hash })), `SHA-256 derived proof value rejected when parsed as SHA-${bits}`)

  const badBase = (changes, description) => check(
    throws(() => parseBaseProofValue(serializeProofValue(0x12, baseArray({ ...base, ...changes })), { hash })),
    `SHA-${bits} base: ${description} rejected`)
  badBase({ hmacKey }, '32-byte hmacKey')
  badBase({ merkleRoot }, '32-byte merkleRoot')
  badBase({ saltSeed: seed.slice(0, len / 2 - 1) }, `${len / 2 - 1}-byte saltSeed`)
  const badDerived = (changes, description) => check(
    throws(() => parseDerivedProofValue(serializeProofValue(0x13, derivedArray({ ...derived, ...changes })), { hash })),
    `SHA-${bits} derived: ${description} rejected`)
  badDerived({ filteredSalts: [...derived.filteredSalts.slice(0, 3), new Uint8Array(16)] }, '16-byte salt')
  badDerived({ subtreeProof: [...proof.slice(1), new Uint8Array(32)] }, '32-byte subtree proof value')
}

console.log(`\n${passed} checks passed, ${failed} failed.`)
if (failed > 0) process.exit(1)
