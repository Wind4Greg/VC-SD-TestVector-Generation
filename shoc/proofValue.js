/*
    Salted Hash of Claims (SHoC) proof values with Merkle tree aggregation
    and salt seeds: mldsa44-sd-2024, slhdsa128-sd-2024, falcon512-sd-2024
    (SHA-256) and mldsa65-sd-2024 (SHA-384).

    Spec sections (VC-Data-Integrity):
      https://w3c.github.io/vc-data-integrity/#SerializeBase-SHoC
      https://w3c.github.io/vc-data-integrity/#ParseBase-SHoC
      https://w3c.github.io/vc-data-integrity/#SerializeDerived-SHoC
      https://w3c.github.io/vc-data-integrity/#ParseDerived-SHoC

    The header bytes 0x12 / 0x13 replace the earlier 0x10 / 0x11, whose
    proofs carried every salt and salted hash. The spec calls both values
    tentative.

    Keyed padding shuffle (shoc/shuffle.js): the base proof carries a seventh
    component, totalLabels, the padded blank node count the holder needs to
    recompute the label map. The derived proof's leafIndexes are listed in
    the verifier's statement order, so they must be distinct and within
    treeSize but are no longer ascending.

    The expected lengths of the HMAC key, salt seed, salts, Merkle root and
    subtree proof values depend on the cryptosuite's hash, which the parse
    functions take as an option (default SHA-256). The spec's parse
    algorithms have no such input yet; see SPEC_ISSUES.md #6.
*/
import { compressShuffledLabelMap } from '../lib/labelMaps.js'
import {
  serializeProofValue, parseProofValue, checkBytes, checkArrayOf,
  checkIntegerArray, checkStringArray, checkCompressedLabelMap
} from '../lib/proofValue.js'
import { getHash } from '../lib/hashes.js'
import { checkSaltSeed, saltLength } from './salts.js'

const BASE_HEADER = 0x12
const DERIVED_HEADER = 0x13

// Policy upper bound on treeSize, enforced before any tree algorithm runs
// (ParseDerived-SHoC: deployment policy, SHOULD be at most 2^24).
export const MAX_TREE_SIZE = 2 ** 24

function checkTreeSize (treeSize, max = Infinity) {
  if (!Number.isInteger(treeSize) || treeSize < 0) {
    throw new Error('treeSize in proofValue is not a non-negative integer')
  }
  if (treeSize > max) {
    throw new Error(`treeSize ${treeSize} exceeds the policy bound ${max}`)
  }
}

// Leaf indexes in the derived proof: distinct integers in [0, treeSize), in
// any order (the verifier's statement order).
export function checkDistinctLeafIndexes (treeSize, leafIndexes) {
  if (!Array.isArray(leafIndexes)) {
    throw new Error('leafIndexes must be an array')
  }
  leafIndexes.forEach(index => {
    if (!Number.isInteger(index) || index < 0 || index >= treeSize) {
      throw new Error(`leaf index ${index} out of range [0, ${treeSize})`)
    }
  })
  if (new Set(leafIndexes).size !== leafIndexes.length) {
    throw new Error('leafIndexes must not repeat')
  }
}

/*
  serializeBaseProofValue: header bytes 0xd9, 0x5d, 0x12 followed by the CBOR
  encoding of [signature, hmacKey, saltSeed, treeSize, merkleRoot,
  mandatoryPointers, totalLabels], multibase-base64url-no-pad-encoded. The
  salts are not included; the holder derives them from saltSeed.
*/
export function serializeBaseProofValue ({ signature, hmacKey, saltSeed, treeSize, merkleRoot, mandatoryPointers, totalLabels }) {
  return serializeProofValue(BASE_HEADER,
    [signature, hmacKey, saltSeed, treeSize, merkleRoot, mandatoryPointers, totalLabels])
}

/*
  parseBaseProofValue: check the header bytes 0xd9, 0x5d, 0x12, CBOR-decode
  the rest into seven components and validate them: saltSeed from half to
  all of the hash length, treeSize and totalLabels non-negative integers,
  merkleRoot and hmacKey the hash length, mandatoryPointers an array of
  strings.
*/
export function parseBaseProofValue (proofValue, { hash = 'sha256' } = {}) {
  const hashLength = getHash(hash).outputLength
  const [signature, hmacKey, saltSeed, treeSize, merkleRoot, mandatoryPointers, totalLabels] =
    parseProofValue(proofValue, BASE_HEADER, 7)
  checkBytes(signature, 'signature')
  checkBytes(hmacKey, 'hmacKey', hashLength)
  try {
    checkSaltSeed(saltSeed, hash)
  } catch (e) {
    throw new Error(`Bad saltSeed in proofValue: ${e.message}`)
  }
  checkTreeSize(treeSize)
  checkBytes(merkleRoot, 'merkleRoot', hashLength)
  checkStringArray(mandatoryPointers, 'mandatoryPointers')
  if (!Number.isInteger(totalLabels) || totalLabels < 0) {
    throw new Error('totalLabels in proofValue is not a non-negative integer')
  }
  return { signature, hmacKey, saltSeed, treeSize, merkleRoot, mandatoryPointers, totalLabels }
}

/*
  serializeDerivedProofValue: header bytes 0xd9, 0x5d, 0x13 followed by the
  CBOR encoding of [signature, treeSize, leafIndexes, filteredSalts,
  subtreeProof, compressedLabelMap, mandatoryIndexes]. filteredSalts are the
  salts of the disclosed leaves only, in leafIndexes order; leafIndexes are
  in the verifier's statement order.
*/
export function serializeDerivedProofValue ({ signature, treeSize, leafIndexes, filteredSalts, subtreeProof, labelMap, mandatoryIndexes }) {
  return serializeProofValue(DERIVED_HEADER,
    [signature, treeSize, leafIndexes, filteredSalts, subtreeProof,
      compressShuffledLabelMap(labelMap), mandatoryIndexes])
}

/*
  parseDerivedProofValue: check the header bytes 0xd9, 0x5d, 0x13, CBOR-decode
  the rest into seven components and validate them. treeSize is checked
  against the policy bound first. leafIndexes must be distinct and within
  [0, treeSize); there must be one salt per leaf index; salts and
  subtree proof values must have the salt and hash lengths. The label map
  (integers to integers, see SPEC_ISSUES.md #1) is returned compressed.
*/
export function parseDerivedProofValue (proofValue, { maxTreeSize = MAX_TREE_SIZE, hash = 'sha256' } = {}) {
  const hashLength = getHash(hash).outputLength
  const [signature, treeSize, leafIndexes, salts, subtreeProof, compressedLabelMap, mandatoryIndexes] =
    parseProofValue(proofValue, DERIVED_HEADER, 7)
  checkBytes(signature, 'signature')
  checkTreeSize(treeSize, maxTreeSize)
  checkIntegerArray(leafIndexes, 'leafIndexes')
  checkDistinctLeafIndexes(treeSize, leafIndexes)
  checkArrayOf(salts, 'salts', s => checkBytes(s, 'salt', saltLength(hash)))
  if (salts.length !== leafIndexes.length) {
    throw new Error('Number of salts does not match number of leafIndexes')
  }
  checkArrayOf(subtreeProof, 'subtreeProof', h => checkBytes(h, 'subtree proof value', hashLength))
  checkCompressedLabelMap(compressedLabelMap, Number.isInteger)
  checkIntegerArray(mandatoryIndexes, 'mandatory indexes')
  return { signature, treeSize, leafIndexes, salts, subtreeProof, compressedLabelMap, mandatoryIndexes }
}
