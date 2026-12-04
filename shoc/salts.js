/*
    DeriveSaltsSD from the VC-Data-Integrity specification:
    https://w3c.github.io/vc-data-integrity/#DeriveSaltsSD

    salts[i] is the first L bytes of HMAC-Hash(saltSeed, uint64be(i)), where
    Hash is the cryptosuite's hash and L is half its output length: 16 bytes
    for SHA-256, 24 bytes for SHA-384. Used by the issuer when creating the
    base proof and by the holder when creating a derived proof. Verifiers
    never derive salts; they use the salts carried in the derived proof.

    Salt seed length: from half to all of the hash output length (16-32 bytes
    for SHA-256, 24-48 bytes for SHA-384). The spec currently says 16-32
    bytes for every hash; see SPEC_ISSUES.md #5.
*/
import { hmac } from '@noble/hashes/hmac.js'
import { getHash } from '../lib/hashes.js'

/**
 * Salt length for a hash: half its output length.
 * @param {string} [hash='sha256']
 * @returns {number}
 */
export function saltLength (hash = 'sha256') {
  return getHash(hash).outputLength / 2
}

// The salt length for SHA-256, used by the initial SHoC suites.
export const SALT_LENGTH = saltLength('sha256')

/**
 * Check a salt seed's length for a hash: from half to all of the hash output
 * length.
 * @param {Uint8Array} saltSeed
 * @param {string} [hash='sha256']
 */
export function checkSaltSeed (saltSeed, hash = 'sha256') {
  const max = getHash(hash).outputLength
  const min = max / 2
  if (!(saltSeed instanceof Uint8Array) || saltSeed.length < min || saltSeed.length > max) {
    throw new Error(`saltSeed for ${hash} must be ${min} to ${max} bytes`)
  }
}

/**
 * The 8-byte big-endian unsigned integer encoding of n.
 * @param {number} n - a non-negative safe integer
 * @returns {Uint8Array}
 */
export function uint64be (n) {
  const bytes = new Uint8Array(8)
  new DataView(bytes.buffer).setBigUint64(0, BigInt(n))
  return bytes
}

/**
 * DeriveSaltsSD: derive count salts from a salt seed.
 * @param {Uint8Array} saltSeed - see checkSaltSeed for the allowed lengths
 * @param {number} count - a non-negative integer
 * @param {string} [hash='sha256'] - the cryptosuite's hash
 * @returns {Uint8Array[]} count salts of saltLength(hash) bytes
 */
export function deriveSalts (saltSeed, count, hash = 'sha256') {
  checkSaltSeed(saltSeed, hash)
  if (!Number.isInteger(count) || count < 0) {
    throw new Error('count must be a non-negative integer')
  }
  const { fn } = getHash(hash)
  const length = saltLength(hash)
  const salts = []
  for (let i = 0; i < count; i++) {
    salts.push(hmac(fn, saltSeed, uint64be(i)).slice(0, length))
  }
  return salts
}
