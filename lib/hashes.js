/*
    Hash functions used by the selective disclosure cryptosuites, by name,
    and an HMAC for any of them.

    VC-DI-Quantum-Resistant pairs each signature algorithm with a hash by
    security strength (its "Hashes for Signatures" table): SHA-256 for
    categories 1 and 2 (ML-DSA-44, SLH-DSA-SHA2-128s, FALCON-512), SHA-384 for
    categories 3 and 4 (ML-DSA-65), SHA-512 for category 5. In the SD
    algorithms the same hash is used throughout: proof and mandatory hashes,
    the HMAC that shuffles blank node labels, salt derivation and the Merkle
    tree.
*/
import { hmac } from '@noble/hashes/hmac.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { sha384, sha512 } from '@noble/hashes/sha2.js'

const HASHES = {
  sha256: { name: 'sha256', fn: sha256, outputLength: 32 },
  sha384: { name: 'sha384', fn: sha384, outputLength: 48 },
  sha512: { name: 'sha512', fn: sha512, outputLength: 64 }
}

/**
 * Look up a hash by name.
 * @param {string} name - 'sha256', 'sha384' or 'sha512'
 * @returns {{name: string, fn: function(Uint8Array|string): Uint8Array, outputLength: number}}
 */
export function getHash (name = 'sha256') {
  const hash = HASHES[name]
  if (!hash) throw new Error(`Unsupported hash function: ${name}`)
  return hash
}

/**
 * An HMAC with the interface of @digitalbazaar/di-sd-primitives createHmac
 * ({ sign, export }), for any supported hash. di-sd-primitives only supports
 * HMAC-SHA-256. Per RFC 2104 and VC-Data-Integrity TransformSD, the key must
 * be the hash output length.
 * @param {object} options
 * @param {Uint8Array} options.key
 * @param {string} [options.hash='sha256']
 * @returns {{sign: function(Uint8Array): Promise<Uint8Array>, export: function(): Promise<Uint8Array>}}
 */
export function createHmac ({ key, hash = 'sha256' } = {}) {
  const { fn, outputLength } = getHash(hash)
  if (!(key instanceof Uint8Array) || key.length !== outputLength) {
    throw new Error(`HMAC key for ${hash} must be ${outputLength} bytes`)
  }
  return {
    async sign (bytes) { return hmac(fn, key, bytes) },
    async export () { return key.slice() }
  }
}
