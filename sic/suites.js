/*
    The SIC (Signed Individual Claims) cryptosuites that test vectors are
    generated for, shared by the add base, derive, verify base and verify
    derived steps.

    Each suite uses one hash throughout, chosen by the curve of the issuer's
    key: RDF canonicalization, proof and mandatory hashes, the HMAC that
    randomizes blank node labels, and the ECDSA message digest. The
    proof-scoped key uses the same curve as the issuer's key.

      ecdsa-sd-2023  P-256 with SHA-256 (P-384 with SHA-384 is also allowed by
                     the spec, but no test vectors are generated for it)
      ecdsa-sd-2026  P-384 with SHA-384, or P-521 with SHA-512 (not P-256)

    Both ecdsa-sd-2023 and ecdsa-sd-2026 use the HMAC-based blank node label
    map, not the shuffled one.

    The proof-scoped key pair and HMAC key are fixed (input/SDKeyMaterial*.json)
    so that the test vectors are reproducible. A real issuer generates both
    freshly for every base proof.

    Choose suites with --suite <name> (repeatable, or a comma list), using the
    names below; with no --suite option every suite is run.
*/
import { parseArgs } from 'node:util'
import { p256, p384, p521 } from '@noble/curves/nist.js'
import { repoPath } from '../lib/paths.js'

export const suites = {
  'ecdsa-sd-2023': {
    cryptosuite: 'ecdsa-sd-2023',
    curveName: 'P-256',
    curve: p256,
    hash: 'sha256',
    // varint-encoded Multicodec headers: p256-pub 0x1200, p256-priv 0x1306
    pubPrefix: [0x80, 0x24],
    privPrefix: [0x86, 0x26],
    sigLength: 64,
    keyFile: repoPath('input/SDKeyMaterial.json'),
    created: '2023-08-15T23:36:38Z',
    outputDir: example => repoPath(`sic/output/ecdsa-sd-2023/${example}/`)
  },
  'ecdsa-sd-2026-p384': {
    cryptosuite: 'ecdsa-sd-2026',
    curveName: 'P-384',
    curve: p384,
    hash: 'sha384',
    // p384-pub 0x1201, p384-priv 0x1307
    pubPrefix: [0x81, 0x24],
    privPrefix: [0x87, 0x26],
    sigLength: 96,
    keyFile: repoPath('input/SDKeyMaterialP384.json'),
    created: '2026-12-07T18:00:00Z',
    outputDir: example => repoPath(`sic/output/ecdsa-sd-2026-p384/${example}/`)
  },
  'ecdsa-sd-2026-p521': {
    cryptosuite: 'ecdsa-sd-2026',
    curveName: 'P-521',
    curve: p521,
    hash: 'sha512',
    // p521-pub 0x1202, p521-priv 0x1308
    pubPrefix: [0x82, 0x24],
    privPrefix: [0x88, 0x26],
    sigLength: 132,
    keyFile: repoPath('input/SDKeyMaterialP521.json'),
    created: '2026-12-07T18:00:00Z',
    outputDir: example => repoPath(`sic/output/ecdsa-sd-2026-p521/${example}/`)
  }
}

// Command line options shared by the SIC scripts (with lib/examples.js).
export const sicOptions = { suite: { type: 'string', short: 's', multiple: true } }

/**
 * Determine which suites to run from the command line.
 * @returns {object[]} the suites to run, in registry order
 */
export function selectSuites () {
  const { values } = parseArgs({
    options: { example: { type: 'string', short: 'e', multiple: true }, ...sicOptions },
    strict: true
  })
  const names = Object.keys(suites)
  if (!values.suite) {
    return names.map(n => suites[n])
  }
  const requested = values.suite.flatMap(s => s.split(',')).map(s => s.trim()).filter(Boolean)
  const unknown = requested.filter(n => !names.includes(n))
  if (unknown.length > 0) {
    console.error(`Unknown suite(s): ${unknown.join(', ')}. Suites: ${names.join(', ')}`)
    process.exit(1)
  }
  return names.filter(n => requested.includes(n)).map(n => suites[n])
}

/**
 * Strip and check the varint Multicodec header of a decoded Multikey.
 * @param {Uint8Array} bytes - decoded Multikey bytes
 * @param {number[]} prefix - expected two header bytes
 * @param {string} what - description for the error message
 * @returns {Uint8Array} the key bytes without the header
 */
export function stripMultikeyHeader (bytes, prefix, what) {
  if (bytes[0] !== prefix[0] || bytes[1] !== prefix[1]) {
    throw new Error(`${what} does not have the expected Multikey header`)
  }
  return bytes.slice(2)
}
