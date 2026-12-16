/*
    The SHoC cryptosuites that test vectors are generated for, shared by the
    add base, derive, verify base and verify derived steps.

    Each suite uses one hash throughout (VC-DI-Quantum-Resistant pairs
    signature algorithms with hashes by security strength): RDF
    canonicalization, proof and mandatory hashes, the HMAC that shuffles
    blank node labels, salt derivation and the Merkle tree. Suites that share
    a hash share the outputs that don't depend on the signature algorithm
    (the transformation, salts and Merkle tree), which are written to that
    hash's common directory.

    The HMAC key and salt seed are fixed so that the test vectors are
    reproducible; both are the hash output length.
*/
/* eslint-disable camelcase -- @noble/post-quantum export names */
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js'
import { falcon512padded } from '@noble/post-quantum/falcon.js'
import { repoPath } from '../lib/paths.js'

// Inputs and shared output directory for each hash, for an example.
export const hashSettings = {
  sha256: {
    hmacKeyFile: repoPath('input/HMACKey.json'),
    saltSeedFile: repoPath('input/SaltSeed.json'),
    commonDir: example => repoPath(`shoc/output/common/${example}/`)
  },
  sha384: {
    hmacKeyFile: repoPath('input/HMACKey384.json'),
    saltSeedFile: repoPath('input/SaltSeed384.json'),
    commonDir: example => repoPath(`shoc/output/common-sha384/${example}/`)
  },
  sha512: {
    hmacKeyFile: repoPath('input/HMACKey512.json'),
    saltSeedFile: repoPath('input/SaltSeed512.json'),
    commonDir: example => repoPath(`shoc/output/common-sha512/${example}/`)
  }
}

export const suites = [
  {
    suiteName: 'mldsa44-sd-2024',
    hash: 'sha256',
    keyFile: repoPath('input/KeysMLDSA.json'),
    keyName: 'mldsa44',
    sigAlg: ml_dsa44
  },
  {
    suiteName: 'slhdsa128-sd-2024',
    hash: 'sha256',
    keyFile: repoPath('input/KeysSLHDSA.json'),
    keyName: 'slh128s',
    sigAlg: slh_dsa_sha2_128s
  },
  {
    suiteName: 'falcon512-sd-2024',
    hash: 'sha256',
    keyFile: repoPath('input/KeysFALCON.json'),
    keyName: 'falcon512',
    sigAlg: falcon512padded
  },
  {
    suiteName: 'mldsa65-sd-2024',
    hash: 'sha384',
    keyFile: repoPath('input/KeysMLDSA.json'),
    keyName: 'mldsa65',
    sigAlg: ml_dsa65
  },
  {
    suiteName: 'mldsa87-sd-2024',
    hash: 'sha512',
    keyFile: repoPath('input/KeysMLDSA.json'),
    keyName: 'mldsa87',
    sigAlg: ml_dsa87
  }
]

// A suite's output directory for an example.
export const suiteDir = (suite, example) => repoPath(`shoc/output/${suite.suiteName}/${example}/`)
