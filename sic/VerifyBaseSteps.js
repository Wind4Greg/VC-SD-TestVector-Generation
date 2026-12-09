/*
    Walking through the steps for verifying a base SD proof.

    Runs for each SIC suite in sic/suites.js (ecdsa-sd-2023 with P-256,
    ecdsa-sd-2026 with P-384 and with P-521); choose with --suite. The suite's
    hash is used for the HMAC labels, RDF canonicalization, the proof and
    mandatory hashes, and the ECDSA message digests.
*/
import { parseBaseProofValue } from './proofValue.js'
import { selectSuites, sicOptions, stripMultikeyHeader } from './suites.js'
import { selectExamples } from '../lib/examples.js'
import { proofConfigCanon } from '../lib/sdCommon.js'
import { createHmac, getHash } from '../lib/hashes.js'
import { mkdir, readFile } from 'fs/promises'
import { klona } from 'klona'
import {
  createHmacIdLabelMapFunction, canonicalizeAndGroup
} from '@digitalbazaar/di-sd-primitives'
import jsonld from 'jsonld'
import { localLoader } from '../lib/documentLoader.js'
import { bytesToHex, concatBytes, utf8ToBytes } from '@noble/hashes/utils.js'
import { base58btc } from 'multiformats/bases/base58'

// Examples supported; choose examples with --example
const exampleNames = ['wind', 'employ', 'prc']

const selectedExamples = selectExamples(exampleNames, sicOptions)
for (const suite of selectSuites()) {
  for (const name of selectedExamples) {
    console.log(`*** Suite: ${suite.cryptosuite} (${suite.curveName}), Example: ${name} ***`)
    await verifyExample(suite, suite.outputDir(name))
  }
}

async function verifyExample (suite, baseDir) {
  await mkdir(baseDir, { recursive: true })

  jsonld.documentLoader = localLoader // Local loader for JSON-LD
  const hash = getHash(suite.hash).fn

  // Read base signed document from a file
  const document = JSON.parse(
    await readFile(
      baseDir + 'addSignedSDBase.json'
    )
  )

  // RDF canonicalization uses the suite's hash
  const options = { documentLoader: localLoader, messageDigestAlgorithm: suite.hash }

  // parseBaseProofValue:
  const proof = document.proof
  if (proof.cryptosuite !== suite.cryptosuite) {
    throw new Error(`Unexpected cryptosuite ${proof.cryptosuite}`)
  }
  delete document.proof // IMPORTANT: all work uses document without proof
  const { baseSignature, publicKey: proofPublicKey, hmacKey, signatures, mandatoryPointers } =
    parseBaseProofValue(proof.proofValue)
  // setup HMAC stuff: HMAC with the suite's hash (the key is the hash output length)
  const hmac = createHmac({ key: hmacKey, hash: suite.hash })
  const labelMapFactoryFunction = createHmacIdLabelMapFunction({ hmac })

  const groups = {
    mandatory: mandatoryPointers
  }
  const stuff = await canonicalizeAndGroup({
    document,
    labelMapFactoryFunction,
    groups,
    options
  })
  const mandatoryMatch = stuff.groups.mandatory.matching
  const mandatoryNonMatch = stuff.groups.mandatory.nonMatching
  // Check baseSignature;
  // canonize proof configuration and hash it
  const proofConfig = klona(proof)
  delete proofConfig.proofValue // Don't forget to remove this
  const proofCanon = await proofConfigCanon(proofConfig, document, suite.hash)
  const proofHash = hash(utf8ToBytes(proofCanon))
  console.log(`proofHash: ${bytesToHex(proofHash)}`)
  const mandatoryCanon = [...mandatoryMatch.values()].join('')
  const mandatoryHash = hash(utf8ToBytes(mandatoryCanon))
  console.log(`mandatory hash: ${bytesToHex(mandatoryHash)}`)
  const signData = concatBytes(proofHash, proofPublicKey, mandatoryHash)
  // Get issuer public key, which has to be on the suite's curve
  // console.log(proof.verificationMethod.split('did:key:'))
  const encodedPbk = proof.verificationMethod.split('did:key:')[1].split('#')[0]
  const pbk = stripMultikeyHeader(base58btc.decode(encodedPbk), suite.pubPrefix,
    `Issuer public key (expected ${suite.curveName})`)
  console.log(`Public Key hex: ${bytesToHex(pbk)}, Length: ${pbk.length}`)
  // The proof-scoped key uses the same curve as the issuer's key
  const ephemeralPubKey = stripMultikeyHeader(proofPublicKey, suite.pubPrefix,
    `Proof-scoped public key (expected ${suite.curveName})`)
  let verificationResult = suite.curve.verify(baseSignature, hash(signData), pbk, { prehash: false, lowS: false })
  console.log(`baseSignature verified: ${verificationResult}`)
  // Check each non-mandatory nquad signature
  const nonMandatory = [...mandatoryNonMatch.values()]
  if (signatures.length !== nonMandatory.length) {
    throw new Error('signature and nonMandatory counts do not match')
  }
  let baseVerified = verificationResult
  nonMandatory.forEach((value, index) => {
    verificationResult = suite.curve.verify(signatures[index], hash(utf8ToBytes(value)), ephemeralPubKey, { prehash: false, lowS: false })
    console.log(`Signature ${index} verified: ${verificationResult}`)
    baseVerified &&= verificationResult
  })
  console.log(`Base proof verified: ${baseVerified}`)
}
