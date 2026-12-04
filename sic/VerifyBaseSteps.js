/*
    Walking through the steps for verifying a base SD proof.
*/
import { repoPath } from '../lib/paths.js'
import { parseBaseProofValue } from './proofValue.js'
import { selectExamples } from '../lib/examples.js'
import { mkdir, readFile } from 'fs/promises'
import { klona } from 'klona'
import {
  createHmac, createHmacIdLabelMapFunction, canonicalizeAndGroup
} from '@digitalbazaar/di-sd-primitives'
import jsonld from 'jsonld'
import { sha256 } from '@noble/hashes/sha2.js'
import { p256 } from '@noble/curves/nist.js'
import { localLoader } from '../lib/documentLoader.js'
import { bytesToHex, concatBytes, utf8ToBytes } from '@noble/hashes/utils.js'
import { base58btc } from 'multiformats/bases/base58'
import { base64url } from 'multiformats/bases/base64'

// Output directory for each supported example; choose examples with --example
const outputDirs = {
  wind: repoPath('sic/output/ecdsa-sd-2023/wind/'),
  employ: repoPath('sic/output/ecdsa-sd-2023/employ/'),
  prc: repoPath('sic/output/ecdsa-sd-2023/prc/')
}

for (const name of selectExamples(Object.keys(outputDirs))) {
  console.log(`*** Example: ${name} ***`)
  await verifyExample(outputDirs[name])
}

async function verifyExample (baseDir) {
  await mkdir(baseDir, { recursive: true })

  jsonld.documentLoader = localLoader // Local loader for JSON-LD

  // Read base signed document from a file
  const document = JSON.parse(
    await readFile(
      baseDir + 'addSignedSDBase.json'
    )
  )

  const options = { documentLoader: localLoader }

  // parseBaseProofValue:
  const proof = document.proof
  delete document.proof // IMPORTANT: all work uses document without proof
  const { baseSignature, publicKey: proofPublicKey, hmacKey, signatures, mandatoryPointers } =
    parseBaseProofValue(proof.proofValue)
  // setup HMAC stuff
  const hmac = await createHmac({ key: hmacKey })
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
  proofConfig['@context'] = document['@context']
  delete proofConfig.proofValue // Don't forget to remove this
  const proofCanon = await jsonld.canonize(proofConfig)
  const proofHash = sha256(utf8ToBytes(proofCanon))
  console.log(`proofHash: ${bytesToHex(proofHash)}`)
  const mandatoryCanon = [...mandatoryMatch.values()].join('')
  const mandatoryHash = sha256(utf8ToBytes(mandatoryCanon))
  console.log(`mandatory hash: ${bytesToHex(mandatoryHash)}`)
  const signData = concatBytes(proofHash, proofPublicKey, mandatoryHash)
  // Get issuer public key
  // console.log(proof.verificationMethod.split('did:key:'))
  const encodedPbk = proof.verificationMethod.split('did:key:')[1].split('#')[0]
  let pbk = base58btc.decode(encodedPbk)
  pbk = pbk.slice(2, pbk.length) // First two bytes are multi-format indicator
  console.log(`Public Key hex: ${bytesToHex(pbk)}, Length: ${pbk.length}`)
  let verificationResult = p256.verify(baseSignature, sha256(signData), pbk, { prehash: false, lowS: false })
  console.log(`baseSignature verified: ${verificationResult}`)
  // Check each non-mandatory nquad signature
  const nonMandatory = [...mandatoryNonMatch.values()]
  let baseVerified = verificationResult
  nonMandatory.forEach((value, index) => {
    verificationResult = p256.verify(signatures[index], sha256(utf8ToBytes(value)), proofPublicKey.slice(2), { prehash: false, lowS: false })
    console.log(`Signature ${index} verified: ${verificationResult}`)
    baseVerified &&= verificationResult
  })
  console.log(`Base proof verified: ${baseVerified}`)
}
