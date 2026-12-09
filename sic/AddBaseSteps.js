/*
    Walking through the steps and generating test vectors for  creating ("Add")
    a base SD proof using selective disclosure primitive functions. The higher
    level steps are *transformation*, *hashing*, and *serialization*.

    Runs for each SIC suite in sic/suites.js (ecdsa-sd-2023 with P-256,
    ecdsa-sd-2026 with P-384 and with P-521); choose with --suite.
*/

import { serializeBaseProofValue } from './proofValue.js'
import { selectSuites, sicOptions, stripMultikeyHeader } from './suites.js'
import { examples, selectExamples } from '../lib/examples.js'
import { hashingSD, proofConfigCanon, transformSD} from '../lib/sdCommon.js'
import { getHash } from '../lib/hashes.js'
import { mkdir, readFile, writeFile } from 'fs/promises'
import jsonld from 'jsonld'
import { localLoader } from '../lib/documentLoader.js'
import { hmac } from '@noble/hashes/hmac.js'
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js'
import { klona } from 'klona'
import { base58btc } from 'multiformats/bases/base58'
import { base64url } from 'multiformats/bases/base64'

// For serialization of JavaScript Map via JSON
function replacerMap (key, value) { // See https://stackoverflow.com/questions/29085197/how-do-you-json-stringify-an-es6-map
  if (value instanceof Map) {
    return {
      dataType: 'Map',
      value: Array.from(value.entries()) // or with spread: value: [...value]
    }
  } else {
    return value
  }
}

// Examples supported; choose examples with --example
const exampleNames = ['wind', 'employ', 'prc']

const selectedExamples = selectExamples(exampleNames, sicOptions)
for (const suite of selectSuites()) {
  for (const name of selectedExamples) {
    console.log(`*** Suite: ${suite.cryptosuite} (${suite.curveName}), Example: ${name} ***`)
    await generate(suite, examples[name], suite.outputDir(name))
  }
}

async function generate (suite, example, baseDir) {
  await mkdir(baseDir, { recursive: true })

  jsonld.documentLoader = localLoader // Local loader for JSON-LD
  // The suite's hash: SHA-256 (P-256), SHA-384 (P-384) or SHA-512 (P-521)
  const { fn: hash, outputLength: hashLength } = getHash(suite.hash)

  // Read input document from a file
  const document = JSON.parse(
    await readFile(example.unsigned))

  // Obtain key material and process into byte array format
  const keyMaterial = JSON.parse(
    await readFile(suite.keyFile))
  // HMAC/PRF key material -- Shared between issuer and holder
  const hmacKeyString = keyMaterial.hmacKeyString
  const hmacKey = hexToBytes(hmacKeyString)
  if (hmacKey.length !== hashLength) {
    throw new Error(`HMAC key must be ${hashLength} bytes for ${suite.hash}`)
  }
  // proof specific key material. Used only for one proof, secret key is not kept.
  // It uses the same curve as the issuer's key.
  const proofsecretKey = stripMultikeyHeader(
    base58btc.decode(keyMaterial.proofKeyPair.secretKeyMultibase), suite.privPrefix, 'Proof secret key')
  const proofPublicKey = base58btc.decode(keyMaterial.proofKeyPair.publicKeyMultibase) // Leave prefix on
  stripMultikeyHeader(proofPublicKey, suite.pubPrefix, 'Proof public key')
  // Sample long term issuer signing key
  const secretKey = stripMultikeyHeader(
    base58btc.decode(keyMaterial.baseKeyPair.secretKeyMultibase), suite.privPrefix, 'Issuer secret key')
  const publicKeyMultibase = keyMaterial.baseKeyPair.publicKeyMultibase

  const options = { documentLoader: localLoader }

  // **Proof Configuration Options**
  // Set proof options per draft
  const proofOptions = {}
  proofOptions.type = 'DataIntegrityProof'
  proofOptions.cryptosuite = suite.cryptosuite
  proofOptions.created = suite.created
  proofOptions.verificationMethod = 'did:key:' + publicKeyMultibase + '#' + publicKeyMultibase
  proofOptions.proofPurpose = 'assertionMethod'
  proofOptions['@context'] = document['@context'] // also done in proof config now
  await writeFile(baseDir + 'addProofConfig.json', JSON.stringify(proofOptions, null, 2))

  // Canonicalize Proof Configuration
  const proofCanon = await proofConfigCanon(proofOptions, document, suite.hash)
  await writeFile(baseDir + 'addProofConfigCanon.txt', proofCanon)

  // **Transformation Step**

  // const hmacFunc = await createHmac({ key: hmacKey })
  // const labelMapFactoryFunction = createHmacIdLabelMapFunction({ hmac: hmacFunc })

  /* Initialize groupDefinitions to a map with an entry with a key of the string
     "mandatory" and a value of mandatoryPointers. */
  const mandatoryPointers = JSON.parse(
    await readFile(
      example.mandatory
    )
  )

  // General SD transform, note  true ==> legacy ECDSA-SD label map
  const {mandatory, nonMandatory} = await transformSD(document, mandatoryPointers, hmacKey, true, suite.hash);

  const transformed = { mandatoryPointers, mandatory, nonMandatory, hmacKey }
  // Converting maps to arrays of entries for test vector production not required
  // for algorithm.
  const transformOutput = { mandatoryPointers, mandatory, nonMandatory, hmacKeyString }
  await writeFile(baseDir + 'addBaseTransform.json', JSON.stringify(transformOutput, replacerMap, 2))



  // For illustration purposes **only** show the canonicalized document nquads
  // **NOT** a required step  **START**
  // RDFC-1.0 with the suite's hash (jsonld takes it in canonizeOptions)
  const documentCanonQuads = await jsonld.canonize(document,
    { canonizeOptions: { algorithm: 'RDFC-1.0', messageDigestAlgorithm: suite.hash } }) // block of text
  const documentCanon = documentCanonQuads.split('\n').slice(0, -1).map(q => q + '\n') // array
  await writeFile(baseDir + 'addBaseDocCanon.json', JSON.stringify(documentCanon, null, 2))
  // HMAC based bnode replacement function
  const bnodeIdMap = new Map() // Keeps track of old blank node ids and their replacements
  function hmacID (bnode) {
    if (bnodeIdMap.has(bnode)) {
      return bnodeIdMap.get(bnode)
    }
    // console.log(`bnode: ${bnode}`)
    const hmacBytes = hmac(hash, hmacKey, utf8ToBytes(bnode.split('_:')[1])) // only use the c14nx part
    const newId = '_:' + base64url.encode(hmacBytes)
    bnodeIdMap.set(bnode, newId)
    return newId
  }
  // Using JavaScripts string replace with global regex and above replacement function
  const hmacQuads = documentCanonQuads.replace(/(_:c14n[0-9]+)/g, hmacID)
  // console.log(hmacQuads)
  // console.log(bnodeIdMap)
  const sortedHMACQuads = hmacQuads.split('\n').slice(0, -1).map(q => q + '\n').sort()
  await writeFile(baseDir + 'addBaseDocHMACCanon.json', JSON.stringify(sortedHMACQuads, null, 2))
  // **END**


  // **Hashing Step**
  const {proofHash, mandatoryHash} = hashingSD(mandatory, proofCanon, suite.hash);

  const hashData = klona(transformed)
  hashData.proofHash = proofHash
  hashData.mandatoryHash = mandatoryHash
  // For test vector purposes convert maps to arrays of pairs and uint8arrays to hex
  // and don't rewrite the transformed information.


  const hashDataOutput = {}
  hashDataOutput.proofHash = bytesToHex(proofHash)
  hashDataOutput.mandatoryHash = bytesToHex(mandatoryHash)
  await writeFile(baseDir + 'addHashData.json', JSON.stringify(hashDataOutput, null, 2))

  /* 3.5.5 Base Proof Serialization (ecdsa-sd-2023)
    Initialize proofHash, mandatoryPointers, mandatoryHash, nonMandatory, and hmacKey
    to the values associated with their property names hashData.
  */

  // Initialize signatures to an array where each element holds the result of digitally signing
  // the UTF-8 representation of each N-Quad string in nonMandatory, in order.
  const signatures = []
  nonMandatory.forEach(function (value, key) {
    const msgHash = hash(utf8ToBytes(value)) // Hash is done outside of the algorithm in noble/curve case.
    // The message is already hashed, so prehash: false (noble v2 hashes by
    // default). lowS: false keeps noble v1's output (v2 normalizes to low-S).
    const signature = suite.curve.sign(msgHash, proofsecretKey, { prehash: false, lowS: false })
    signatures.push(signature)
    // console.log(`value: ${value}, sig: ${signature.toCompactHex()}`);
  })

  // 3.4.1 serializeSignData
  // The following algorithm serializes the data that is to be signed by the private key associated
  // with the base proof verification method. The required inputs are the proof options hash (proofHash),
  // the proof-scoped multikey-encoded public key (publicKey), and the mandatory hash (mandatoryHash).
  // A single sign data value, represented as series of bytes, is produced as output.
  // Return the concatenation of proofHash, publicKey, and mandatoryHash, in that order, as sign data.
  const signData = concatBytes(proofHash, proofPublicKey, mandatoryHash)
  const baseSignature = suite.curve.sign(hash(signData), secretKey, { prehash: false, lowS: false })
  // baseSignature, publicKey, hmacKey, signatures, and mandatoryPointers are inputs to
  // 3.4.2 serializeBaseProofValue. This seems like a good test vector
  const rawBaseSignatureInfo = {
    baseSignature: bytesToHex(baseSignature),
    publicKey: keyMaterial.proofKeyPair.publicKeyMultibase,
    signatures: signatures.map(sig => bytesToHex(sig)),
    mandatoryPointers
  }
  // console.log(rawBaseSignatureInfo);
  await writeFile(baseDir + 'addRawBaseSignatureInfo.json', JSON.stringify(rawBaseSignatureInfo, null, 2))

  /* 3.4.2 serializeBaseProofValue
  The following algorithm serializes the base proof value, including the base signature, public key,
  HMAC key, signatures, and mandatory pointers. The required inputs are a base signature baseSignature,
  a public key publicKey, an HMAC key hmacKey, an array of signatures, and an array of mandatoryPointers.
  A single base proof string value is produced as output.

  Initialize a byte array, proofValue, that starts with the ECDSA-SD base proof header bytes 0xd9, 0x5d, and 0x00.

  Initialize components to an array with five elements containing the values of: baseSignature, publicKey, hmacKey,
   signatures, and mandatoryPointers.

  CBOR-encode components and append it to proofValue.

  Initialize baseProof to a string with the multibase-base64url-no-pad-encoding of proofValue. That is, return a
   string starting with "u" and ending with the base64url-no-pad-encoded value of proofValue.
  Return baseProof as base proof.
  */
  const baseProof = serializeBaseProofValue({
    baseSignature, publicKey: proofPublicKey, hmacKey, signatures, mandatoryPointers
  })
  // console.log(baseProof)
  // console.log(`Length of baseProof is ${baseProof.length} characters`)

  // Construct and Write Signed Document
  const signedDocument = klona(document)
  delete proofOptions['@context']
  signedDocument.proof = proofOptions
  signedDocument.proof.proofValue = baseProof
  console.log(JSON.stringify(signedDocument, null, 2))
  await writeFile(baseDir + 'addSignedSDBase.json', JSON.stringify(signedDocument, null, 2))
}
