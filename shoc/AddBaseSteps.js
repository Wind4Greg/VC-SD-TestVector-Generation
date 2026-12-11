/*
    Walking through the steps and generating test vectors for creating ("Add")
    a base SHoC proof (Salted Hash of Claims with Merkle tree aggregation)
    for the post-quantum SD cryptosuites. The higher level steps are
    *transformation*, *hashing*, *Merkleization* and *serialization*.

    This has been reordered so that the steps that don't depend on the
    signature algorithm come first, and their outputs are shared by all the
    suites that use the same hash (see shoc/suites.js): the transformation,
    the salts derived from the salt seed, the leaf hashes and the Merkle root.
    They are computed once per hash: SHA-256 for mldsa44-sd-2024,
    slhdsa128-sd-2024 and falcon512-sd-2024, SHA-384 for mldsa65-sd-2024.

    Spec sections (VC-Data-Integrity): TransformSD, HashSD, MerkleizeSD,
    ShuffleSD, DeriveSaltsSD, MTH, SerializeBase-SHoC.

    Keyed padding shuffle (draft, see shoc/shuffle.js): the issuer pads the
    non-mandatory statements to treeSize leaves and the blank node labels to
    totalLabels ranks (input/SHoCPadding.json), and orders the leaves by a
    keyed shuffle from the HMAC key. totalLabels goes into the base proof.

    The HMAC key and salt seed are fixed (input/HMACKey*.json,
    input/SaltSeed*.json) so that the test vectors are reproducible. The spec
    requires a fresh random salt seed for every real proof.
*/

import { serializeBaseProofValue } from './proofValue.js';
import { deriveSalts, uint64be } from './salts.js';
import { leafHash, mth } from './merkle.js';
import { leafStatement, shuffleSD } from './shuffle.js';
import { hashSettings, suites, suiteDir } from './suites.js';
import { examples, selectExamples } from '../lib/examples.js';
import { hashingSD, proofConfigCanon, transformSD } from '../lib/sdCommon.js';
import { mkdir, readFile, writeFile } from "fs/promises";
import jsonld from "jsonld";
import { localLoader } from "../lib/documentLoader.js";
import { repoPath } from '../lib/paths.js';
import { bytesToHex, concatBytes, hexToBytes } from "@noble/hashes/utils.js";
import { klona } from "klona";

// For serialization of JavaScript Map via JSON
function replacerMap(key, value) {
  // See https://stackoverflow.com/questions/29085197/how-do-you-json-stringify-an-es6-map
  if (value instanceof Map) {
    return {
      dataType: "Map",
      value: Array.from(value.entries()), // or with spread: value: [...value]
    };
  } else {
    return value;
  }
}

jsonld.documentLoader = localLoader; // Local loader for JSON-LD

// SHoC test vectors are only generated for the "employ" example so far
const exampleName = selectExamples(["employ"])[0];
const example = examples[exampleName];

// Read input document and mandatory pointers from files
const document = JSON.parse(
  await readFile(example.unsigned),
);
const mandatoryPointers = JSON.parse(
  await readFile(example.mandatory),
);
// Issuer-chosen padding: the padded leaf count and blank node count
const padding = JSON.parse(await readFile(repoPath('input/SHoCPadding.json')));

/*
  The steps that don't depend on the signature algorithm, for one hash:
  transformation and Merkleization. Writes the shared outputs to the hash's
  common directory and returns what the signature steps need.
*/
async function commonSteps(hash) {
  const settings = hashSettings[hash];
  const baseDir = settings.commonDir(exampleName);
  await mkdir(baseDir, { recursive: true });
  console.log(`Common steps for ${hash}, writing to ${baseDir}`);

  // HMAC/PRF key material -- Shared between issuer and holder
  const { hmacKeyString } = JSON.parse(await readFile(settings.hmacKeyFile));
  const hmacKey = hexToBytes(hmacKeyString);

  // Salt seed -- fixed for reproducible test vectors, see the note above
  const { saltSeedString } = JSON.parse(await readFile(settings.saltSeedFile));
  const saltSeed = hexToBytes(saltSeedString);

  // **Transformation Step** (TransformSD)
  // General SD transform, false ==> shuffled label map (not the legacy
  // ECDSA-SD one), with ranks padded to totalLabels. The hash is used for
  // the HMAC and RDF canonicalization.
  const { totalLabels } = padding;
  const { mandatory, nonMandatory } = await transformSD(document, mandatoryPointers, hmacKey, false, hash,
    { totalLabels });

  // As output the transformation algorithm wants us to return an object with
  // "mandatoryPointers" set to mandatoryPointers, "mandatory" set to mandatory,
  // "nonMandatory" set to nonMandatory, and "hmacKey" set to hmacKey.
  const transformed = { mandatoryPointers, mandatory, nonMandatory, hmacKey };
  // Converting maps to arrays of entries for test vector production not required
  // for algorithm.
  const transformOutput = {
    mandatoryPointers,
    mandatory,
    nonMandatory,
    hmacKeyString,
  };
  await writeFile(
    baseDir + "addBaseTransform.json",
    JSON.stringify(transformOutput, replacerMap, 2),
  );

  // **Merkleization Step** (MerkleizeSD)

  // ShuffleSD: pad the non-mandatory statements with dummy leaves to the
  // issuer-chosen treeSize and order all leaves by keyed sort keys.
  const nonMandatoryStatements = [...nonMandatory.values()];
  const { treeSize } = padding;
  const { leaves } = shuffleSD({ hmacKey, hash, statements: nonMandatoryStatements, treeSize });
  await writeFile(
    baseDir + "addShuffle.json",
    JSON.stringify({
      nonMandatoryCount: nonMandatoryStatements.length,
      treeSize,
      totalLabels,
      leaves: leaves.map((statement, slot) => statement === null ? { slot, dummy: true } : { slot, statement }),
    }, null, 2),
  );

  // DeriveSaltsSD: salts[i] = HMAC-Hash(saltSeed, uint64be(i)), first half
  const salts = deriveSalts(saltSeed, treeSize, hash);
  await writeFile(
    baseDir + "addSalts.json",
    JSON.stringify({
      saltSeed: bytesToHex(saltSeed),
      salts: salts.map((s) => bytesToHex(s)),
    }, null, 2),
  );

  // Leaf hash j = H(0x00 || salts[j] || UTF-8(leaves[j])), where a dummy
  // leaf has the empty statement, then the Merkle Tree Hash over the leaf
  // hashes gives the root that gets signed.
  const leafHashes = leaves.map((leaf, j) => leafHash(salts[j], leafStatement(leaf), hash));
  const merkleRoot = mth(leafHashes, hash);
  await writeFile(
    baseDir + "addMerkleData.json",
    JSON.stringify({
      treeSize,
      leafHashes: leafHashes.map((h) => bytesToHex(h)),
      merkleRoot: bytesToHex(merkleRoot),
    }, null, 2),
  );
  console.log(`treeSize: ${treeSize}, merkleRoot: ${bytesToHex(merkleRoot)}`);

  return { transformed, mandatory, hmacKey, saltSeed, treeSize, merkleRoot, totalLabels };
}

// Signature specific steps, for one suite
async function signatureSteps(suite, common) {
  console.log(`Working on test case: ${suite.suiteName}`);
  const { hash } = suite;
  const { transformed, mandatory, hmacKey, saltSeed, treeSize, merkleRoot, totalLabels } = common;
  const baseDir = suiteDir(suite, exampleName);
  await mkdir(baseDir, { recursive: true });
  // Obtain key material and process into byte array format
  const keyMaterial = JSON.parse(
    await readFile(suite.keyFile),
  );
  // **Proof Configuration Options**
  // Set proof options per draft
  // Proof Configuration Step
  // Sample long term issuer signing key
  const secretKey = hexToBytes(keyMaterial[suite.keyName].secretKeyHex);
  const publicKeyMultibase = keyMaterial[suite.keyName].publicKeyMultibase;
  const proofConfig = {};
  proofConfig.type = "DataIntegrityProof";
  proofConfig.cryptosuite = suite.suiteName;
  proofConfig.created = "2026-04-15T23:36:38Z";
  proofConfig.verificationMethod = "did:key:" + publicKeyMultibase;
  proofConfig.proofPurpose = "assertionMethod";
  proofConfig["@context"] = document["@context"];
  await writeFile(
    baseDir + "addProofConfig.json",
    JSON.stringify(proofConfig, null, 2),
  );

  const proofCanon = await proofConfigCanon(proofConfig, document, hash);
  await writeFile(baseDir + "addProofConfigCanon.txt", proofCanon);

  /* **Hashing Step** (HashSD)
   "The required inputs to this algorithm are a transformed data document (transformedDocument)
   and canonical proof configuration (canonicalProofConfig). A hash data value represented as an
   object is produced as output. " In the SHoC approach the salted hash data
   from MerkleizeSD (saltSeed, treeSize, merkleRoot) is added to it. */

  const { proofHash, mandatoryHash } = hashingSD(mandatory, proofCanon, hash);
  const hashData = klona(transformed);
  hashData.proofHash = proofHash;
  hashData.mandatoryHash = mandatoryHash;
  hashData.saltSeed = saltSeed;
  hashData.treeSize = treeSize;
  hashData.merkleRoot = merkleRoot;

  // **SerializeBase-SHoC**
  // toSign = proofHash || mandatoryHash || uint64be(treeSize) || merkleRoot.
  // The salt seed is not signed; the salts are bound to the root through
  // the leaf hashes.
  const toSign = concatBytes(
    hashData.proofHash,
    hashData.mandatoryHash,
    uint64be(hashData.treeSize),
    hashData.merkleRoot,
  );
  // For test vector purposes convert uint8arrays to hex and don't rewrite
  // the transformed information.
  const hashDataOutput = {
    proofHash: bytesToHex(proofHash),
    mandatoryHash: bytesToHex(mandatoryHash),
    treeSize,
    merkleRoot: bytesToHex(merkleRoot),
    toSign: bytesToHex(toSign),
  };
  await writeFile(
    baseDir + "addHashData.json",
    JSON.stringify(hashDataOutput, null, 2),
  );

  // Note that the extraEntropy option makes ML-DSA and SLH-DSA signing
  // deterministic; it may have no effect for Falcon.
  const signature = suite.sigAlg.sign(toSign, secretKey, { extraEntropy: false });

  // Components: signature, hmacKey, saltSeed, treeSize, merkleRoot,
  // mandatoryPointers, totalLabels, behind the header bytes 0xd9, 0x5d, 0x12.
  const baseProof = serializeBaseProofValue({
    signature, hmacKey, saltSeed, treeSize, merkleRoot, mandatoryPointers, totalLabels,
  });
  console.log(`Length of baseProof is ${baseProof.length} characters`);

  // Construct and Write Signed Document
  const signedDocument = klona(document);
  delete proofConfig["@context"];
  signedDocument.proof = proofConfig;
  signedDocument.proof.proofValue = baseProof;
  await writeFile(
    baseDir + "addSignedSDBase.json",
    JSON.stringify(signedDocument, null, 2),
  );
}

// Common steps once per hash, then each suite that uses that hash
for (const hash of new Set(suites.map((s) => s.hash))) {
  const common = await commonSteps(hash);
  for (const suite of suites.filter((s) => s.hash === hash)) {
    await signatureSteps(suite, common);
  }
}
