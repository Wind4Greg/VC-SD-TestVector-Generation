/*
    Walking through the steps for verifying a derived SHoC selective
    disclosure proof, following VerifyDerived-SHoC in VC-Data-Integrity.

    The verifier hashes each disclosed statement with its salt from the
    derived proof, reconstructs the Merkle root from those leaf hashes and
    the subtree proof (VerifySubtreeProof), and checks the issuer's signature
    over proofHash || mandatoryHash || uint64be(treeSize) || root. Each
    suite's hash (shoc/suites.js) is used throughout, including RDF
    canonicalization of the presented document.

    Keyed padding shuffle (draft, see shoc/shuffle.js): leafIndexes and the
    salts arrive in the verifier's statement order. The verifier hashes
    statement i with salts[i], then sorts the (leafIndexes[i], leaf hash)
    pairs by leaf index before VerifySubtreeProof. Nothing else changes.

    Key initialization step: [3.4.9 createVerifyData](https://w3c.github.io/vc-di-ecdsa/#createverifydata)
*/
import { parseDerivedProofValue } from './proofValue.js';
import { uint64be } from './salts.js';
import { expectedProofLength, leafHash, verifySubtreeProof } from './merkle.js';
import { sortByLeafIndex } from './shuffle.js';
import { suites, suiteDir } from './suites.js';
import { createVerifyData } from '../lib/sdCommon.js';
import { readFile } from "fs/promises";
import jsonld from "jsonld";
import { localLoader } from "../lib/documentLoader.js";
import { bytesToHex, concatBytes } from "@noble/hashes/utils.js";
import { base64url } from "multiformats/bases/base64";

jsonld.documentLoader = localLoader; // Local loader for JSON-LD

for (const suite of suites) {
  const { hash } = suite;
  const baseDir = suiteDir(suite, "employ");

  // Read the derived (selectively disclosed) document
  const document = JSON.parse(
    await readFile(baseDir + "derivedRevealDocument.json"),
  );
  const proof = document.proof;

  //  **ParseDerived-SHoC**
  // Checks the header, the component types and lengths, that the leaf
  // indexes are distinct and within treeSize, and the treeSize policy bound.
  const { signature, treeSize, leafIndexes, salts, subtreeProof,
    compressedLabelMap, mandatoryIndexes } = parseDerivedProofValue(proof.proofValue, { hash });

  // get additional verify data
  const { proofHash, mandatoryHash, nonMandatory } =
    await createVerifyData(document, compressedLabelMap, mandatoryIndexes, false, hash);

  // **VerifyDerived-SHoC**
  let verified = true;
  const fail = (message) => {
    console.log(`Check failed: ${message}`);
    verified = false;
  };
  if (salts.length !== leafIndexes.length) {
    fail(`${salts.length} salts for ${leafIndexes.length} disclosed leaves`);
  }
  const ascending = [...leafIndexes].sort((a, b) => a - b);
  if (subtreeProof.length !== expectedProofLength(treeSize, ascending)) {
    fail(`subtree proof has ${subtreeProof.length} values, expected ${expectedProofLength(treeSize, ascending)}`);
  }
  // Every non-mandatory statement in the presented document must be
  // accounted for by exactly one leaf index.
  if (nonMandatory.length !== leafIndexes.length) {
    fail(`${nonMandatory.length} non-mandatory statements for ${leafIndexes.length} disclosed leaves`);
  }

  // Positional pairing: statement i is hashed with salts[i], and
  // leafIndexes[i] is its leaf slot. Sort the pairs by slot for
  // VerifySubtreeProof, which takes the leaves in ascending order.
  let reconstructedRoot = null;
  if (verified) {
    const disclosedLeafHashes = nonMandatory.map((statement, i) => leafHash(salts[i], statement, hash));
    const sorted = sortByLeafIndex(leafIndexes, disclosedLeafHashes);
    try {
      reconstructedRoot = verifySubtreeProof(treeSize, sorted.leafIndexes, sorted.leafHashes, subtreeProof, hash);
      console.log(`Reconstructed Merkle root: ${bytesToHex(reconstructedRoot)}`);
    } catch (error) {
      fail(`VerifySubtreeProof: ${error.message}`);
    }
  }

  if (verified) {
    // Get public key
    const encodedPbk = proof.verificationMethod.split("did:key:")[1];
    let pbk = base64url.decode(encodedPbk);
    pbk = pbk.slice(2, pbk.length); // First two bytes are multi-format indicator

    const toVerify = concatBytes(
      proofHash,
      mandatoryHash,
      uint64be(treeSize),
      reconstructedRoot,
    );
    const signatureVerified = suite.sigAlg.verify(signature, toVerify, pbk);
    console.log(`Base Signature verified: ${signatureVerified}`);
    verified &&= signatureVerified;
  }

  console.log(`${suite.suiteName} Derived document verified: ${verified}`);
}
