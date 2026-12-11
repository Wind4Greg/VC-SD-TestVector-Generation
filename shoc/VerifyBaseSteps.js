/*
    Walking through the steps for verifying a SHoC base proof. This is a
    holder-side check (the spec defines no base proof verification): the
    holder rebuilds the Merkle root from the salt seed and the non-mandatory
    statements, checks it against the root in the base proof, and checks the
    issuer's signature over proofHash || mandatoryHash || uint64be(treeSize)
    || merkleRoot.

    Keyed padding shuffle (draft, see shoc/shuffle.js): the label map's
    ranks are padded to the base proof's totalLabels, and the holder
    recomputes the padded, shuffled leaves from the HMAC key.

    Each suite's hash (shoc/suites.js) is used throughout: RDF
    canonicalization, the HMAC for the label map, the proof and mandatory
    hashes, and the salts and Merkle tree.
*/
import { parseBaseProofValue } from './proofValue.js';
import { deriveSalts, uint64be } from './salts.js';
import { leafHash, mth } from './merkle.js';
import { leafStatement, shuffleSD } from './shuffle.js';
import { suites, suiteDir } from './suites.js';
import { createHmac, getHash } from '../lib/hashes.js';
import { proofConfigCanon } from '../lib/sdCommon.js';
import { readFile } from "fs/promises";
import { klona } from "klona";
import { canonicalizeAndGroup } from "@digitalbazaar/di-sd-primitives";
import { createShuffledIdLabelMapFunction } from '../lib/labelMaps.js';
import jsonld from "jsonld";
import { localLoader } from "../lib/documentLoader.js";
import { bytesToHex, concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { base64url } from "multiformats/bases/base64";

jsonld.documentLoader = localLoader; // Local loader for JSON-LD

for (const suite of suites) {
  console.log(`SD Base Verification starting for ${suite.suiteName}`);
  const { hash } = suite;
  const hashFunc = getHash(hash).fn;
  const baseDir = suiteDir(suite, "employ");

  // Read base signed document from a file
  const document = JSON.parse(
    await readFile(baseDir + "addSignedSDBase.json"),
  );

  // The hash also sets RDF canonicalization's message digest.
  const options = { documentLoader: localLoader, messageDigestAlgorithm: hash };

  // parseBaseProofValue:
  const proof = document.proof;
  delete document.proof; // IMPORTANT: all work uses document without proof
  const { signature, hmacKey, saltSeed, treeSize, merkleRoot, mandatoryPointers, totalLabels } =
    parseBaseProofValue(proof.proofValue, { hash });

  // Canonicalize with the shuffled label map and split into mandatory and
  // non-mandatory statements.
  const hmac = createHmac({ key: hmacKey, hash });
  const labelMapFactoryFunction = createShuffledIdLabelMapFunction({ hmac, totalLabels });
  const groups = {
    mandatory: mandatoryPointers,
  };
  const stuff = await canonicalizeAndGroup({
    document,
    labelMapFactoryFunction,
    groups,
    options,
  });
  const mandatoryMatch = stuff.groups.mandatory.matching;
  const nonMandatory = [...stuff.groups.mandatory.nonMatching.values()];

  // canonize proof configuration and hash it
  const proofConfig = klona(proof);
  delete proofConfig.proofValue; // Don't forget to remove this
  const proofCanon = await proofConfigCanon(proofConfig, document, hash);
  const proofHash = hashFunc(utf8ToBytes(proofCanon));
  console.log(`proofHash: ${bytesToHex(proofHash)}`);

  const mandatoryCanon = [...mandatoryMatch.values()].join("");
  const mandatoryHash = hashFunc(utf8ToBytes(mandatoryCanon));
  console.log(`mandatory hash: ${bytesToHex(mandatoryHash)}`);

  // Rebuild the Merkle root from the salt seed and the padded, shuffled
  // leaves (ShuffleSD)
  const treeSizeVerified = nonMandatory.length <= treeSize;
  console.log(`treeSize ${treeSize} covers the ${nonMandatory.length} non-mandatory statements: ${treeSizeVerified}`);
  let rootVerified = false;
  if (treeSizeVerified) {
    const { leaves } = shuffleSD({ hmacKey, hash, statements: nonMandatory, treeSize });
    const salts = deriveSalts(saltSeed, treeSize, hash);
    const leafHashes = leaves.map((leaf, j) => leafHash(salts[j], leafStatement(leaf), hash));
    rootVerified = bytesToHex(mth(leafHashes, hash)) === bytesToHex(merkleRoot);
  }
  console.log(`Merkle root verified: ${rootVerified}`);

  // Check the signature
  const toVerify = concatBytes(
    proofHash,
    mandatoryHash,
    uint64be(treeSize),
    merkleRoot,
  );

  // Get issuer public key
  const encodedPbk = proof.verificationMethod
    .split("did:key:")[1]
    .split("#")[0];
  let pbk = base64url.decode(encodedPbk);
  pbk = pbk.slice(2, pbk.length); // First two bytes are multi-format indicator
  console.log(`Public Key hex: Length: ${pbk.length}`);
  const signatureVerified = suite.sigAlg.verify(signature, toVerify, pbk);
  console.log(`Signature verified: ${signatureVerified}`);

  const baseVerified = treeSizeVerified && rootVerified && signatureVerified;
  console.log(`Base proof verified: ${baseVerified}`);
}
