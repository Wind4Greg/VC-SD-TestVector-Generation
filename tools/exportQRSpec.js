/*
    Export the SHoC test vectors in the layout used by the VC-DI-Quantum-
    Resistant specification (https://github.com/w3c/vc-di-quantum-resistant),
    Appendix "Quantum Safe Selective Disclosure".

    Usage:
      node tools/exportQRSpec.js [--example <name>] [--out <dir>]

    Writes <out>/inputs/ and <out>/pqc-sd/ (default out: shoc/output/qr-spec),
    matching the spec's testVectors/ directory. To update the spec, export
    straight into it:
      node tools/exportQRSpec.js --out <spec repo>/testVectors

    The spec also has SHoC vectors for suites this repo doesn't generate
    (sqisign1-sd-2024, maintained separately). The shared files
    pqc-sd/specificHashes.json and pqc-sd/specificSignatures.json are merged
    rather than overwritten: entries for other suites already in <out> are
    kept. Don't `cp` the default output over the spec, which would drop them.

    Per-suite outputs are split into parts common to the suites that share
    a hash and signature-specific parts (proofHash, toSign, signature). The
    script checks that the common parts really are identical within each
    hash group and exits non-zero if they are not. SHA-256 suites
    (mldsa44-sd-2024, slhdsa128-sd-2024, falcon512-sd-2024) share
    pqc-sd/common-outputs/; SHA-384 suites (mldsa65-sd-2024) share
    pqc-sd/common-outputs-sha384/. The signature-specific files hold every
    suite.
*/
import { mkdir, readFile, writeFile, copyFile } from 'node:fs/promises'
import path from 'node:path'
import { parseArgs } from 'node:util'
import { repoPath } from '../lib/paths.js'

import { suites } from '../shoc/suites.js'

const SUITES = suites.map(s => s.suiteName)

// Per hash: the inputs to export and the spec directory for common outputs
const hashExports = {
  sha256: { inputs: ['SaltSeed.json', 'SHoCPadding.json'], commonOut: 'pqc-sd/common-outputs', commonIn: 'common' },
  sha384: { inputs: ['SaltSeed384.json', 'HMACKey384.json'], commonOut: 'pqc-sd/common-outputs-sha384', commonIn: 'common-sha384' }
}

const { values } = parseArgs({
  options: {
    example: { type: 'string', short: 'e', default: 'employ' },
    out: { type: 'string', short: 'o', default: 'shoc/output/qr-spec' }
  }
})
const example = values.example
const outDir = path.resolve(values.out.startsWith('/') ? values.out : repoPath(values.out))

const readJSON = async rel => JSON.parse(await readFile(repoPath(rel), 'utf8'))
const suiteFile = (suite, file) => readJSON(`shoc/output/${suite}/${example}/${file}`)

const written = []
async function write (rel, data) {
  const file = path.join(outDir, rel)
  await mkdir(path.dirname(file), { recursive: true })
  await writeFile(file, JSON.stringify(data, null, 2))
  written.push(rel)
}
async function copy (fromRel, toRel) {
  const file = path.join(outDir, toRel)
  await mkdir(path.dirname(file), { recursive: true })
  await copyFile(repoPath(fromRel), file)
  written.push(toRel)
}

// Remove the named fields and check what remains is identical across the
// given suites.
function commonPart (names, bySuite, specificKeys, description) {
  const parts = bySuite.map(obj => {
    const rest = { ...obj }
    for (const k of specificKeys) delete rest[k]
    return rest
  })
  const first = JSON.stringify(parts[0])
  parts.forEach((p, i) => {
    if (JSON.stringify(p) !== first) {
      throw new Error(`${description}: ${names[i]} differs from ${names[0]} outside ${specificKeys.join(', ') || '(nothing)'}`)
    }
  })
  return parts[0]
}
const loadAll = (names, file) => Promise.all(names.map(s => suiteFile(s, file)))

// Write a per-suite file, keeping entries for other suites already in <out>
async function writeMerged (rel, bySuite) {
  let existing = {}
  try {
    existing = JSON.parse(await readFile(path.join(outDir, rel), 'utf8'))
  } catch {
    // no existing file
  }
  const kept = Object.keys(existing).filter(k => !SUITES.includes(k))
  if (kept.length > 0) console.log(`${rel}: kept existing entries for ${kept.join(', ')}`)
  await write(rel, { ...existing, ...bySuite })
}

// Signature-specific values for every suite, collected across hash groups
const specificHashes = {}
const specificSignatures = {}

for (const [hash, settings] of Object.entries(hashExports)) {
  const names = suites.filter(s => s.hash === hash).map(s => s.suiteName)
  if (names.length === 0) continue
  const commonIn = file => readJSON(`shoc/output/${settings.commonIn}/${example}/${file}`)
  const out = settings.commonOut

  // Inputs
  for (const input of settings.inputs) await copy(`input/${input}`, `inputs/${input}`)

  // Base proof: common outputs
  await write(`${out}/addBaseTransform.json`, await commonIn('addBaseTransform.json'))
  await write(`${out}/addSalts.json`, await commonIn('addSalts.json'))
  await write(`${out}/addShuffle.json`, await commonIn('addShuffle.json'))
  const merkleData = await commonIn('addMerkleData.json')
  await write(`${out}/addMerkleData.json`, merkleData)

  const hashData = await loadAll(names, 'addHashData.json')
  const { mandatoryHash, treeSize, merkleRoot } =
    commonPart(names, hashData, ['proofHash', 'toSign'], `${hash} addHashData.json`)
  if (treeSize !== merkleData.treeSize || merkleRoot !== merkleData.merkleRoot) {
    throw new Error(`${hash}: addHashData.json treeSize/merkleRoot do not match addMerkleData.json`)
  }
  await write(`${out}/addMandatoryHash.json`, { mandatoryHash })

  // Base proof: signature-specific outputs
  names.forEach((s, i) => { specificHashes[s] = { proofHash: hashData[i].proofHash, toSign: hashData[i].toSign } })
  for (const s of names) {
    await write(`pqc-sd/${s}/addSignedSDBase.json`, await suiteFile(s, 'addSignedSDBase.json'))
  }

  // Derived proof: common outputs
  const disclosure = await loadAll(names, 'derivedDisclosureData.json')
  await write(`${out}/derivedDisclosure.json`,
    commonPart(names, disclosure, ['signature'], `${hash} derivedDisclosureData.json`))
  await write(`${out}/derivedSubtreeProof.json`,
    commonPart(names, await loadAll(names, 'derivedSubtreeProof.json'), [], `${hash} derivedSubtreeProof.json`))
  await write(`${out}/derivedUnsignedReveal.json`,
    commonPart(names, await loadAll(names, 'derivedUnsignedReveal.json'), [], `${hash} derivedUnsignedReveal.json`))

  // Derived proof: signature-specific outputs. The derived proof carries the
  // base signature, so it must match the one recovered from the base proof.
  const recovered = await loadAll(names, 'derivedRecoveredBaseData.json')
  names.forEach((s, i) => {
    if (recovered[i].signature !== disclosure[i].signature) {
      throw new Error(`${s}: disclosure signature differs from the base proof signature`)
    }
    specificSignatures[s] = { signature: disclosure[i].signature }
  })
  for (const s of names) {
    await write(`pqc-sd/${s}/derivedRevealDocument.json`, await suiteFile(s, 'derivedRevealDocument.json'))
  }
}

await writeMerged('pqc-sd/specificHashes.json', specificHashes)
await writeMerged('pqc-sd/specificSignatures.json', specificSignatures)

console.log(`Wrote ${written.length} files to ${outDir}:`)
for (const rel of written) console.log(`  ${rel}`)
