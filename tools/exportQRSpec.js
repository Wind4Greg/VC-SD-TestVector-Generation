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

    Per-suite outputs are split into a common part (identical across the
    three suites) and signature-specific parts (proofHash, toSign,
    signature). The script checks that the common parts really are identical
    across suites and exits non-zero if they are not.
*/
import { mkdir, readFile, writeFile, copyFile } from 'node:fs/promises'
import path from 'node:path'
import { parseArgs } from 'node:util'
import { repoPath } from '../lib/paths.js'

const SUITES = ['mldsa44-sd-2024', 'slhdsa128-sd-2024', 'falcon512-sd-2024']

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
const commonFile = file => readJSON(`shoc/output/common/${example}/${file}`)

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

// Remove the named fields and check what remains is identical across suites.
function commonPart (bySuite, specificKeys, description) {
  const parts = bySuite.map(obj => {
    const rest = { ...obj }
    for (const k of specificKeys) delete rest[k]
    return rest
  })
  const first = JSON.stringify(parts[0])
  parts.forEach((p, i) => {
    if (JSON.stringify(p) !== first) {
      throw new Error(`${description}: ${SUITES[i]} differs from ${SUITES[0]} outside ${specificKeys.join(', ')}`)
    }
  })
  return parts[0]
}
const perSuite = (bySuite, pick) => Object.fromEntries(SUITES.map((s, i) => [s, pick(bySuite[i])]))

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
const loadAll = file => Promise.all(SUITES.map(s => suiteFile(s, file)))

// Inputs
await copy('input/SaltSeed.json', 'inputs/SaltSeed.json')

// Base proof: common outputs
await write('pqc-sd/common-outputs/addBaseTransform.json', await commonFile('addBaseTransform.json'))
await write('pqc-sd/common-outputs/addSalts.json', await commonFile('addSalts.json'))
await write('pqc-sd/common-outputs/addMerkleData.json', await commonFile('addMerkleData.json'))

const hashData = await loadAll('addHashData.json')
const { mandatoryHash, treeSize, merkleRoot } = commonPart(hashData, ['proofHash', 'toSign'], 'addHashData.json')
const merkleData = await commonFile('addMerkleData.json')
if (treeSize !== merkleData.treeSize || merkleRoot !== merkleData.merkleRoot) {
  throw new Error('addHashData.json treeSize/merkleRoot do not match addMerkleData.json')
}
await write('pqc-sd/common-outputs/addMandatoryHash.json', { mandatoryHash })

// Base proof: signature-specific outputs
await writeMerged('pqc-sd/specificHashes.json',
  perSuite(hashData, ({ proofHash, toSign }) => ({ proofHash, toSign })))
for (const s of SUITES) {
  await write(`pqc-sd/${s}/addSignedSDBase.json`, await suiteFile(s, 'addSignedSDBase.json'))
}

// Derived proof: common outputs
const disclosure = await loadAll('derivedDisclosureData.json')
await write('pqc-sd/common-outputs/derivedDisclosure.json',
  commonPart(disclosure, ['signature'], 'derivedDisclosureData.json'))
await write('pqc-sd/common-outputs/derivedSubtreeProof.json',
  commonPart(await loadAll('derivedSubtreeProof.json'), [], 'derivedSubtreeProof.json'))
await write('pqc-sd/common-outputs/derivedUnsignedReveal.json',
  commonPart(await loadAll('derivedUnsignedReveal.json'), [], 'derivedUnsignedReveal.json'))

// Derived proof: signature-specific outputs. The derived proof carries the
// base signature, so it must match the one recovered from the base proof.
const recovered = await loadAll('derivedRecoveredBaseData.json')
SUITES.forEach((s, i) => {
  if (recovered[i].signature !== disclosure[i].signature) {
    throw new Error(`${s}: disclosure signature differs from the base proof signature`)
  }
})
await writeMerged('pqc-sd/specificSignatures.json', perSuite(disclosure, ({ signature }) => ({ signature })))
for (const s of SUITES) {
  await write(`pqc-sd/${s}/derivedRevealDocument.json`, await suiteFile(s, 'derivedRevealDocument.json'))
}

console.log(`Wrote ${written.length} files to ${outDir}:`)
for (const rel of written) console.log(`  ${rel}`)
