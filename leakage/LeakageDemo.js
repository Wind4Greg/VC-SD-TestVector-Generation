/*
  Selective disclosure leakage demo: what canonical blank node labels and
  statement positions reveal about undisclosed content.

  We canonicalize credential variants that differ only in undisclosed content
  and compare what a verifier sees when the holder discloses the same claims
  (the 7.8 sail) from each. Three blank node label treatments:

    raw       RDFC-1.0 labels (_:c14nX) used as-is (no cryptosuite does this)
    hmac      HMAC label map, `u` + base64url(HMAC(key, c14nX)) (ecdsa-sd-*)
    shuffled  HMAC digests sorted, labels `b` + rank (bbs-2023, SHoC)

  The verifier's view consists of the issuer's labels for disclosed nodes
  (sent via the label map in every approach) and, where the approach reveals
  them, the absolute positions of the disclosed statements in the issuer's
  sorted statement list (BBS message indexes, SHoC leaf positions). In SIC the
  derived proof carries only positions relative to the revealed statements.

  Section 5 adds padding experiments for BBS and SHoC: dummy messages/leaves
  up to a bucket size, placed in different ways, and padded label ranks.
  Section 6 runs the keyed padAndShuffle prototype (padAndShuffle.js) with
  the padded shuffled label map, and checks holder/verifier index pairing.
  Section 7 shows that the sorted order of a multi-valued literal property
  leaks undisclosed values, and that the keyed shuffle removes the leak.

  Usage: node leakage/LeakageDemo.js [--hash sha256|sha384] [--trials N]
*/
import jsonld from 'jsonld'
import { createHmac, randomBytes, randomInt } from 'node:crypto'
import { localLoader } from '../lib/documentLoader.js'
import {
  padAndShuffle, paddedShuffledLabelMap, indexesForVerifier, pairWithIndexes
} from './padAndShuffle.js'

const args = process.argv.slice(2)
const argValue = (name, dflt) => {
  const i = args.indexOf(name)
  return i >= 0 ? args[i + 1] : dflt
}
const HASH = argValue('--hash', 'sha256')
const TRIALS = parseInt(argValue('--trials', '5000'))
const RDFC_HASH = { sha256: 'SHA256', sha384: 'SHA384' }[HASH]
if (!RDFC_HASH) throw new Error(`unsupported hash ${HASH}`)

// ---------------------------------------------------------------- credentials
const sail = (size, sailName, year) => ({ size, sailName, year })
const vc = (sails, extra = {}) => ({
  '@context': [
    'https://www.w3.org/ns/credentials/v2',
    { '@vocab': 'https://windsurf.grotto-networking.com/selective#' }
  ],
  type: ['VerifiableCredential'],
  credentialSubject: { sails, ...extra }
})
const sixOne = (year) => sail(6.1, 'Lahaina', year)
const disclosedSails = [sail(7.0, 'Lahaina', 2020), sail(7.8, 'Lahaina', 2023)]
const baseVC = (year61) =>
  vc([sail(5.5, 'Kihei', 2023), sixOne(year61), ...disclosedSails])

const SECRET_YEAR = 2023 // the undisclosed year of the 6.1 sail
const variants = {
  A: { desc: 'baseline (6.1 sail year 2023)', doc: baseVC(SECRET_YEAR) },
  B: { desc: 'undisclosed 6.1 sail year changed to 2022', doc: baseVC(2022) },
  C: {
    desc: 'baseline plus one extra undisclosed sail',
    doc: vc([sail(5.5, 'Kihei', 2023), sixOne(SECRET_YEAR),
      sail(4.7, 'Kihei', 2021), ...disclosedSails])
  }
}
// The holder discloses the 7.8 sail. (JSON 7.0 is the integer 7, which
// canonicalizes as "7"^^xsd:integer, so a 7.0 sail would need that literal.)
const DISCLOSED_SIZES = ['"7.8E0"']
const DISCLOSED_SKILL = '"slalom"' // section 7: the one disclosed skill value

// ------------------------------------------------------------ canonicalization
const canonCache = new Map()
async function canonize (doc) {
  const key = JSON.stringify(doc)
  if (!canonCache.has(key)) {
    const nq = await jsonld.canonize(doc, {
      algorithm: 'RDFC-1.0',
      format: 'application/n-quads',
      documentLoader: localLoader,
      safe: true,
      canonizeOptions: { messageDigestAlgorithm: RDFC_HASH }
    })
    canonCache.set(key, nq.split('\n').filter(q => q.length > 0).map(q => q + '\n'))
  }
  return canonCache.get(key)
}

const labelsIn = q => [...q.matchAll(/_:([A-Za-z0-9_-]+)/g)].map(m => m[1])
const subjectOf = q => q.startsWith('_:') ? q.slice(2, q.indexOf(' ')) : null

// Disclose: the two larger sails' statements, the links to them, and the
// credential type / credentialSubject statements (typically mandatory).
function disclosedNodes (quads) {
  const nodes = new Set()
  for (const q of quads) {
    if (q.includes('#size>') && DISCLOSED_SIZES.some(s => q.includes(s))) {
      nodes.add(subjectOf(q))
    }
  }
  for (const q of quads) {
    if (q.includes('#sails>') && [...nodes].some(n => q.includes(`_:${n} .`))) {
      nodes.add(subjectOf(q)) // the credentialSubject node
    }
  }
  return nodes
}
function isDisclosed (q, nodes) {
  const s = subjectOf(q)
  if (s === null) return false
  if (q.includes('#skills>')) return q.includes(DISCLOSED_SKILL)
  if (q.includes('#sails>')) {
    return labelsIn(q).every(l => nodes.has(l))
  }
  return nodes.has(s) || q.includes('#credentialSubject>') ||
    q.includes('22-rdf-syntax-ns#type>')
}

// The credential's own statements (type, credentialSubject) are mandatory.
const isMandatory = q => q.includes('#credentialSubject>') ||
  q.includes('22-rdf-syntax-ns#type>')

// ------------------------------------------------------------- label maps
function hmacLabelMap (labels, key) {
  const map = new Map()
  for (const l of labels) {
    const d = createHmac(HASH, key).update(l).digest('base64url')
    map.set(l, 'u' + d)
  }
  return map
}
function shuffledLabelMap (labels, key) {
  const hm = hmacLabelMap(labels, key)
  const sorted = [...hm.values()].sort()
  return new Map([...hm].map(([l, h]) => [l, 'b' + sorted.indexOf(h)]))
}
const PADDED_LABELS = 16 // padded number of blank nodes for mode 'padded'
const relabel = (q, map) => q.replace(/_:([A-Za-z0-9_-]+)/g, (m, l) => '_:' + map.get(l))

/*
  Returns what the verifier learns: the disclosed statements written with the
  issuer's labels, their absolute positions, and the total statement count.
*/
async function verifierView (doc, mode, key) {
  const quads = await canonize(doc)
  const nodes = disclosedNodes(quads)
  const all = [...new Set(quads.flatMap(labelsIn))]
  const map = mode === 'raw'
    ? new Map(all.map(l => [l, l]))
    : mode === 'hmac'
      ? hmacLabelMap(all, key)
      : mode === 'padded'
        ? paddedShuffledLabelMap({ key, hash: HASH, labels: all, totalLabels: PADDED_LABELS })
        : shuffledLabelMap(all, key)
  const tagged = quads.map(q => ({
    q: relabel(q, map),
    d: isDisclosed(q, nodes),
    m: isMandatory(q)
  }))
  tagged.sort((a, b) => a.q < b.q ? -1 : a.q > b.q ? 1 : 0)
  const disclosed = []
  tagged.forEach(({ q, d }, i) => { if (d) disclosed.push({ index: i, quad: q }) })
  return {
    total: tagged.length,
    blankNodes: all.length,
    indexes: disclosed.map(x => x.index), // in the full statement list
    // What BBS and SHoC reveal: positions among the non-mandatory statements.
    nmIndexes: tagged.filter(x => !x.m).map((x, i) => x.d ? i : -1).filter(i => i >= 0),
    quads: disclosed.map(x => x.quad),
    labels: [...nodes].map(n => map.get(n)).sort(),
    list: tagged, // the issuer's sorted statement list with flags
    key
  }
}

const short = q => q
  .replace(/<https:\/\/windsurf\.grotto-networking\.com\/selective#([a-zA-Z]+)>/g, ':$1')
  .replace(/<https:\/\/www\.w3\.org\/2018\/credentials#([a-zA-Z]+)>/g, 'cred:$1')
  .replace(/<http:\/\/www\.w3\.org\/1999\/02\/22-rdf-syntax-ns#type>/g, 'rdf:type')
  .replace(/\^\^<http:\/\/www\.w3\.org\/2001\/XMLSchema#([a-z]+)>/g, '^^xsd:$1')
  .replace(/_:u([A-Za-z0-9_-]{10})[A-Za-z0-9_-]+/g, '_:u$1…')
  .trimEnd()

// Total variation distance between two empirical distributions.
function tvd (xs, ys) {
  const count = arr => arr.reduce((m, x) => m.set(x, (m.get(x) || 0) + 1), new Map())
  const cx = count(xs); const cy = count(ys)
  let sum = 0
  for (const k of new Set([...cx.keys(), ...cy.keys()])) {
    sum += Math.abs((cx.get(k) || 0) / xs.length - (cy.get(k) || 0) / ys.length)
  }
  return sum / 2
}
const hr = title => console.log(`\n${'='.repeat(78)}\n${title}\n${'='.repeat(78)}`)

// ======================================================================= main
console.log(`RDFC-1.0 hash: ${HASH}; HMAC: ${HASH}; random-key trials: ${TRIALS}`)
for (const [name, v] of Object.entries(variants)) {
  const quads = await canonize(v.doc)
  console.log(`Variant ${name}: ${v.desc} — ${quads.length} statements, ` +
    `${new Set(quads.flatMap(labelsIn)).size} blank nodes`)
}

hr('1. Raw RDFC labels: same disclosed claims, different verifier views')
for (const name of ['A', 'B']) {
  const view = await verifierView(variants[name].doc, 'raw')
  console.log(`\nVariant ${name} (${variants[name].desc})`)
  view.quads.forEach((q, i) =>
    console.log(`  [${String(view.indexes[i]).padStart(2)}] ${short(q)}`))
}
const rawA = await verifierView(variants.A.doc, 'raw')
const rawB = await verifierView(variants.B.doc, 'raw')
console.log(`\nLabels of disclosed nodes  A: ${rawA.labels.join(' ')}`)
console.log(`                           B: ${rawB.labels.join(' ')}`)
console.log(`Absolute indexes           A: ${rawA.indexes.join(' ')}`)
console.log(`                           B: ${rawB.indexes.join(' ')}`)
console.log('The disclosed claims are identical, yet the labels and/or positions ' +
  'differ:\nthe verifier learns that undisclosed content differs.')

hr('2. Raw RDFC labels: dictionary attack on the undisclosed year')
console.log(`Observed: derived view from variant A (secret year ${SECRET_YEAR}). ` +
  'The verifier knows\nthe credential layout and recomputes the view for each ' +
  'candidate year.')
for (const [what, pick] of [
  ['labels only (SIC: label map)', v => v.labels.join()],
  ['labels + absolute indexes (BBS / SHoC)', v => v.labels.join() + '|' + v.nmIndexes.join()]
]) {
  const target = pick(rawA)
  const matches = []
  for (let y = 2000; y <= 2026; y++) {
    if (pick(await verifierView(baseVC(y), 'raw')) === target) matches.push(y)
  }
  console.log(`  Using ${what}: candidates 2000–2026 consistent with view: ` +
    `${matches.join(', ')}`)
  console.log(`    → anonymity set ${matches.length} of 27 years`)
}

hr('3. HMAC label map (fresh key per issuance)')
const key1 = randomBytes(32)
const key2 = randomBytes(32)
for (const [name, key] of [['A', key1], ['B', key2]]) {
  const view = await verifierView(variants[name].doc, 'hmac', key)
  console.log(`\nVariant ${name}, fresh HMAC key`)
  view.quads.forEach((q, i) =>
    console.log(`  [${String(view.indexes[i]).padStart(2)}] ${short(q)}`))
}
console.log('\nWithout the key the verifier cannot recompute labels, so the ' +
  'dictionary attack fails.\nLabels are unique per issuance: they are a ' +
  'correlation handle across presentations\nof the same credential, but ' +
  'SIC presentations are linkable through signatures anyway.')

hr(`4. Distribution test over ${TRIALS} fresh keys per variant`)
console.log('Total variation distance (TVD) between what a verifier observes for ' +
  'variant A vs\nvariant B (undisclosed value change) and A vs C (extra ' +
  'undisclosed sail).\n0 = indistinguishable, 1 = always distinguishable.')
const observables = {
  raw: [
    ['labels (SIC)', v => v.labels.join()],
    ['absolute indexes (BBS/SHoC)', v => v.nmIndexes.join()]
  ],
  hmac: [
    ['labels (SIC)', v => v.labels.join()],
    ['absolute indexes (BBS/SHoC)', v => v.nmIndexes.join()]
  ],
  shuffled: [
    ['labels (b ranks)', v => v.labels.join()],
    ['max label rank', v => String(Math.max(...v.labels.map(l => parseInt(l.slice(1)))))],
    ['absolute indexes (BBS/SHoC)', v => v.nmIndexes.join()]
  ]
}
const views = {}
for (const mode of ['raw', 'hmac', 'shuffled']) {
  views[mode] = {}
  for (const name of Object.keys(variants)) {
    const list = []
    const n = mode === 'raw' ? 1 : TRIALS
    for (let t = 0; t < n; t++) {
      list.push(await verifierView(variants[name].doc, mode, randomBytes(32)))
    }
    views[mode][name] = list
  }
  // An independent second sample of A gives the sampling-noise floor.
  views[mode].A2 = []
  for (let t = 0; t < (mode === 'raw' ? 1 : TRIALS); t++) {
    views[mode].A2.push(await verifierView(variants.A.doc, mode, randomBytes(32)))
  }
}
console.log(`\n${'label treatment / observable'.padEnd(46)}  A vs A′  A vs B   A vs C`)
for (const [mode, obs] of Object.entries(observables)) {
  for (const [what, f] of obs) {
    const a = views[mode].A.map(f)
    const row = ['A2', 'B', 'C'].map(n => tvd(a, views[mode][n].map(f)).toFixed(3))
    console.log(`  ${(mode + ': ' + what).padEnd(44)}  ${row.join('    ')}`)
  }
}
console.log(`
Reading the table: A vs A′ compares two independent samples of the same
variant, so it is the sampling-noise floor for ${TRIALS} trials. HMAC labels
are unique per key, so their TVD is trivially 1 even for A vs A′ and says
nothing beyond linkability.
  * raw labels leak undisclosed values deterministically.
  * hmac/shuffled hide a change of undisclosed values (A vs B ≈ A vs A′).
  * Neither hides a change in the NUMBER of undisclosed statements or blank
    nodes when absolute indexes or label ranks are revealed (A vs C ≫ A vs A′):
    that is the credential-size leakage, which depends on the approach.`)

// ============================================================ 5. padding
/*
  Model of what is revealed by BBS and SHoC:
    BBS   messages = the non-mandatory statements; the verifier learns the
          message count L (needed to verify; the proof also carries one
          32-byte scalar per undisclosed message) and the disclosed indexes.
    SHoC  leaves = the non-mandatory statements (DI MerkleizeSD; mandatory
          statements are covered by mandatoryHash); the verifier learns the
          signed leaf count, the disclosed leaf positions, and the subtree
          proof hashes (RFC 9162 tree shape, as in DI ComputeTreeShape).
  Padding adds dummy messages/leaves up to a bucket size. Placement:
    append      issuer's sorted order, dummies after the real items
    interleave  issuer's sorted order, dummies at uniformly random slots
    shuffle     real and dummy items in a uniformly random (keyed) order,
                i.e., order no longer follows the sorted statements
*/
hr('5. Padding experiments for BBS and SHoC (shuffled label map)')

function shuffleInPlace (arr) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]]
  }
  return arr
}
const nextPow2 = n => { let p = 1; while (p < n) p *= 2; return p }
const BUCKETS = {
  none: n => n,
  pow2: n => nextPow2(n),
  fixed32: n => Math.max(32, n)
}
function place (items, size, placement) {
  const dummies = Array.from({ length: size - items.length }, () => ({ dummy: true }))
  if (placement === 'append') return items.concat(dummies)
  if (placement === 'shuffle') return shuffleInPlace(items.concat(dummies))
  // interleave: random slots for dummies, real items keep their order
  const slots = shuffleInPlace([...Array(size).keys()]).slice(0, dummies.length)
  const isDummy = new Set(slots)
  const out = []; let r = 0
  for (let i = 0; i < size; i++) out.push(isDummy.has(i) ? { dummy: true } : items[r++])
  return out
}
// Number of subtree proof hashes: roots of maximal subtrees with no revealed leaf.
function subtreeHashes (revealed, a, b) {
  if (b - a === 0) return 0
  let any = false
  for (let i = a; i < b; i++) if (revealed[i]) { any = true; break }
  if (!any) return 1
  if (b - a === 1) return 0
  let k = 1; while (k * 2 < b - a) k *= 2
  return subtreeHashes(revealed, a, a + k) + subtreeHashes(revealed, a + k, b)
}
// Both BBS messages and SHoC leaves are the non-mandatory statements.
const signedItems = (approach, view) => view.list.filter(x => !x.m)
function observe (approach, view, bucket, placement) {
  const items = signedItems(approach, view)
  return observeArrangement(approach, place(items, BUCKETS[bucket](items.length), placement))
}
// arr: the signed list in issuer order; items are {d, m} or {dummy: true}.
function observeArrangement (approach, arr) {
  const shown = arr.map(x => !x.dummy && x.d)
  const pos = []; shown.forEach((s, i) => { if (s) pos.push(i) })
  let adjacent = 0
  for (let i = 1; i < pos.length; i++) if (pos[i] === pos[i - 1] + 1) adjacent++
  const undisclosed = arr.length - pos.length
  return {
    features: {
      count: String(arr.length),
      'max position': String(pos[pos.length - 1]),
      'min position': String(pos[0]),
      'adjacent pairs': String(adjacent)
    },
    bytes: approach === 'BBS'
      ? 272 + 32 * undisclosed
      : subtreeHashes(shown, 0, arr.length) * (HASH === 'sha256' ? 32 : 48)
  }
}

console.log(`
Mandatory statements (credential type, credentialSubject) are excluded from
the BBS messages and the SHoC leaves: A has ${views.shuffled.A[0].list.filter(x => !x.m).length} and C has ` +
`${views.shuffled.C[0].list.filter(x => !x.m).length}.
Observables are summarized as scalar features (count, max/min disclosed
position, adjacent disclosed pairs) so the TVD can be estimated from ${TRIALS}
samples; TVD on a feature is a LOWER bound on the TVD of the full view.
"strongest" is the feature with the largest A vs C distance. Size is the
derived proof's undisclosed-dependent part: BBS 272 + 32·(undisclosed
messages) bytes; SHoC subtree proof hashes × hash size (salts and
signature excluded).
`)
console.log(`${'approach / bucket / placement'.padEnd(34)}${'strongest feature'.padEnd(18)}` +
  'A vs A′  A vs C   size A / C (bytes)')
for (const approach of ['BBS', 'SHoC']) {
  for (const bucket of ['none', 'pow2', 'fixed32']) {
    const placements = bucket === 'none' ? ['append'] : ['append', 'interleave', 'shuffle']
    for (const placement of placements) {
      const obs = {}
      for (const v of ['A', 'A2', 'C']) {
        obs[v] = views.shuffled[v].map(view => observe(approach, view, bucket, placement))
      }
      let best = null
      for (const f of Object.keys(obs.A[0].features)) {
        const a = obs.A.map(o => o.features[f])
        const floor = tvd(a, obs.A2.map(o => o.features[f]))
        const dist = tvd(a, obs.C.map(o => o.features[f]))
        if (!best || dist - floor > best.dist - best.floor) best = { f, floor, dist }
      }
      const avg = v => Math.round(obs[v].reduce((s, o) => s + o.bytes, 0) / obs[v].length)
      const name = `${approach} / ${bucket}` + (bucket === 'none' ? '' : ` / ${placement}`)
      console.log(`  ${name.padEnd(32)}${best.f.padEnd(18)}${best.floor.toFixed(3)}    ` +
        `${best.dist.toFixed(3)}    ${avg('A')} / ${avg('C')}`)
    }
  }
}

// Label ranks: the shuffled map's `b` ranks bound the number of blank nodes.
// Padded ranks: blank nodes get distinct random values in [0, RANK_BUCKET),
// equivalent to adding dummy blank nodes before ranking.
const RANK_BUCKET = 16
const maxRank = v => String(Math.max(...v.labels.map(l => parseInt(l.slice(1)))))
function paddedRanks (view) {
  const values = shuffleInPlace([...Array(RANK_BUCKET).keys()])
  return String(Math.max(...view.labels.map((l, i) => values[i])))
}
console.log('\nLabel ranks (max disclosed rank)            A vs A′  A vs C')
for (const [name, f] of [['shuffled map, ranks 0..n-1', maxRank],
  [`padded ranks, random in 0..${RANK_BUCKET - 1}`, paddedRanks]]) {
  const a = views.shuffled.A.map(f)
  console.log(`  ${name.padEnd(42)}${tvd(a, views.shuffled.A2.map(f)).toFixed(3)}    ` +
    `${tvd(a, views.shuffled.C.map(f)).toFixed(3)}`)
}
console.log(`
Reading section 5:
  * No padding: the count alone separates A from C (TVD 1).
  * A bucket only helps if both credentials land in it: pow2 puts A (16)
    and C (20) in different buckets, so the count still leaks.
  * Within a common bucket, appended dummies leave the disclosed positions
    bounded by the real count; interleaving reduces but does not remove the
    leak because the real statements keep their sorted, per-node contiguous
    order; only a full shuffle of real and dummy items hides the count.
    After a full shuffle the verifier can no longer pair disclosed
    statements with indexes by sorting both; the holder instead lists the
    indexes in the verifier's sorted statement order, at no extra size
    (section 6).
  * Padding statements does not hide the blank node count leaked by the
    shuffled label map's ranks; the ranks need their own padding.`)

// ===================================================== 6. padAndShuffle
hr('6. Keyed padAndShuffle prototype (padAndShuffle.js)')
console.log(`
Each trial: padded shuffled label map (ranks among ${PADDED_LABELS} slots), then
padAndShuffle on the non-mandatory statements (BBS messages or SHoC
leaves), with the order and dummy values derived from the HMAC key.
"shuffle only" uses totalSize = the real count (no padding).
`)
const padded = {}
for (const v of ['A', 'A2', 'B', 'C']) {
  const doc = variants[v === 'A2' ? 'A' : v].doc
  padded[v] = []
  for (let t = 0; t < TRIALS; t++) padded[v].push(await verifierView(doc, 'padded', randomBytes(32)))
}
function arrange (approach, view, totalSizeOf) {
  const items = signedItems(approach, view)
  const byStatement = new Map(items.map(x => [x.q, x]))
  const { items: out, positionOf } = padAndShuffle({
    key: view.key,
    hash: HASH,
    statements: items.map(x => x.q),
    totalSize: totalSizeOf(items.length)
  })
  const arr = out.map(it => 'statement' in it ? byStatement.get(it.statement) : { dummy: true })
  return { arr, positionOf, revealed: items.filter(x => x.d).map(x => x.q) }
}

let checks = 0
for (const approach of ['BBS', 'SHoC']) {
  for (const view of padded.A.slice(0, 200).concat(padded.C.slice(0, 200))) {
    const r1 = arrange(approach, view, n => Math.max(32, n))
    const r2 = arrange(approach, view, n => Math.max(32, n))
    // The holder recomputes the same order and dummies from the key.
    if (JSON.stringify(r1.arr) !== JSON.stringify(r2.arr)) throw new Error('not deterministic')
    // Holder lists indexes in the verifier's sorted order; verifier pairs them.
    const indexes = indexesForVerifier(r1.positionOf, r1.revealed)
    const paired = pairWithIndexes(r1.revealed, indexes)
    for (const { index, statement } of paired) {
      if (r1.arr[index].q !== statement) throw new Error('pairing failed')
    }
    for (let i = 1; i < paired.length; i++) {
      if (paired[i].index <= paired[i - 1].index) throw new Error('not ascending')
    }
    checks++
  }
}
console.log(`Checks passed on ${checks} arrangements: the holder recomputes the ` +
  'same order and\ndummies from the key, and the verifier pairs every revealed ' +
  'statement with its\nissuer position from indexes listed in sorted-statement order.\n')

console.log(`${'approach / totalSize'.padEnd(34)}${'strongest feature'.padEnd(18)}` +
  'A vs A′  A vs B   A vs C   size A / C (bytes)')
for (const approach of ['BBS', 'SHoC']) {
  for (const [label, totalSizeOf] of [['shuffle only', n => n], ['padded to 32', n => Math.max(32, n)]]) {
    const obs = {}
    for (const v of ['A', 'A2', 'B', 'C']) {
      obs[v] = padded[v].map(view => observeArrangement(approach, arrange(approach, view, totalSizeOf).arr))
    }
    let best = null
    for (const f of Object.keys(obs.A[0].features)) {
      const a = obs.A.map(o => o.features[f])
      const [floor, distB, dist] = ['A2', 'B', 'C'].map(v => tvd(a, obs[v].map(o => o.features[f])))
      if (!best || dist - floor > best.dist - best.floor) best = { f, floor, distB, dist }
    }
    const avg = v => Math.round(obs[v].reduce((s, o) => s + o.bytes, 0) / obs[v].length)
    console.log(`  ${(approach + ' / ' + label).padEnd(32)}${best.f.padEnd(18)}` +
      `${best.floor.toFixed(3)}    ${best.distB.toFixed(3)}    ${best.dist.toFixed(3)}    ` +
      `${avg('A')} / ${avg('C')}`)
  }
}
{
  const a = padded.A.map(maxRank)
  const row = ['A2', 'B', 'C'].map(v => tvd(a, padded[v].map(maxRank)).toFixed(3))
  console.log(`  ${'labels: max padded rank'.padEnd(50)}${row.join('    ')}`)
}
console.log(`
Reading section 6:
  * Shuffle only: a change of undisclosed values stays hidden (A vs B at the
    floor) and the sorted-order effects (gaps, contiguity) are gone, but the
    count still separates A from C (TVD 1); positions also stay below it.
  * Padded to 32 with padded ranks: A, B and C are at the noise floor on every
    feature, at the cost of a larger BBS proof and a larger SHoC subtree proof.`)

// ===================================================== 7. literal order
/*
  RDFC sorts statements as N-Quad strings. The statements of one node that
  share a property are therefore ordered by their values. For literal values
  no label map changes anything, so with absolute indexes the position of a
  disclosed value shows how many undisclosed values of that property sort
  before it. X and Y have the same size and the same disclosed claims; only
  the undisclosed skill values differ.
*/
hr('7. Literal-order leak: a multi-valued literal property')
const sails4 = [sail(5.5, 'Kihei', 2023), sixOne(SECRET_YEAR), ...disclosedSails]
const literalVariants = {
  X: { desc: 'skills foil, freestyle, slalom (2 sort before slalom)', skills: ['foil', 'freestyle', 'slalom'] },
  Y: { desc: 'skills slalom, wave, wingfoil (0 sort before slalom)', skills: ['slalom', 'wave', 'wingfoil'] }
}
for (const v of Object.values(literalVariants)) v.doc = vc(sails4, { skills: v.skills })
console.log(`
The holder discloses the 7.8 sail and the skill ${DISCLOSED_SKILL}. Both
credentials have ${(await canonize(literalVariants.X.doc)).length} statements; ` +
`only the undisclosed skill values differ:
  X: ${literalVariants.X.desc}
  Y: ${literalVariants.Y.desc}
`)
const skillOffset = view => {
  const nm = view.list.filter(x => !x.m)
  const skills = nm.map((x, i) => [x, i]).filter(([x]) => x.q.includes('#skills>'))
  const d = skills.findIndex(([x]) => x.d)
  return { first: skills[0][1], disclosed: skills[d][1], before: d }
}
{
  const key = randomBytes(32)
  for (const name of ['X', 'Y']) {
    const view = await verifierView(literalVariants[name].doc, 'shuffled', key)
    const o = skillOffset(view)
    console.log(`  ${name}, one key, sorted order: disclosed non-mandatory indexes ` +
      `${view.nmIndexes.join(' ')}; the skill statements occupy ${o.first}–${o.first + 2}, ` +
      `${DISCLOSED_SKILL} is at ${o.disclosed}`)
  }
}
const lit = {}
for (const v of ['X', 'X2', 'Y']) {
  const doc = literalVariants[v === 'X2' ? 'X' : v].doc
  lit[v] = []
  for (let t = 0; t < TRIALS; t++) lit[v].push(await verifierView(doc, 'shuffled', randomBytes(32)))
}
const positionsOf = arr => arr.map((x, i) => !x.dummy && x.d ? i : -1).filter(i => i >= 0).join()
console.log(`\n${'order of the signed statements'.padEnd(34)}${'observable'.padEnd(25)}X vs X′  X vs Y`)
for (const [label, toArr] of [
  ['sorted (BBS/SHoC today)', view => signedItems('BBS', view)],
  ['padAndShuffle, no padding', view => arrange('BBS', view, n => n).arr]
]) {
  const arrs = {}
  for (const v of ['X', 'X2', 'Y']) arrs[v] = lit[v].map(toArr)
  const rows = [['all disclosed positions', positionsOf]]
  for (const f of ['max position', 'min position', 'adjacent pairs']) {
    rows.push([f, arr => observeArrangement('BBS', arr).features[f]])
  }
  for (const [what, f] of rows) {
    const a = arrs.X.map(f)
    console.log(`  ${label.padEnd(32)}${what.padEnd(25)}` +
      `${tvd(a, arrs.X2.map(f)).toFixed(3)}    ${tvd(a, arrs.Y.map(f)).toFixed(3)}`)
  }
}
console.log(`
Reading section 7:
  * Sorted order: the disclosed skill's position depends on how many
    undisclosed skills sort before it, so X and Y are distinguishable even
    though they have the same size and the label map is in use. Label maps
    rename blank nodes only; literal values are left as they are.
  * The keyed shuffle orders statements independently of their values, so
    X vs Y drops to the noise floor. SIC is not affected, because it reveals
    no absolute indexes.`)
