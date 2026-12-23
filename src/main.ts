import './style.css'
import {
  G,
  mul,
  mulG,
  randomScalar,
  encodePoint,
  encodeScalar,
  bytesToHex,
  type Scalar,
  type Point,
} from './schnorr/group'
import { keygen, commit, respond, prove } from './schnorr/prover'
import { verify } from './schnorr/verify'
import { challenge, TRANSCRIPT_DOMAIN } from './schnorr/fiatshamir'
import { forgeAgainstTarget, mintUnboundStatement } from './schnorr/forge'
import { buildLadder, evaluateRung, type RungKey } from './schnorr/ladder'
import { judge } from './schnorr/verdict'
import { STRONG_FIELDS, type TranscriptFields, type Statement, type Proof } from './schnorr/types'
import { mountFrozenHeartChallenge } from './student-challenge'

const enc = new TextEncoder()

/* ------------------------------- tiny DOM kit ------------------------------- */
type Attrs = Record<string, string | boolean | number | undefined>
function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Attrs = {},
  children: (Node | string)[] = [],
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag)
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === false) continue
    if (k === 'class') node.className = String(v)
    else if (k === 'html') node.innerHTML = String(v)
    else if (v === true) node.setAttribute(k, '')
    else node.setAttribute(k, String(v))
  }
  for (const c of children) node.append(c)
  return node
}
const $ = <T extends HTMLElement>(sel: string): T => document.querySelector(sel) as T

/* --------------------------------- helpers ---------------------------------- */
function hexPoint(p: Point): string {
  return bytesToHex(encodePoint(p))
}
function hexScalar(s: Scalar): string {
  return bytesToHex(encodeScalar(s))
}
/** A monospace hex chip with the full value available on hover / to assistive tech. */
function hexChip(label: string, hex: string): HTMLElement {
  const short = hex.length > 26 ? `${hex.slice(0, 16)}…${hex.slice(-8)}` : hex
  // `aria-label` is prohibited on a plain <span> (role=generic), so the full value
  // is carried in a visually-hidden node instead of an attribute screen readers drop.
  return el('div', { class: 'compare-line', title: hex }, [
    el('span', { class: 'compare-key' }, [label + ' ']),
    el('span', {}, [
      el('span', { 'aria-hidden': 'true' }, [short]),
      el('span', { class: 'sr-only' }, [`${label} equals ${hex}`]),
    ]),
  ])
}

/* ---------------------------------- state ----------------------------------- */
// The forgery target: a public key whose witness the forger never receives.
// We generate it and DISCARD the secret immediately — the forge code below is only ever
// handed `target.pk`, proving the forgery is genuinely witness-free.
const target: Statement = (() => {
  const kp = keygen()
  return kp.statement
})()

// A separate key the *learner* owns, for the honest-path contrast.
const own = keygen()

// The live transcript policy the break-it panel and the formula read from. Starts strong.
const fields: TranscriptFields = { ...STRONG_FIELDS }

/* ---------------------------- named transcript presets ---------------------- */
type PresetTone = 'good' | 'warn' | 'alarm'
interface Preset {
  label: string
  fields: TranscriptFields
  tone: PresetTone
  hint: string
}
const PRESETS: Preset[] = [
  { label: 'Strong', fields: { ...STRONG_FIELDS }, tone: 'good', hint: 'every value bound' },
  { label: 'Drop R', fields: { ...STRONG_FIELDS, R: false }, tone: 'alarm', hint: 'forgery' },
  { label: 'Drop m', fields: { ...STRONG_FIELDS, message: false }, tone: 'warn', hint: 'replay' },
  { label: 'Drop pk', fields: { ...STRONG_FIELDS, pk: false }, tone: 'warn', hint: 'unbound proof' },
  { label: 'Drop G', fields: { ...STRONG_FIELDS, g: false }, tone: 'good', hint: 'harmless here' },
]

/* ------------------------- shareable state via URL hash --------------------- */
function encodeState(): string {
  const letters = (fields.g ? 'g' : '') + (fields.pk ? 'p' : '') + (fields.R ? 'r' : '') + (fields.message ? 'm' : '')
  return `#c=${letters || '-'}&m=${encodeURIComponent(breakState.message)}`
}
function applyStateFromHash(): void {
  const h = location.hash.replace(/^#/, '')
  if (!h) return
  const params = new URLSearchParams(h)
  const c = params.get('c')
  if (c) {
    fields.g = c.includes('g')
    fields.pk = c.includes('p')
    fields.R = c.includes('r')
    fields.message = c.includes('m')
  }
  const m = params.get('m')
  if (m !== null) breakState.message = m
}
function persistState(): void {
  history.replaceState(null, '', encodeState())
}

/* ---------- controller the hero CTA / guided flow drives the break panel with ---------- */
interface BreakController {
  setFields(next: TranscriptFields, animate?: boolean): void
  forge(): void
  reveal(): void
  narrate(text: string, tone: PresetTone | 'info'): void
  clearNarration(): void
}
let breakCtrl: BreakController | null = null
let guideRunning = false
const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms))

/** The guided 60-second path to the exploit — the single highest-leverage entry point. */
async function runGuidedExploit(): Promise<void> {
  if (!breakCtrl || guideRunning) return
  guideRunning = true
  const c = breakCtrl
  try {
    c.reveal()
    await sleep(550)
    c.narrate('Step 1 of 4 — Strong transcript: every public value is inside the hash.', 'good')
    c.setFields({ ...STRONG_FIELDS })
    await sleep(1600)
    c.narrate('Step 2 of 4 — Try to forge Alice’s proof. The real verifier rejects it.', 'info')
    c.forge()
    await sleep(2200)
    c.narrate('Step 3 of 4 — Drop just the commitment R from the hash. Nothing else changes.', 'alarm')
    c.setFields({ ...STRONG_FIELDS, R: false }, true)
    await sleep(2000)
    c.narrate('Step 4 of 4 — Forge again. Same verifier — now it ACCEPTS. Equation HOLDS, verdict ALARM.', 'alarm')
    c.forge()
  } finally {
    guideRunning = false
  }
}

/* ============================================================================
   HERO
   ============================================================================ */
function hero(): HTMLElement {
  const cta = el('button', { type: 'button', class: 'primary cta' }, [
    el('span', { 'aria-hidden': 'true' }, ['▶ ']),
    'Show me the bug',
  ])
  cta.addEventListener('click', () => void runGuidedExploit())
  return el('header', { class: 'cl-hero' }, [
    el('div', { class: 'cl-hero-main' }, [
      el('h1', { class: 'cl-hero-title' }, ['Frozen Heart']),
      el('p', { class: 'cl-hero-sub' }, ['Fiat-Shamir transcript binding in Schnorr proofs']),
      el('p', { class: 'cl-hero-desc' }, [
        'Runs a real hand-rolled Schnorr proof over ristretto255, turns it non-interactive with Fiat-Shamir, then lets you drop one value from the challenge hash and forge a proof the real verifier accepts.',
      ]),
      el('div', { class: 'cl-hero-cta' }, [
        cta,
        el('span', { class: 'cl-hero-cta-note' }, ['Runs the whole exploit in ~10 seconds, against the real verifier.']),
      ]),
    ]),
    el('aside', { class: 'cl-hero-why', 'aria-label': 'Why it matters' }, [
      el('span', { class: 'cl-hero-why-label' }, ['WHY IT MATTERS']),
      el('p', { class: 'cl-hero-why-text' }, [
        'In 2022, Trail of Bits disclosed soundness flaws in several proof implementations that omitted required inputs from their Fiat-Shamir challenge hashes. The omitted inputs differed by construction.',
      ]),
    ]),
  ])
}

/** The link to the student Challenge, which stands after every exhibit. */
function challengeCallout(): HTMLElement {
  return el('aside', { class: 'challenge-callout', 'aria-label': 'Student challenge' }, [
    el('a', { href: '#challenge' }, ['🎯 Challenge — write your own attack in Python and measure it →']),
  ])
}

/** Sticky in-page navigator so a long demo feels guided, not scroll-linear. */
function jumpNav(): HTMLElement {
  const links: [string, string][] = [
    ['#sec-transform', 'The transform'],
    ['#sec-break', 'Break the verifier'],
    ['#sec-ladder', 'Omission ladder'],
    ['#sec-audit', 'Audit checklist'],
    ['#sec-frozen', 'Frozen Heart'],
    ['#challenge', 'Challenge'],
  ]
  return el('nav', { class: 'jump', 'aria-label': 'Jump to section' }, [
    el(
      'ul',
      {},
      links.map(([href, label]) => el('li', {}, [el('a', { href }, [label])])),
    ),
  ])
}

/* ============================================================================
   INTRO — plain language, zero math
   ============================================================================ */
function intro(): HTMLElement {
  return el('section', {}, [
    el('div', { class: 'card' }, [
      el('span', { class: 'section-kicker' }, ['What is this']),
      el('h2', {}, ['A proof that convinces without revealing']),
      el('p', { class: 'lead' }, [
        'A proof of knowledge shows that the prover knows a witness. Zero knowledge means that the proof reveals nothing beyond the truth of the statement. In the interactive Schnorr example, the witness is the private scalar behind a public key. The prover commits, the verifier samples a random challenge, and the prover responds.',
      ]),
      el('p', { class: 'lead', id: 'honest-verifier-scope' }, [
        'The interactive protocol illustrates honest-verifier zero knowledge. Under that model, the verifier follows the protocol and samples its challenge after receiving the commitment. Its view can be simulated without the witness. The stepper shows whether this run satisfies the verification equation. See ',
        el('a', { href: 'https://www.rfc-editor.org/rfc/rfc8235.html#section-6' }, ['RFC 8235 §6']),
        '.',
      ]),
      el('p', { class: 'lead' }, [
        'The ',
        el('strong', {}, ['Fiat-Shamir transform']),
        ' removes the verifier’s live challenge round by deriving the challenge from a hash. In this Schnorr profile the hash binds the public key and commitment to the challenge. The message binds the proof to its context. The fixed generator is part of the profile. The effect of an omission depends on which field is missing.',
      ]),
    ]),
  ])
}

/* ============================================================================
   THE TRANSFORM — the headline mechanism, stepped
   ============================================================================ */
type TMode = 'interactive' | 'noninteractive'
const tState = {
  mode: 'interactive' as TMode,
  step: 0, // 0 none, 1 commit, 2 challenge, 3 respond, 4 verify
  k: 0n as Scalar,
  R: G as Point,
  c: 0n as Scalar,
  s: 0n as Scalar,
}
function retireTransform(): void {
  tState.step = 0
  tState.k = 0n
  tState.R = G
  tState.c = 0n
  tState.s = 0n
}

const TMSG = enc.encode('I know the secret key behind pk')

function transformPanel(): HTMLElement {
  const body = el('div', {})
  // Keep the status in the DOM while the proof diagram and controls are redrawn.
  const status = el('p', { class: 'sr-only', role: 'status', 'aria-atomic': 'true' })
  const modes = [
    ['interactive', 'Interactive (live verifier)'],
    ['noninteractive', 'Non-interactive (Fiat-Shamir)'],
  ] as const
  const modeButtons = modes.map(([mode, label]) => {
    const button = el('button', { type: 'button' }, [label])
    button.addEventListener('click', () => {
      if (tState.mode === mode) return
      tState.mode = mode
      retireTransform()
      updateModes()
      renderTransform(body, status)
    })
    return button
  })
  function updateModes(): void {
    modeButtons.forEach((button, i) => {
      const selected = modes[i][0] === tState.mode
      button.setAttribute('aria-pressed', String(selected))
      button.classList.toggle('primary', selected)
    })
  }
  updateModes()
  const section = el('section', { id: 'sec-transform' }, [
    el('span', { class: 'section-kicker' }, ['The one idea']),
    el('h2', {}, ['Interactive → non-interactive: who chooses the challenge?']),
    el('p', { class: 'lead' }, [
      'Step through a real Schnorr proof of knowledge of a private key. Watch what the Fiat-Shamir transform actually substitutes — the verifier’s coin flip becomes a hash — and note the ordering that keeps it honest: the commitment ',
      el('code', {}, ['R']),
      ' is fixed before the challenge exists. Changing modes resets the proof. Press Start to sample a fresh nonce and compute the new commitment.',
    ]),
    el('details', { class: 'notation' }, [
      el('summary', {}, ['New to the notation? Read this first']),
      el('ul', {}, [
        el('li', {}, [
          el('code', {}, ['[k]G']),
          ' — the generator ',
          el('code', {}, ['G']),
          ' added to itself ',
          el('code', {}, ['k']),
          ' times (“scalar multiplication”). Easy to compute forwards; recovering ',
          el('code', {}, ['k']),
          ' from ',
          el('code', {}, ['[k]G']),
          ' is the hard discrete-log problem.',
        ]),
        el('li', {}, [
          el('code', {}, ['pk = [x]G']),
          ' — the public key is the secret ',
          el('code', {}, ['x']),
          ' times ',
          el('code', {}, ['G']),
          '. Knowing ',
          el('code', {}, ['pk']),
          ' does not reveal ',
          el('code', {}, ['x']),
          '.',
        ]),
        el('li', {}, [
          el('code', {}, ['H(…)']),
          ' — a hash (SHA-512 here), reduced ',
          el('code', {}, ['mod L']),
          ', where ',
          el('code', {}, ['L']),
          ' is the group’s size; ',
          el('code', {}, ['mod L']),
          ' just means “wrap around” at ',
          el('code', {}, ['L']),
          '.',
        ]),
      ]),
    ]),
    el('div', { class: 'card' }, [
      el('div', { class: 'btn-row', role: 'group', 'aria-label': 'Protocol mode' }, modeButtons),
      body,
      status,
      el('details', {}, [
        el('summary', {}, ['Wait — isn’t this just a Schnorr signature?']),
        el('p', {}, [
          'A Schnorr signature uses a related verification equation and includes the signed message in the challenge. The exact transcript encoding and signature format depend on the scheme. EdDSA and BIP-340 include the public key in the challenge. Verification ties a signature to a public key; identifying the person who controls that key takes separate evidence.',
        ]),
      ]),
    ]),
  ])
  renderTransform(body, status)
  return section
}

/**
 * The interactive sequence diagram — one graphic that IS the stepper. Stepping lights up
 * the active message and reveals its real value in place; toggling the mode morphs the
 * Verifier lane into a Hash box and the returned-challenge arrow into a value the hash
 * computes on its own side. It is a single graphic (role="img") with a text alternative;
 * full public values are available in the readout, and the current step is announced separately.
 * All motion is tied to the Next button and the mode toggle — never idle.
 */
function flowDiagram(mode: TMode, step: number): HTMLElement {
  const ni = mode === 'noninteractive'
  const desc = ni
    ? 'Sequence diagram. The prover computes R and hashes the transcript locally. The prover sends the proof (R, s) to the verifier. The verifier recomputes the challenge from the same transcript and checks the proof.'
    : 'Sequence diagram. The prover sends commitment R to the verifier. The verifier sends back a random challenge c, chosen after seeing R. The prover sends response s.'

  const stateCls = (n: number): string => (step === n ? ' active' : step > n ? ' done' : ' pending')
  const valChip = (v: string | null): Node =>
    v ? el('span', { class: 'flow-val' }, [`${v.slice(0, 14)}…${v.slice(-6)}`]) : document.createTextNode('')

  const msgRow = (
    n: number,
    dir: 'to-right' | 'to-left',
    label: string,
    cap: string,
    value: string | null,
    hl = false,
  ) =>
    el('div', { class: `flow-msg ${dir}${stateCls(n)}` }, [
      el('span', { class: 'flow-node' }),
      el('span', { class: 'flow-line' }, [
        el('span', { class: `flow-chip${hl ? ' hl' : ''}` }, [label]),
        el('span', { class: 'flow-cap' }, [cap]),
        valChip(value),
        el('span', { class: 'flow-arrow', 'aria-hidden': 'true' }, [dir === 'to-right' ? '▶' : '◀']),
      ]),
      el('span', { class: 'flow-node' }),
    ])

  const rVal = step >= 1 ? hexPoint(tState.R) : null
  const cVal = step >= 2 ? hexScalar(tState.c) : null
  const sVal = step >= 3 ? hexScalar(tState.s) : null

  return el('div', { class: `flow${ni ? ' ni' : ''}`, role: 'img', 'aria-label': desc }, [
    el('div', { class: 'flow-lanes', 'aria-hidden': 'true' }, [
      el('div', { class: 'flow-lane' }, [
        el('span', { class: 'flow-actor' }, ['Prover']),
        el('span', { class: 'flow-actor-sub' }, ['knows secret x']),
      ]),
      el('div', { class: 'flow-lane right' }, [
        el('span', { class: 'flow-actor' }, ['Verifier']),
        el('span', { class: 'flow-actor-sub' }, [ni ? 'recomputes the challenge' : 'picks a random challenge']),
      ]),
    ]),
    el('div', { class: 'flow-msgs', 'aria-hidden': 'true' }, [
      ni
        ? el('div', { class: `flow-self${stateCls(1)}` }, [
            el('span', { class: 'flow-chip' }, ['R = [k]G']),
            el('span', { class: 'flow-self-note' }, ['prover computes locally']),
            valChip(rVal),
          ])
        : msgRow(1, 'to-right', 'R = [k]G', 'commit', rVal),
      ni
        ? el('div', { class: `flow-self${stateCls(2)}` }, [
            el('span', { class: 'flow-chip accent' }, ['c = H(domain, G, pk, R, m)']),
            el('span', { class: 'flow-self-note' }, ['prover hashes locally']),
            valChip(cVal),
          ])
        : msgRow(2, 'to-left', 'c', 'random challenge', cVal, true),
      ni
        ? msgRow(3, 'to-right', 'Proof (R, s)', 'send the commitment and response together', sVal)
        : msgRow(3, 'to-right', 's = k + c·x', 'respond', sVal),
    ]),
  ])
}

/** The single, progressive explainer — one step at a time, not four cards at once. */
function stepExplainer(): HTMLElement {
  const ni = tState.mode === 'noninteractive'
  const items: { title: string; body: (Node | string)[] }[] = [
    { title: 'Ready', body: ['Press ', el('strong', {}, ['Start']), ' to run a real proof one move at a time.'] },
    {
      title: 'Step 1 · Prover commits',
      body: [
        'The prover picks a secret nonce ',
        el('code', {}, ['k']),
        ni ? ' and computes locally ' : ' and sends ',
        el('code', {}, ['R = [k]G']),
        '. ',
        el('code', {}, ['k']),
        ' never leaves the prover — ',
        el('code', {}, ['R']),
        ' is now locked in.',
      ],
    },
    {
      title: ni ? 'Step 2 · The hash is the challenge' : 'Step 2 · Verifier challenges',
      body: ni
        ? [
            'The prover computes the challenge locally as ',
            el('code', {}, ['c = H(domain, G, pk, R, m)']),
            '. The fixed domain tag identifies this proof profile. Each field has a type tag and byte length before its contents. Framing distinguishes hash inputs; different inputs can still reduce to the same scalar. Because ',
            el('code', {}, ['R']),
            ' is inside the hash, ',
            el('code', {}, ['c']),
            ' depends on the commitment and the other encoded inputs. In the random-oracle model, the first query on those inputs returns a fresh random value. This lab uses concrete SHA-512 and shows the calculation for this transcript.',
          ]
        : [
            'The verifier picks a fresh random ',
            el('code', {}, ['c']),
            ' — ',
            el('em', {}, ['after']),
            ' seeing ',
            el('code', {}, ['R']),
            ', so the prover cannot tune ',
            el('code', {}, ['R']),
            ' to a challenge it already knows.',
          ],
    },
    {
      title: 'Step 3 · Prover responds',
      body: [
        'The prover answers ',
        el('code', {}, ['s = k + c·x  (mod L)']),
        ', folding the private key ',
        el('code', {}, ['x']),
        ni ? ' into the response. The prover sends the pair (R, s) to the verifier.' : ' into the response and sends s to the verifier.',
      ],
    },
    {
      title: 'Step 4 · Verifier checks',
      body: [
        ni ? 'The verifier recomputes c from the transcript and compares both sides of ' : 'The verifier compares both sides of ',
        el('code', {}, ['[s]G = R + [c]pk']),
        ' byte for byte. The verifier needs no secret to check the equation.',
      ],
    },
  ]
  const it = items[tState.step]
  return el('div', { class: 'step-explainer' }, [
    el('div', { class: 'step-explainer-title' }, [it.title]),
    el('p', { class: 'step-explainer-body' }, it.body),
  ])
}

/**
 * Compute-both-sides-and-compare, not assert (the §2 rule): render both sides of the
 * verification equation in full and colour the byte-for-byte verdict.
 */
function equalityCompare(aHex: string, bHex: string): HTMLElement {
  const holds = aHex === bHex
  return el('div', { class: 'eqcompare', role: 'group', 'aria-label': 'Both sides of the verification equation' }, [
    el('div', { class: 'eq-side' }, [el('span', { class: 'eq-key' }, ['[s]G']), el('span', { class: 'eq-hex' }, [aHex])]),
    el('div', { class: 'eq-side' }, [
      el('span', { class: 'eq-key' }, ['R + [c]pk']),
      el('span', { class: 'eq-hex' }, [bHex]),
    ]),
    el('div', { class: `eq-verdict ${holds ? 'match' : 'nomatch'}` }, [
      el('span', { class: 'badge-icon', 'aria-hidden': 'true' }, [holds ? '=' : '≠']),
      el('span', {}, [holds ? 'Both sides are byte-for-byte identical' : 'The two sides differ']),
    ]),
  ])
}

function renderTransform(body: HTMLElement, status: HTMLElement, focusControl = false): void {
  const showValues = body.querySelector<HTMLDetailsElement>('.step-values')?.open ?? false
  body.replaceChildren()
  const explainer = stepExplainer()
  body.append(flowDiagram(tState.mode, tState.step), explainer)
  let announcement = Array.from(explainer.children, (child) => child.textContent).join('. ')

  if (tState.step >= 1) {
    const values = [['Commitment R', hexPoint(tState.R)]]
    if (tState.step >= 2) values.push(['Challenge c', hexScalar(tState.c)])
    if (tState.step >= 3) values.push(['Response s', hexScalar(tState.s)])
    body.append(el('details', { class: 'step-values notation', open: showValues }, [
      el('summary', {}, ['Inspect the full public proof values']),
      el('dl', { class: 'proof-encodings' }, values.flatMap(([label, value]) => [
        el('dt', {}, [label]),
        el('dd', {}, [el('code', {}, [value])]),
      ])),
      el('dl', { class: 'proof-inputs' }, [
        ['Statement public key pk', hexPoint(own.statement.pk)],
        ...(tState.mode === 'noninteractive' ? [
          ['Domain tag (UTF-8)', TRANSCRIPT_DOMAIN],
          ['Generator G', hexPoint(G)],
          ['Message m (UTF-8 bytes, hex)', bytesToHex(TMSG)],
        ] : []),
      ].flatMap(([label, value]) => [
        el('dt', {}, [label]),
        el('dd', {}, [el('code', {}, [value])]),
      ])),
      ...(tState.mode === 'noninteractive' ? [el('p', { class: 'note' }, [
        'Hash the domain, G, pk, R and m in that order. Prefix each field with its one-byte tag (0 through 4) and its four-byte big-endian byte length. Read the SHA-512 digest as a little-endian integer and reduce it modulo L.',
      ])] : []),
    ]))
  }

  if (tState.step >= 4) {
    const lhs = mulG(tState.s)
    const verifierChallenge = tState.mode === 'noninteractive'
      ? challenge(own.statement.pk, tState.R, TMSG, STRONG_FIELDS)
      : tState.c
    const rhsReal = tState.R.add(mul(verifierChallenge, own.statement.pk))
    const holds = hexPoint(lhs) === hexPoint(rhsReal)
    announcement += holds ? ' Honest proof accepted.' : ' Verification failed.'
    body.append(
      el('div', { style: 'margin-top:0.9rem' }, [
        equalityCompare(hexPoint(lhs), hexPoint(rhsReal)),
        indicatorPair(judge('honest', holds), holds),
      ]),
    )
  }

  const next = el('button', { type: 'button', class: 'primary' }, [nextLabel()])
  next.disabled = tState.step >= 4
  next.addEventListener('click', () => {
    try {
      advanceTransform()
    } catch {
      status.classList.remove('sr-only')
      status.textContent = 'Could not complete this step. Try the same step again or reset the proof.'
      return
    }
    renderTransform(body, status, true)
  })
  const reset = el('button', { type: 'button' }, ['Reset'])
  reset.addEventListener('click', () => {
    retireTransform()
    renderTransform(body, status, true)
  })
  body.append(el('div', { class: 'btn-row', style: 'margin-top:0.9rem' }, [next, reset]))
  if (focusControl) (next.disabled ? reset : next).focus()
  status.classList.add('sr-only')
  status.textContent = announcement
}

function nextLabel(): string {
  return ['Start: Commit', 'Next: Challenge', 'Next: Respond', 'Next: Verify', 'Done'][tState.step]
}

function advanceTransform(): void {
  const s = tState.step
  if (s === 0) {
    const c = commit()
    tState.k = c.k
    tState.R = c.R
    tState.step = 1
  } else if (s === 1) {
    tState.c =
      tState.mode === 'interactive'
        ? randomScalar()
        : challenge(own.statement.pk, tState.R, TMSG, STRONG_FIELDS)
    tState.step = 2
  } else if (s === 2) {
    tState.s = respond(tState.k, tState.c, own.witness.x)
    tState.step = 3
  } else if (s === 3) {
    tState.step = 4
  }
}


/* ============================================================================
   WHAT IS "TRANSCRIPT" + BREAK IT YOURSELF
   ============================================================================ */
const breakState = {
  message: 'login as alice@bank — session 4f9c',
  result: null as null | {
    proof: Proof
    holds: boolean
    intent: 'honest' | 'forgery'
    note: string
    technique: boolean
    message: string
  },
}

/** Static headline comparison: the identical protocol, one field apart, both run for real. */
function headlineCompare(): HTMLElement {
  const msg = enc.encode('login as alice@bank')
  const strongF = { ...STRONG_FIELDS }
  const weakF = { ...STRONG_FIELDS, R: false }
  const strongForged = verify(target, forgeAgainstTarget(target.pk, msg, strongF).proof!, msg, strongF).equationHolds
  const weakForged = verify(target, forgeAgainstTarget(target.pk, msg, weakF).proof!, msg, weakF).equationHolds
  const col = (tone: 'good' | 'alarm', head: string, formula: string, order: string, outcome: string, forged: boolean) =>
    el('div', { class: `cmp-col ${tone}` }, [
      el('div', { class: 'cmp-head' }, [head]),
      el('div', { class: 'cmp-row' }, [el('span', { class: 'cmp-k' }, ['hash']), el('code', {}, [formula])]),
      el('div', { class: 'cmp-row' }, [el('span', { class: 'cmp-k' }, ['order']), el('span', {}, [order])]),
      el('div', { class: 'cmp-row' }, [
        el('span', { class: 'cmp-k' }, ['forgery']),
        el('span', { class: forged ? 'is-alarm' : 'is-held' }, [
          el('span', { 'aria-hidden': 'true' }, [forged ? '⚠ ' : '✓ ']),
          outcome,
        ]),
      ]),
    ])
  return el('div', { class: 'cmp' }, [
    col('good', 'Strong', 'c = H(G, pk, R, m)', 'R frozen before c', 'verifier REJECTS', strongForged),
    el('div', { class: 'cmp-delta', 'aria-hidden': 'true' }, ['− R']),
    col('alarm', 'Omit R', 'c = H(G, pk, m)', 'R solved after c', 'verifier ACCEPTS', weakForged),
  ])
}

function transcriptAndBreak(): HTMLElement {
  const formulaEl = el('div', { class: 'formula', id: 'fs-formula', role: 'status', 'aria-live': 'polite' })
  const orderMount = el('div', { id: 'ordering-mount' })
  const resultMount = el('div', { id: 'break-result' })
  const guideBanner = el('div', { class: 'guide-banner', role: 'status', 'aria-live': 'polite', hidden: true })
  const copyStatus = el('p', { role: 'status' })
  let copyPending = false

  function persistEditedState(): void {
    if (!copyPending) copyStatus.textContent = ''
    persistState()
  }

  const FIELD_ORDER: [keyof TranscriptFields, string][] = [
    ['g', 'G'],
    ['pk', 'pk'],
    ['R', 'R'],
    ['message', 'm'],
  ]

  // Animated, token-based formula: when a field leaves the hash it visibly drops out.
  function renderFormula(prev?: TranscriptFields): void {
    formulaEl.replaceChildren(document.createTextNode('c = H('))
    const toks: HTMLElement[] = []
    for (const [k, name] of FIELD_ORDER) {
      if (fields[k]) toks.push(el('span', { class: `tok${prev && !prev[k] ? ' adding' : ''}` }, [name]))
      else if (prev && prev[k]) toks.push(el('span', { class: 'tok dropping', 'aria-hidden': 'true' }, [name]))
    }
    toks.forEach((t, i) => {
      if (i > 0) formulaEl.append(document.createTextNode(', '))
      formulaEl.append(t)
    })
    formulaEl.append(document.createTextNode(')'))
    if (prev) setTimeout(() => renderFormula(), 580)
  }
  const renderOrder = (): void => orderMount.replaceChildren(orderingStrip(fields.R))

  const toggleInputs = {} as Record<keyof TranscriptFields, HTMLInputElement>
  const toggleDefs: { key: keyof TranscriptFields; name: string; note: string }[] = [
    { key: 'g', name: 'Generator G', note: 'A fixed public constant of the group.' },
    { key: 'pk', name: 'Public key pk', note: 'The statement — the key you claim to hold.' },
    { key: 'R', name: 'Commitment R', note: 'The value the prover must lock in before the challenge.' },
    { key: 'message', name: 'Message m', note: 'What the proof is about; the context / domain.' },
  ]
  const toggles = el('div', { class: 'field-toggles', role: 'group', 'aria-label': 'Fields included in the challenge hash' })
  for (const d of toggleDefs) {
    const id = `ft-${d.key}`
    const input = el('input', { type: 'checkbox', id }) as HTMLInputElement
    input.checked = fields[d.key]
    toggleInputs[d.key] = input
    input.addEventListener('change', () => {
      const prev = { ...fields }
      fields[d.key] = input.checked
      renderFormula(prev)
      renderOrder()
      breakState.result = null
      renderBreakResult(resultMount)
      persistEditedState()
      updatePresetActive()
    })
    toggles.append(
      el('label', { class: 'field-toggle', for: id }, [
        input,
        el('span', {}, [el('span', { class: 'ft-name' }, [d.name]), ' ', el('span', { class: 'ft-note' }, [d.note])]),
      ]),
    )
  }

  // message input
  const msgId = 'break-msg'
  const msgInput = el('input', {
    type: 'text',
    id: msgId,
    class: 'text-input',
    value: breakState.message,
    'aria-describedby': 'break-message-sharing',
  }) as HTMLInputElement
  msgInput.addEventListener('input', () => {
    breakState.message = msgInput.value
    breakState.result = null
    renderBreakResult(resultMount)
    persistEditedState()
  })

  // presets
  const presetRow = el('div', { class: 'presets', role: 'group', 'aria-label': 'Transcript presets' })
  const presetBtns: HTMLButtonElement[] = []
  const setFields = (next: TranscriptFields, animate = false): void => {
    const prev = { ...fields }
    Object.assign(fields, next)
    for (const [k] of FIELD_ORDER) toggleInputs[k].checked = fields[k]
    renderFormula(animate ? prev : undefined)
    renderOrder()
    breakState.result = null
    renderBreakResult(resultMount)
    persistEditedState()
    updatePresetActive()
  }
  function updatePresetActive(): void {
    PRESETS.forEach((p, i) => {
      const match = FIELD_ORDER.every(([k]) => p.fields[k] === fields[k])
      presetBtns[i].setAttribute('aria-pressed', String(match))
      presetBtns[i].classList.toggle('active', match)
    })
  }
  PRESETS.forEach((p) => {
    const b = el('button', { type: 'button', class: `preset tone-${p.tone}`, 'aria-pressed': 'false' }, [
      el('span', { class: 'preset-label' }, [p.label]),
      el('span', { class: 'preset-hint' }, [p.hint]),
    ])
    b.addEventListener('click', () => setFields(p.fields, fields.R && !p.fields.R))
    presetBtns.push(b)
    presetRow.append(b)
  })

  const runForge = (): void => {
    const msg = enc.encode(breakState.message)
    const attempt = forgeAgainstTarget(target.pk, msg, fields)
    const res = verify(target, attempt.proof!, msg, fields)
    breakState.result = {
      proof: attempt.proof!,
      holds: res.equationHolds,
      intent: 'forgery',
      note: attempt.note,
      technique: attempt.techniqueApplies,
      message: breakState.message,
    }
    renderBreakResult(resultMount)
  }
  const forgeBtn = el('button', { type: 'button', class: 'danger' }, ["Forge Alice's proof (you don't have her key)"])
  forgeBtn.addEventListener('click', runForge)

  const honestBtn = el('button', { type: 'button' }, ['Make an honest proof (a key you own)'])
  honestBtn.addEventListener('click', () => {
    const msg = enc.encode(breakState.message)
    const proof = prove(own.statement, own.witness, msg, fields)
    const res = verify(own.statement, proof, msg, fields)
    breakState.result = {
      proof,
      holds: res.equationHolds,
      intent: 'honest',
      note: 'An honest prover who knows the private key. The equation should hold under any policy.',
      technique: false,
      message: breakState.message,
    }
    renderBreakResult(resultMount)
  })

  const copyBtn = el('button', { type: 'button', class: 'ghost' }, ['Copy link to this state'])
  copyBtn.addEventListener('click', async () => {
    if (copyPending) return
    persistState()
    const link = location.href
    copyPending = true
    copyBtn.setAttribute('aria-disabled', 'true')
    copyStatus.textContent = 'Copy in progress.'
    try {
      if (!navigator.clipboard) throw new Error('Clipboard unavailable')
      await navigator.clipboard.writeText(link)
      copyStatus.textContent = link === location.href
        ? 'Copied the current settings and message.'
        : 'Copied earlier settings and message. Copy again for the current address.'
    } catch {
      copyStatus.textContent = 'Clipboard copy unavailable. Copy the address from your browser.'
    } finally {
      copyPending = false
      copyBtn.removeAttribute('aria-disabled')
    }
  })

  const section = el('section', { id: 'sec-break' }, [
    el('span', { class: 'section-kicker' }, ['The question the lab exists for']),
    el('h2', {}, ['What, exactly, is "the transcript"?']),
    el('p', { class: 'lead' }, [
      'Fiat-Shamir says: hash the transcript. But which values? Pick a preset — or toggle fields yourself — and try to ',
      el('strong', {}, ['impersonate Alice']),
      ': prove you hold her private key when you do not. The forger is only ever handed Alice’s public key ',
      el('code', {}, [`pk = ${hexPoint(target.pk).slice(0, 12)}…`]),
      '; her secret never exists in the code path.',
    ]),
    el('div', { class: 'card' }, [
      el('h3', {}, ['The one-field difference']),
      headlineCompare(),
    ]),
    el('div', { class: 'card' }, [
      guideBanner,
      el('h3', {}, ['Choose what the challenge hash covers']),
      el('p', {}, ['These formulas list the selectable fields. Every policy also hashes the fixed domain tag first.']),
      presetRow,
      el('details', { class: 'custom-transcript' }, [
        el('summary', {}, ['Custom transcript (toggle individual fields)']),
        toggles,
        el('div', { style: 'margin-top:0.8rem' }, [
          el('label', { for: msgId, class: 'field-label' }, ['Message / context m']),
          msgInput,
          el('p', { id: 'break-message-sharing' }, [
            'Use sample text. This message is included in the page address and in copied links.',
          ]),
        ]),
      ]),
      el('div', { style: 'margin-top:0.9rem' }, [formulaEl]),
      orderMount,
      el('div', { class: 'btn-row', style: 'margin-top:0.9rem' }, [forgeBtn, honestBtn, copyBtn]),
      copyStatus,
      resultMount,
      el('p', { class: 'what-isnt' }, [
        el('strong', {}, ['What a forgery here is and is not: ']),
        'a successful forgery makes the verifier believe you hold a private key you do not. It does ',
        el('strong', {}, ['not']),
        ' recover that key, does ',
        el('strong', {}, ['not']),
        ' break the discrete-log problem, and decrypts nothing. It is an authentication forgery, not key recovery.',
      ]),
    ]),
  ])

  // Register the controller the hero CTA / guided flow drives.
  breakCtrl = {
    setFields,
    forge: runForge,
    reveal: () =>
      section.scrollIntoView({
        // Honour prefers-reduced-motion (WCAG 2.3.3): jump instead of animating.
        behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth',
        block: 'start',
      }),
    narrate: (text, tone) => {
      guideBanner.hidden = false
      guideBanner.className = `guide-banner tone-${tone}`
      guideBanner.textContent = text
    },
    clearNarration: () => {
      guideBanner.hidden = true
    },
  }

  renderFormula()
  renderOrder()
  renderBreakResult(resultMount)
  updatePresetActive()
  return section
}

function renderBreakResult(mount: HTMLElement): void {
  mount.replaceChildren()
  const r = breakState.result
  if (!r) {
    mount.append(
      el('p', { class: 'indicator-note', style: 'margin-top:0.8rem' }, [
        'Run an attempt to see the two independent indicators.',
      ]),
    )
    return
  }
  const verdict = judge(r.intent, r.holds)
  const kids: (Node | string)[] = [
    indicatorPair(verdict, r.holds, r.intent === 'forgery' && r.holds),
    el('p', { class: 'indicator-note', style: 'margin-top:0.6rem' }, [r.note]),
  ]

  // When the forgery technique applied, show the algebra that produced it — the whole
  // point is that the forgery is arithmetic, not a simulation.
  if (r.intent === 'forgery' && r.technique) {
    const msg = enc.encode(r.message)
    const c = challenge(target.pk, r.proof.R, msg, fields)
    kids.push(
      el('div', { class: 'algebra', role: 'group', 'aria-label': 'Forgery derivation' }, [
        el('div', { class: 'algebra-title' }, ['How the forgery was built — pure algebra, no secret key']),
        algebraLine('①', 's', 'chosen at random', hexScalar(r.proof.s)),
        algebraLine('②', challengeFormula(fields), 'the hash never sees R, so c is fixed first', hexScalar(c)),
        algebraLine('③', 'R := [s]G − [c]pk', 'solved so the check is forced to pass', hexPoint(r.proof.R)),
        el('p', { class: 'algebra-foot' }, [
          'The verifier recomputes the same ',
          el('code', {}, ['c']),
          ' (it also skips ',
          el('code', {}, ['R']),
          ') and finds ',
          el('code', {}, ['[s]G = R + [c]pk']),
          '. It balances by construction — for a key whose secret the forger never had.',
        ]),
      ]),
    )
  } else {
    kids.push(
      el('div', { class: 'compare', role: 'group', 'aria-label': 'Proof values' }, [
        hexChip('R =', hexPoint(r.proof.R)),
        hexChip('s =', hexScalar(r.proof.s)),
      ]),
    )
  }

  mount.append(el('div', { style: 'margin-top:1rem' }, kids))
}

/**
 * The challenge formula for a transcript policy, DERIVED from the policy in force.
 * The derivation panel has to name the same hash the code actually computed: a fixed
 * `c = H(G, pk, m)` string here contradicted the live formula directly above it whenever
 * a second field (say G) had also been dropped, while the value printed beside it was the
 * real, shorter hash.
 */
function challengeFormula(f: TranscriptFields): string {
  const names = [f.g ? 'G' : '', f.pk ? 'pk' : '', f.R ? 'R' : '', f.message ? 'm' : ''].filter(Boolean)
  return `c = H(${names.join(', ')})`
}

function algebraLine(n: string, expr: string, note: string, hex: string): HTMLElement {
  const short = hex.length > 26 ? `${hex.slice(0, 14)}…${hex.slice(-6)}` : hex
  return el('div', { class: 'algebra-line' }, [
    el('span', { class: 'algebra-num', 'aria-hidden': 'true' }, [n]),
    el('span', { class: 'algebra-expr' }, [expr]),
    el('span', { class: 'algebra-note' }, [note]),
    el('span', { class: 'algebra-val', title: hex }, [
      el('span', { 'aria-hidden': 'true' }, [short]),
      el('span', { class: 'sr-only' }, [`equals ${hex}`]),
    ]),
  ])
}

/**
 * The two SEPARATE indicators (constraint A): the raw cryptographic result on the left,
 * the security verdict on the right. Colour tracks integrity, never the return value.
 */
function indicatorPair(
  verdict: ReturnType<typeof judge>,
  equationHolds: boolean,
  flash = false,
): HTMLElement {
  const resultIcon = equationHolds ? '✓' : '✗'
  const resultText = equationHolds ? 'Equation HOLDS' : 'Equation FAILS'
  const resultCls = equationHolds ? 'is-holds' : 'is-fails'

  const vIcon = verdict.integrity === 'alarm' ? '⚠' : verdict.integrity === 'sound' ? '✓' : '🛡'
  const vText = verdict.integrity === 'alarm' ? 'ALARM' : verdict.integrity === 'sound' ? 'HONEST PROOF ACCEPTED' : 'HELD'
  const vCls = `is-${verdict.integrity}`
  const box = verdict.integrity === 'alarm' ? 'alarm' : verdict.integrity === 'held' ? 'held' : 'good'

  return el('div', { class: 'verdict-row' }, [
    el('div', { class: 'indicator' }, [
      el('div', { class: 'indicator-label' }, ['Cryptographic result']),
      el('div', { class: `indicator-value ${resultCls}` }, [
        el('span', { class: 'badge-icon', 'aria-hidden': 'true' }, [resultIcon]),
        el('span', {}, [resultText]),
      ]),
      el('p', { class: 'indicator-note' }, ['What the verifier’s equation [s]G = R + [c]pk returned.']),
    ]),
    el('div', { class: `indicator ${box}${flash ? ' flash' : ''}` }, [
      el('div', { class: 'indicator-label' }, ['Security verdict']),
      el('div', { class: `indicator-value ${vCls}` }, [
        el('span', { class: 'badge-icon', 'aria-hidden': 'true' }, [vIcon]),
        el('span', {}, [vText]),
      ]),
      el('p', { class: 'indicator-note' }, [verdict.label]),
    ]),
  ])
}

/**
 * The crux, visualised: the temporal order of operations, which reorders the instant you
 * drop R from the hash. This strip describes only the commitment’s relationship
 * to the challenge.
 */
function orderingStrip(rIncluded: boolean): HTMLElement {
  const steps = rIncluded
    ? ['commit R', 'c = H(…R…)', 'respond s']
    : ['c = H(…)', 'pick s', 'solve R = [s]G − [c]pk']
  const caption = rIncluded
    ? 'The hash uses the commitment R to derive c. This strip shows commitment binding.'
    : 'The hash still determines c. Because the hash omits R, the challenge can be computed before the commitment is fixed.'
  const alertClass = rIncluded ? '' : ' alarm'
  const stepEls: (Node | string)[] = []
  steps.forEach((label, i) => {
    const last = i === steps.length - 1
    const pill = el('span', { class: `ord-pill${!rIncluded && last ? ' danger' : ''}` }, [
      el('span', { class: 'ord-num', 'aria-hidden': 'true' }, [String(i + 1)]),
      label,
    ])
    stepEls.push(pill)
    if (!last) stepEls.push(el('span', { class: 'ord-sep', 'aria-hidden': 'true' }, ['→']))
  })
  return el('div', { class: `ordering${alertClass}`, role: 'group', 'aria-label': 'Order of operations' }, [
    el('div', { class: 'ordering-head' }, [
      el('span', { class: 'ordering-label' }, ['Who moves last?']),
      el('span', { class: `ordering-tag${alertClass}` }, [rIncluded ? 'R included' : 'forgeable']),
    ]),
    el('div', { class: 'ordering-steps' }, stepEls),
    el('p', { class: 'ordering-caption' }, [caption]),
  ])
}

/* ============================================================================
   THE OMISSION LADDER
   ============================================================================ */
function ladderPanel(): HTMLElement {
  const msg = enc.encode('omission-ladder reference message')
  const rungs = buildLadder(target, msg)

  const list = el('div', { class: 'ladder' })
  for (const rung of rungs) {
    const sevText =
      rung.severity === 'fatal'
        ? 'Fatal'
        : rung.severity === 'unbound'
          ? 'Unbound'
          : rung.severity === 'context-loss'
            ? 'Context loss'
            : 'No issue detected'
    const sevIcon = rung.severity === 'fatal' ? '⚠' : rung.severity === 'sound' ? '✓' : '◐'
    const outcome = rung.fixedTargetForged
      ? 'Real verifier ACCEPTS a witness-free forgery'
      : 'Real verifier REJECTS the forgery attempt'

    // The three measurements the severity chip is derived from, shown so the reader can
    // see that the chip is a reading and not a label.
    const measured = (label: string, hit: boolean): HTMLElement =>
      el('span', { class: `rung-measure ${hit ? 'is-alarm' : 'is-held'}` }, [
        `${label}: ${hit ? 'yes' : 'no'}`,
      ])

    const children: (Node | string)[] = [
      el('div', { class: 'rung-head' }, [
        el('span', { class: 'rung-formula' }, [
          rung.key === 'strong' ? 'strong · ' : `drop ${rung.dropped} · `,
          rung.formula,
        ]),
        el('span', { class: `sev ${rung.severity}` }, [
          el('span', { 'aria-hidden': 'true' }, [sevIcon + ' ']),
          sevText,
        ]),
      ]),
      el('div', { class: 'rung-consequence' }, [
        el('strong', { class: rung.fixedTargetForged ? 'is-alarm' : 'is-held' }, [outcome + '. ']),
        rung.consequence,
      ]),
      el('div', { class: 'rung-measures' }, [
        el('span', { class: 'rung-measure-label' }, ['Measured just now: ']),
        measured('fixed-target forgery verified', rung.fixedTargetForged),
        measured('adaptive-statement key+proof verified', rung.unboundMintVerifies),
        measured('honest proof replayed under another message', rung.replayVerifies),
      ]),
      el('div', { class: 'rung-commentary' }, [rung.commentary]),
    ]

    // Give the two non-fatal-but-interesting omissions their own live demonstration.
    if (rung.key === 'dropMessage') children.push(replayDemo(rung.key))
    if (rung.key === 'dropPk') children.push(unboundDemo(rung.key))

    list.append(el('div', { class: 'rung' }, children))
  }

  return el('section', { id: 'sec-ladder' }, [
    el('span', { class: 'section-kicker' }, ['The expert payoff']),
    el('h2', {}, ['The omission ladder — which omissions actually matter']),
    el('p', { class: 'lead' }, [
      'Drop one value from the strong transcript ',
      el('code', {}, ['H(G, pk, R, m)']),
      ' at a time. Each severity chip comes from three checks: the fixed-target attempt, acceptance of a newly selected key and proof, and replay under a second message. The helper computes a witness for the newly selected key. The italic text explains each case.',
    ]),
    el('p', { class: 'lead' }, [
      'Here, “Fatal” means the fixed-target check accepted a witness-free proof. The other checks measure statement and message binding separately. These results apply to this Schnorr profile.',
    ]),
    el('div', { class: 'card' }, [
      list,
      el('details', {}, [
        el('summary', {}, ['A note on the textbook phrase “weak Fiat-Shamir = c = H(R)”']),
        el('p', {}, [
          'Weak Fiat-Shamir is often written ',
          el('code', {}, ['c = H(R)']),
          ' — hashing only the commitment and omitting the statement. That phrasing captures the ',
          el('strong', {}, ['drop pk']),
          ' rung above: it breaks ',
          el('em', {}, ['binding']),
          ' (adaptive soundness — Bernhard–Pereira–Warinschi, 2012), but it does ',
          el('strong', {}, ['not']),
          ' let you forge against a chosen victim key, because ',
          el('code', {}, ['R']),
          ' is still hashed and the challenge stays circular.',
        ]),
        el('p', {}, [
          'The ',
          el('em', {}, ['universal']),
          ' forgery — pick ',
          el('code', {}, ['s']),
          ', solve ',
          el('code', {}, ['R = [s]G − [c]pk']),
          ' — needs the challenge to be fixed ',
          el('em', {}, ['before']),
          ' R exists, which happens only when the ',
          el('strong', {}, ['commitment R']),
          ' is left out (the ',
          el('strong', {}, ['drop R']),
          ' rung). This lab uses the drop-R construction for its headline forgery precisely so the “choose s, solve for R” attack is genuine and not a simulation. Knowing which omission does which is the whole point.',
        ]),
      ]),
    ]),
  ])
}

function replayDemo(_key: RungKey): HTMLElement {
  const out = el('div', { class: 'compare', role: 'status', 'aria-live': 'polite' })
  const btn = el('button', { type: 'button', style: 'margin-top:0.5rem' }, ['See the replay'])
  btn.addEventListener('click', () => {
    const f = evaluateRung('dropMessage', target, enc.encode('x')).fields
    const m1 = enc.encode('pay Alice 5')
    const m2 = enc.encode('pay Mallory 5000')
    const honest = prove(own.statement, own.witness, m1, f)
    const okM1 = verify(own.statement, honest, m1, f).equationHolds
    const okM2 = verify(own.statement, honest, m2, f).equationHolds
    out.replaceChildren(
      el('div', { class: 'compare-line' }, [
        el('span', { class: 'compare-key' }, ['“pay Alice 5” ']),
        el('span', { class: okM1 ? 'is-holds' : 'is-fails' }, [okM1 ? '✓ accepted' : '✗ rejected']),
      ]),
      el('div', { class: 'compare-line' }, [
        el('span', { class: 'compare-key' }, ['same proof, “pay Mallory 5000” ']),
        el('span', { class: okM2 ? 'is-alarm' : 'is-held' }, [okM2 ? '⚠ ALSO accepted — replayed' : '✓ rejected']),
      ]),
    )
  })
  return el('details', {}, [el('summary', {}, ['Demonstrate: replay across messages']), btn, out])
}

function unboundDemo(_key: RungKey): HTMLElement {
  const out = el('div', { class: 'compare', role: 'status', 'aria-live': 'polite' })
  const btn = el('button', { type: 'button', style: 'margin-top:0.5rem' }, ['See the unbound proof'])
  btn.addEventListener('click', () => {
    const f = evaluateRung('dropPk', target, enc.encode('x')).fields
    const m = enc.encode('I hold some key')
    const minted = mintUnboundStatement(m, f)
    const okMinted = verify({ pk: minted.pk }, minted.proof, m, f).equationHolds
    const attempt = forgeAgainstTarget(target.pk, m, f)
    const okTarget = verify(target, attempt.proof!, m, f).equationHolds
    out.replaceChildren(
      el('div', { class: 'compare-line' }, [
        el('span', { class: 'compare-key' }, ['new key with a computed witness + proof ']),
        el('span', { class: okMinted ? 'is-alarm' : 'is-held' }, [okMinted ? '⚠ accepted — not bound to any identity' : '✓ rejected']),
      ]),
      el('div', { class: 'compare-line' }, [
        el('span', { class: 'compare-key' }, ["victim's fixed key "]),
        el('span', { class: okTarget ? 'is-alarm' : 'is-held' }, [okTarget ? '⚠ forged' : '✓ this fixed-target attempt was rejected']),
      ]),
    )
  })
  return el('details', {}, [el('summary', {}, ['Demonstrate: an unbound (key, proof) pair']), btn, out])
}

/* ============================================================================
   FROZEN HEART PANEL + RANDOM ORACLE NOTE
   ============================================================================ */
function frozenHeartPanel(): HTMLElement {
  return el('section', { id: 'sec-frozen' }, [
    el('span', { class: 'section-kicker' }, ['The 2022 disclosures']),
    el('h2', {}, ['Frozen Heart: one bug, many independent systems']),
    el('div', { class: 'card' }, [
      el('p', { class: 'lead' }, [
        'In 2022 Trail of Bits disclosed a family of vulnerabilities it named ',
        el('strong', {}, ['“Frozen Heart.”']),
        ' The same root cause — a Fiat-Shamir challenge computed over an incomplete transcript — appeared independently in implementations of ',
        el('em', {}, ['different']),
        ' proof systems:',
      ]),
      el('ul', {}, [
        el('li', {}, [
          el('strong', {}, ['Girault’s proof of knowledge']),
          ' (a Schnorr-style identification), as used in some threshold-signature libraries.',
        ]),
        el('li', {}, [el('strong', {}, ['Bulletproofs']), ' range-proof implementations.']),
        el('li', {}, [el('strong', {}, ['PlonK']), ' zk-SNARK implementations.']),
      ]),
      el('p', { class: 'lead' }, [
        'The disclosures involved missing challenge inputs in different constructions. Each fix needed the challenge to bind the values required by that construction.',
      ]),
      el('p', { class: 'note' }, [
        'Scope honesty: impact varied by construction and each issue was responsibly disclosed and patched. This lab reproduces the ',
        el('em', {}, ['class']),
        ' of bug on the minimal Schnorr vehicle; it does not reproduce any specific product’s exploit, and the severity of a real deployment depends on how the proof is used.',
      ]),
      el('details', {}, [
        el('summary', {}, ['Why is Fiat-Shamir “sound” at all? (random-oracle model)']),
        el('p', {}, [
          'The Schnorr argument discussed here models the challenge hash as a random oracle. Applying that model to concrete SHA-512 is a separate assumption. The proof claim binds the statement and commitment; the message and domain bind the context. The generator is fixed by this profile.',
        ]),
      ]),
      el('details', {}, [
        el('summary', {}, ['References']),
        el('ul', {}, [
          el('li', {}, [
            'Trail of Bits (2022), “Coordinated Disclosure of Vulnerabilities Affecting Girault, Bulletproofs, and PlonK” — the Frozen Heart series (',
            el('a', { href: 'https://blog.trailofbits.com/2022/04/13/part-1-coordinated-disclosure-of-vulnerabilities-affecting-girault-bulletproofs-and-plonk/', rel: 'noopener' }, ['April 13, 2022 coordinated disclosure']),
            ').',
          ]),
          el('li', {}, [
            'Bernhard, Pereira & Warinschi (2012), “How Not to Prove Yourself: Pitfalls of the Fiat–Shamir Heuristic and Applications to Helios,” ASIACRYPT 2012 — the weak-vs-strong Fiat-Shamir distinction.',
          ]),
          el('li', {}, [
            'ristretto255: ',
            el('a', { href: 'https://www.rfc-editor.org/rfc/rfc9496', rel: 'noopener' }, ['RFC 9496']),
            ' (the group and the encoding vectors this lab tests against).',
          ]),
        ]),
      ]),
    ]),
  ])
}

/* ============================================================================
   SCOPE + RELATED DEMOS
   ============================================================================ */
function scopeAndLinks(): HTMLElement {
  const sib = (name: string, label: string) =>
    el('li', {}, [el('a', { href: `https://crypto-lab.systemslibrarian.dev/${name}/`, rel: 'noopener' }, [label])])
  return el('section', {}, [
    el('div', { class: 'card' }, [
      el('span', { class: 'section-kicker' }, ['Honest scoping']),
      el('h2', {}, ['What this demo is not']),
      el('ul', {}, [
        el('li', {}, [
          'Not production cryptography — a teaching demo. Keys and nonces live only in this page’s memory for the session.',
        ]),
        el('li', {}, [
          'The Schnorr example illustrates how the challenge binds the proof to its statement and commitment.',
        ]),
        el('li', {}, ['Not a zero-knowledge introduction — see the sibling ZK demo for that on-ramp.']),
        el('li', {}, [
          'Not a formal random-oracle-model treatment — it is named in one panel, not proved.',
        ]),
      ]),
      el('h3', {}, ['Related demos']),
      el('p', { class: 'lead' }, [
        'Every one of these Fiat-Shamirs something, and so rests on the transcript-binding assumption this lab pokes at:',
      ]),
      el('ul', { class: 'links' }, [
        sib('crypto-lab-zk-proof-lab', 'zk-proof-lab — ZK intro'),
        sib('crypto-lab-ec-point-arithmetic', 'ec-point-arithmetic — the group underneath'),
        sib('crypto-lab-bulletproofs', 'bulletproofs'),
        sib('crypto-lab-snark-arena', 'snark-arena'),
        sib('crypto-lab-stark-tower', 'stark-tower'),
        sib('crypto-lab-zk-arena', 'zk-arena'),
        sib('crypto-lab-mpcith-sign', 'mpcith-sign'),
        sib('crypto-lab-frost-threshold', 'frost-threshold — nonce commitments'),
      ]),
    ]),
  ])
}

/* ============================================================================
   AUDIT PANEL — turn the insight into review behaviour
   ============================================================================ */
function auditPanel(): HTMLElement {
  const codeBlock = (title: string, tone: 'bad' | 'good', lines: string[]) =>
    el('div', { class: `codeblock ${tone}` }, [
      el('div', { class: 'codeblock-title' }, [
        el('span', { 'aria-hidden': 'true' }, [tone === 'bad' ? '✗ ' : '✓ ']),
        title,
      ]),
      el('pre', { tabindex: '0', role: 'group', 'aria-label': title }, [el('code', {}, [lines.join('\n')])]),
    ])
  return el('section', { id: 'sec-audit' }, [
    el('span', { class: 'section-kicker' }, ['For engineers']),
    el('h2', {}, ['How to audit this in real code']),
    el('p', { class: 'lead' }, [
      'The bug never looks dramatic in a diff — it is a missing argument to a hash call. Here is the shape to grep for, and the rule that catches it.',
    ]),
    el('div', { class: 'card' }, [
      el('div', { class: 'grid-2' }, [
        codeBlock('Vulnerable — commitment omitted', 'bad', [
          '// challenge left the commitment R out',
          'c = H(G, pk, msg)',
          's = k + c*x',
          '// prover can now pick s first and',
          '// solve R = [s]G - [c]pk  → forgery',
        ]),
        codeBlock('This profile — bind statement, commitment and context', 'good', [
          '// frame each field with a tag and byte length',
          'c = hashToScalar(frame(domain, G, pk, R, msg))',
          's = k + c*x',
          '// The verifier derives c from the same framed inputs.',
        ]),
      ]),
      el('h3', {}, ['Checklist for this Schnorr profile']),
      el('ul', { class: 'checklist' }, [
        el('li', {}, [
          el('strong', {}, ['The prover’s commitment R.']),
          ' Omitting R loses proof soundness against the fixed statement in this profile.',
        ]),
        el('li', {}, [
          el('strong', {}, ['The full statement / all public inputs']),
          ' (here, ',
          el('code', {}, ['pk']),
          '). Missing it unbinds the proof from any particular instance.',
        ]),
        el('li', {}, [
          el('strong', {}, ['The message or context.']),
          ' In this exhibit, omitting the message permits replay under a different message.',
        ]),
        el('li', {}, [
          el('strong', {}, ['A domain-separation tag']),
          ' to distinguish challenge inputs across protocols.',
        ]),
        el('li', {}, [
          el('strong', {}, ['Not every omission is equal.']),
          ' For this profile, inspect which field is missing and which guarantee that field supports.',
        ]),
      ]),
    ]),
  ])
}

/* ============================================================================
   MOUNT
   ============================================================================ */
function renderApp(): void {
  const app = $('#app')
  app.replaceChildren(
    hero(),
    challengeCallout(),
    jumpNav(),
    intro(),
    transformPanel(),
    transcriptAndBreak(),
    ladderPanel(),
    auditPanel(),
    frozenHeartPanel(),
    scopeAndLinks(),
  )
}

applyStateFromHash()
renderApp()

// sanity marker for the a11y harness / manual checks that JS mounted
document.documentElement.setAttribute('data-app-ready', 'true')

// The student Challenge stands after the exhibits, outside #app, so a redraw of the page never
// touches it and a student's program survives.
const challengePanel = document.getElementById('challenge')
if (challengePanel) {
  mountFrozenHeartChallenge(challengePanel)

  // Earlier Challenge links in the Crypto Lab catalog used these two names.
  const openOldLinks = (): void => {
    if (location.hash !== '#student-adversary' && location.hash !== '#attack-challenge') return
    history.replaceState(null, '', `${location.pathname}${location.search}#challenge`)
    challengePanel.scrollIntoView({ block: 'start' })
  }
  openOldLinks()
  window.addEventListener('hashchange', openOldLinks)
}
