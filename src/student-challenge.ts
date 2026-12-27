import { addNativeKitNotice } from './native-kit-notice'
/**
 * The words and settings of the Challenge panel. The panel itself is a shared component; the game
 * and its rules are in challenge/forge-alice.ts.
 */
import 'crypto-lab-hidden-bit/experiments/style.css'
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments'

import forgeAliceSolution from '../python/solutions/forge_alice.py?raw'
import forgeAliceStarter from '../python/starters/forge_alice.py?raw'
import { FREE_LIMIT, createForgeAliceChallenge, type ForgeAnswer } from './challenge/forge-alice'

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return {}; }'

const API_HINT =
  'def forge(oracle) -> dict. oracle.info() returns a dict with "pk" (Alice’s public key), "message", "G", "L" (the group order) and "fields". oracle.challenge(omit, R) returns the challenge c that the verifier which leaves omit out computes for the commitment R. oracle.mul_g(k), oracle.mul(k, P), oracle.add(P, Q) and oracle.sub(P, Q) compute with points. Numbers travel as decimal text and points as 32 bytes. Return a dict, not a tuple.'

/** The shared quick reference says that forge() returns m, t. In this lab it returns a dict. */
export const QUICK_REFERENCE =
  'In this lab, <code>forge(oracle)</code> returns a dict, for example <code>return {"omit": "R", "R": R, "s": str(s)}</code>. Numbers travel as decimal text: write <code>str(value % L)</code>, and read one with <code>int(text)</code>. Points are 32 bytes.'

export const forgeAlice: StudentExercise<ForgeAnswer> = {
  id: 'frozen-heart-forge-alice',
  label: 'Forge Alice’s proof',
  description:
    'Five verifiers differ in one thing: which fields their challenge hash covers. The fully bound verifier, the strong rung of the omission ladder, hashes G, pk, R and m. Each of the other four leaves one of these fields out. You choose the one you attack.',
  inputHint:
    'Return a dict with exactly three keys: "omit" is the field that your verifier leaves out ("G", "pk", "R" or "m"), "R" is the commitment as 32 bytes, and "s" is the response as decimal text. For example: {"omit": "G", "R": R, "s": str(s)}.',
  apiHint: API_HINT,
  metric: {
    kind: 'forgery',
    explanation:
      'Success is the share of fresh games you won. A game counts as won only when the verifier you chose accepts your proof for Alice’s key and this game’s message, and the fully bound verifier refuses the same proof. The result is about this lab’s classroom Schnorr verifier. It says nothing about any real proof system.',
  },
  card: {
    construction:
      'Alice proves that she knows the secret key behind her public key pk with a Schnorr proof over the group ristretto255, made non-interactive with Fiat-Shamir. A proof is a commitment R, which is a point, and a response s, which is a number. The verifier computes the challenge c = H(G, pk, R, m) and accepts when [s]G = R + [c]pk. The four weaker verifiers each leave one field out of that hash.',
    game:
      'Each game makes a new key for Alice, drops her secret at once, and makes a new message. Choose one of the four weaker verifiers and return a proof that it accepts for Alice’s key. The fully bound verifier must refuse the same proof.',
    budget: `All six oracle methods are free, up to ${FREE_LIMIT} calls in total per game. You get one answer per game.`,
    predict:
      'Before you run anything, decide which missing field lets you choose R after you know c, and how often a forgery at that rung can work: never, sometimes or always.',
    notes: [
      'Numbers travel as decimal text, such as "12", because they are too large for the page to send as plain integers. Use str(value % L) for every number you send, where L is the group order from oracle.info(). Points are 32 bytes.',
      'If you return a pair of bytes, the error says "tuple[bytes, bytes]". This game wants the dict described above.',
    ],
    links: [
      {
        href: 'https://doi.org/10.17487/RFC8235',
        label: 'RFC 8235, section 3.3: the challenge c hashes the commitment (called V there), and section 6: the hash gives each commitment its own random challenge',
      },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: {
    starter: forgeAliceStarter,
    apiHint: API_HINT,
  },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: forgeAliceSolution,
    title: 'Leave R out, learn c first, then solve for R',
    prediction: 'Every fresh game is won: 100% success. The same program one rung higher, against the verifier that leaves pk out, wins none.',
    explanation:
      'The program attacks the verifier that hashes G, pk and m but not R. That verifier’s challenge c is the same for every R, so the program can learn c before it has an R. It picks any s and solves the check [s]G = R + [c]pk for the commitment: R = [s]G - [c]pk. The check then holds by construction, and no secret key is used. The fully bound verifier also hashes R, so it computes a different c and refuses the same proof. One rung higher, the verifier leaves pk out but still hashes R. There, c is fixed only after R is fixed, so R can no longer be chosen to fit c, and the same algebra fails.',
  },
  createGame: () => createForgeAliceChallenge(),
}

export function mountFrozenHeartChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace')
  return mountStudentWorkspace(panel, {
    exercises: [forgeAlice],
    kind: 'Forge',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Make this lab’s Schnorr verifier accept a proof for Alice’s key without her secret key.',
    intro:
      'The omission ladder above showed that one missing field lets anyone forge a proof for a key they do not own. Now you write that forgery yourself in Python and measure how often it works. You choose which field the verifier leaves out of its challenge hash, and your program returns a proof for Alice’s public key. The fully bound verifier must refuse the same proof.',
    rules:
      `Every game makes a new key for Alice, drops her secret at once, and makes a new message. You win a game when the verifier you chose accepts your proof for Alice’s key and this message, and the fully bound verifier, which hashes G, pk, R and m, refuses the same proof. All oracle methods are free, up to ${FREE_LIMIT} calls per game. An exception, a wrong return type, a wrong argument or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new key and a new message. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows the oracle calls of the last game and what the verifiers decided about your proof. Alice’s secret key is never shown, because the game drops it as soon as the key is made.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down which of the four missing fields you think allows a forgery for Alice’s key, and how often it will work.',
        'Run the starter without changing it. Then, for each of the four fields, call oracle.challenge with two different points R and note which challenge stays the same.',
        'Write the forgery and measure its success. Compare the result with your prediction.',
        'Change only the chosen field to "pk" and run again. Then do the same with "m". Both verifiers refuse the proof. Explain why, although one does not hash Alice’s key and the other does not hash the message. Then find both fields in the omission ladder above and write down what each missing field allows instead.',
        'Say in one sentence which order of steps the fully bound hash forces on every prover.',
      ],
      handIn:
        'Hand in your program, the exported results and two sentences: why the verifier that leaves R out accepts your proof, and why the verifier that leaves pk out refuses it.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'frozen-heart-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'frozen-heart-challenge.json',
    onMount: (mounted) => {
      addNativeKitNotice(mounted)
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        if ((item.textContent ?? '').includes('return m, t')) item.innerHTML = QUICK_REFERENCE
      }
    },
  })
}
