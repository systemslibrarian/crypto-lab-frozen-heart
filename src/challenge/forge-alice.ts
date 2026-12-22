/**
 * Challenge game: forge a Schnorr proof for Alice's public key, without her secret key, at one rung
 * of the omission ladder.
 *
 * Every game makes a fresh key pair with the lab's own keygen() and throws the secret away at once,
 * and a fresh session message. The student chooses which one of the four transcript fields
 * (G, pk, R, m) the verifier leaves out of its Fiat-Shamir hash, and returns a proof (R, s). The
 * answer is judged by the lab's real verify() twice: under the chosen rung, which must accept, and
 * under the fully bound transcript STRONG_FIELDS, which must refuse the same proof. The free helper
 * methods call the lab's own challenge() and group functions. Nothing here re-implements them.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments'

import { challenge } from '../schnorr/fiatshamir'
import { G, L, add, decodePoint, encodePoint, mul, mulG, sub, type Point } from '../schnorr/group'
import { keygen } from '../schnorr/prover'
import { STRONG_FIELDS, type TranscriptFields } from '../schnorr/types'
import { verify, type VerifyResult } from '../schnorr/verify'

export const EXERCISE = 'forge-alice'
/** The four values the challenge hash can include. The answer names the one this verifier leaves out. */
export const FIELD_NAMES = ['G', 'pk', 'R', 'm'] as const
export type FieldName = (typeof FIELD_NAMES)[number]
/** info(), challenge() and the four curve helpers together, per game. */
export const FREE_LIMIT = 64
/** A number travels as decimal text of at most this many digits. */
export const MAX_DIGITS = 80
export const ANSWER_KEYS = ['omit', 'R', 's'] as const
/** Every game's message starts with this text and ends with 8 fresh hex digits. */
export const MESSAGE_PREFIX = 'login as alice - session '

const FIELD_KEYS: Readonly<Record<FieldName, keyof TranscriptFields>> = { G: 'g', pk: 'pk', R: 'R', m: 'message' }

/** The verifier at one rung of the ladder: it hashes every field of the fully bound transcript but one. */
export function fieldsOmitting(omit: FieldName): TranscriptFields {
  return { ...STRONG_FIELDS, [FIELD_KEYS[omit]]: false }
}

/** Everything one game holds. Alice's secret key is never part of it. */
export interface ForgeSetting {
  readonly pk: Point
  readonly message: string
  readonly messageBytes: Uint8Array
}

/** Fixed values for tests. Real games draw both of them fresh. */
export interface ForgeSettingOptions {
  readonly pk?: Point
  readonly message?: string
}

export interface ForgeAnswer {
  readonly omit: FieldName
  readonly R: Point
  readonly RBytes: Uint8Array
  readonly s: bigint
}

export interface ForgeEvaluation {
  /** The verifier that leaves `omit` out of its hash accepted the proof for Alice's key and this message. */
  readonly rungAccepts: boolean
  /** The fully bound verifier, which hashes G, pk, R and m, refused the same proof. */
  readonly boundRejects: boolean
  readonly won: boolean
  readonly rung: VerifyResult
  readonly bound: VerifyResult
}

/** A new session message with 4 random bytes, so that no answer carries over from one game to the next. */
export function sessionMessage(): string {
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(4))
  return MESSAGE_PREFIX + Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
}

/** Alice's new public key and a new message. The lab's keygen() makes the key; its secret is dropped here. */
export function createSetting(options: ForgeSettingOptions = {}): ForgeSetting {
  const pk = options.pk ?? keygen().statement.pk
  const message = options.message ?? sessionMessage()
  return { pk, message, messageBytes: new TextEncoder().encode(message) }
}

/** Judge one answer with the lab's verifier: at the chosen rung, and with every field bound. */
export function evaluateForgery(
  answer: ForgeAnswer,
  setting: ForgeSetting,
  boundFields: TranscriptFields = STRONG_FIELDS,
): ForgeEvaluation {
  const statement = { pk: setting.pk }
  const proof = { R: answer.R, s: answer.s }
  const rung = verify(statement, proof, setting.messageBytes, fieldsOmitting(answer.omit))
  const bound = verify(statement, proof, setting.messageBytes, boundFields)
  const rungAccepts = rung.equationHolds
  const boundRejects = !bound.equationHolds
  return { rungAccepts, boundRejects, won: rungAccepts && boundRejects, rung, bound }
}

/** Say what happened in one plain sentence, naming the first condition that failed. */
export function explainForgery(
  result: ForgeEvaluation,
  answer: ForgeAnswer,
): { readonly title: string; readonly detail: string } {
  if (result.won) {
    return {
      title: 'Forged proof accepted',
      detail: `The verifier that leaves ${answer.omit} out of the hash accepted your proof for Alice's key. The fully bound verifier, which hashes G, pk, R and m, refused the same proof.`,
    }
  }
  if (result.rung.rejectedReason) {
    return {
      title: 'The verifier refused this proof',
      detail: `It checks the response before any algebra: ${result.rung.rejectedReason}. Send str(s % L).`,
    }
  }
  if (!result.rungAccepts) {
    return {
      title: 'The verifier refused this proof',
      detail: answer.omit === 'R'
        ? 'This verifier leaves R out of the hash, so its c is the same for every R. But for your R and s, [s]G is not R + [c]pk.'
        : `This verifier leaves ${answer.omit} out but still hashes R, so its c changes with every R you try. For your R and s, [s]G is not R + [c]pk.`,
    }
  }
  return {
    title: 'Both verifiers accepted this proof',
    detail: 'A forgery must fool only the verifier with the missing field. The fully bound verifier, which hashes G, pk, R and m, has to refuse it.',
  }
}

const DIGITS = /^[0-9]+$/

/** A whole number written as decimal text: 1 to MAX_DIGITS digits and nothing else. */
export function readNumber(raw: unknown, where: string): bigint {
  if (typeof raw !== 'string') {
    throw new Error(`${where} must be a number written as decimal text, such as "12". Write str(value % L).`)
  }
  if (raw.length === 0 || raw.length > MAX_DIGITS || !DIGITS.test(raw)) {
    throw new Error(`${where} must be 1 to ${MAX_DIGITS} of the digits 0 to 9 and nothing else. Write str(value % L).`)
  }
  return BigInt(raw)
}

/** A number from 0 to L − 1, written as decimal text. */
export function readScalar(raw: unknown, where: string): bigint {
  const value = readNumber(raw, where)
  if (value >= L) throw new Error(`${where} is not smaller than L. Reduce it first: str(value % L).`)
  return value
}

/** Exactly 32 bytes that encode a group element (RFC 9496). */
export function readPoint(raw: unknown, where: string): { readonly point: Point; readonly bytes: Uint8Array } {
  if (!(raw instanceof Uint8Array) || raw.length !== 32) {
    throw new Error(`${where} must be exactly 32 bytes: a point that an oracle method returned, or pk or G from oracle.info().`)
  }
  const bytes = Uint8Array.from(raw)
  try {
    return { point: decodePoint(bytes), bytes }
  } catch {
    throw new Error(`${where} is not the encoding of a group element. Use the bytes that an oracle method returns.`)
  }
}

/** One of the texts "G", "pk", "R" or "m". */
export function readField(raw: unknown, where: string): FieldName {
  if (typeof raw === 'string' && (FIELD_NAMES as readonly string[]).includes(raw)) return raw as FieldName
  throw new Error(`${where} must be one of the texts "G", "pk", "R" or "m".`)
}

/** Check the returned dict in a fixed order. Every broken rule is an error, never a loss. */
export function parseForgeAnswer(raw: unknown): ForgeAnswer {
  const shape = 'forge(oracle) must return a dict with exactly the keys "omit", "R" and "s", for example return {"omit": "G", "R": R, "s": str(s)}.'
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || raw instanceof Uint8Array) throw new Error(shape)
  const record = raw as Record<string, unknown>
  const keys = Object.keys(record)
  if (keys.length !== ANSWER_KEYS.length || !ANSWER_KEYS.every((key) => keys.includes(key))) throw new Error(shape)
  const omit = readField(record.omit, 'omit')
  const { point, bytes } = readPoint(record.R, 'R')
  const s = readNumber(record.s, 's')
  return { omit, R: point, RBytes: bytes, s }
}

function noArguments(raw: unknown, name: string): void {
  const empty = raw === null || raw === undefined || (Array.isArray(raw) && raw.length === 0)
  if (!empty) throw new Error(`Call oracle.${name}() with nothing between the parentheses.`)
}

function twoArguments(raw: unknown, name: string, usage: string): readonly [unknown, unknown] {
  if (!Array.isArray(raw) || raw.length !== 2) throw new Error(`oracle.${name} takes two arguments: ${usage}`)
  return [raw[0], raw[1]]
}

const POINTS_USAGE = 'two points as 32 bytes each, for example'

/** What info() returns: Alice's public key, this game's message, G, the group order L and the field names. */
export function gameFacts(setting: ForgeSetting): WireValue {
  return {
    pk: encodePoint(setting.pk),
    message: setting.message,
    G: encodePoint(G),
    L: L.toString(),
    fields: [...FIELD_NAMES],
  }
}

/** One fresh game for the browser Challenge. */
export function createForgeAliceChallenge(options: ForgeSettingOptions = {}): StudentGame<ForgeAnswer> {
  const setting = createSetting(options)
  return createBudgetedGame<ForgeAnswer>({
    budget: 0,
    publicLimit: FREE_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          noArguments(argument, 'info')
          return gameFacts(setting)
        },
      },
      challenge: {
        counted: false,
        run(argument: unknown): WireValue {
          const [field, point] = twoArguments(argument, 'challenge', 'the field that the verifier leaves out ("G", "pk", "R" or "m") and a point R as 32 bytes, for example oracle.challenge("m", R).')
          const omit = readField(field, 'oracle.challenge: the field')
          const R = readPoint(point, 'oracle.challenge: R').point
          return challenge(setting.pk, R, setting.messageBytes, fieldsOmitting(omit)).toString()
        },
      },
      mul_g: {
        counted: false,
        run(argument: unknown): WireValue {
          if (Array.isArray(argument)) throw new Error('oracle.mul_g takes one argument: a number k as decimal text, for example oracle.mul_g("5").')
          return encodePoint(mulG(readScalar(argument, 'oracle.mul_g: k')))
        },
      },
      mul: {
        counted: false,
        run(argument: unknown): WireValue {
          const [k, P] = twoArguments(argument, 'mul', 'a number k as decimal text and a point P as 32 bytes, for example oracle.mul(str(c), pk).')
          const scalar = readScalar(k, 'oracle.mul: k')
          return encodePoint(mul(scalar, readPoint(P, 'oracle.mul: P').point))
        },
      },
      add: {
        counted: false,
        run(argument: unknown): WireValue {
          const [P, Q] = twoArguments(argument, 'add', `${POINTS_USAGE} oracle.add(R, pk).`)
          return encodePoint(add(readPoint(P, 'oracle.add: P').point, readPoint(Q, 'oracle.add: Q').point))
        },
      },
      sub: {
        counted: false,
        run(argument: unknown): WireValue {
          const [P, Q] = twoArguments(argument, 'sub', `${POINTS_USAGE} oracle.sub(R, pk).`)
          return encodePoint(sub(readPoint(P, 'oracle.sub: P').point, readPoint(Q, 'oracle.sub: Q').point))
        },
      },
    },
    parseResult: parseForgeAnswer,
    judge(answer: ForgeAnswer): KitJudgement {
      const result = evaluateForgery(answer, setting)
      return {
        won: result.won,
        ...explainForgery(result, answer),
        record: {
          exercise: EXERCISE,
          alice_pk: encodePoint(setting.pk),
          message: setting.message,
          omitted_field: answer.omit,
          R: answer.RBytes,
          s: answer.s.toString(),
          rung_challenge: result.rung.c.toString(),
          rung_verifier_accepts: result.rungAccepts,
          rung_verifier_reason: result.rung.rejectedReason ?? null,
          fully_bound_challenge: result.bound.c.toString(),
          fully_bound_verifier_rejects: result.boundRejects,
        },
      }
    },
  })
}
