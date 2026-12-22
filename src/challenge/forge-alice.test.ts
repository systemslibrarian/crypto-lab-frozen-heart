import fixtureText from '../../python/fixtures/frozen-heart.json?raw'
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments'
import { describe, expect, it } from 'vitest'

import { challenge } from '../schnorr/fiatshamir'
import { G, IDENTITY, L, decodePoint, encodePoint, hexToBytes, bytesToHex, mulG, randomScalar } from '../schnorr/group'
import { evaluateRung, RUNG_ORDER } from '../schnorr/ladder'
import { STRONG_FIELDS } from '../schnorr/types'
import { verify } from '../schnorr/verify'
import {
  ANSWER_KEYS,
  EXERCISE,
  FIELD_NAMES,
  FREE_LIMIT,
  MAX_DIGITS,
  MESSAGE_PREFIX,
  createForgeAliceChallenge,
  createSetting,
  evaluateForgery,
  explainForgery,
  fieldsOmitting,
  parseForgeAnswer,
  type FieldName,
  type ForgeAnswer,
  type ForgeSetting,
} from './forge-alice'

/** Values computed with libsodium and Python's hashlib, plus the published RFC 9496 vectors. */
const fixture = JSON.parse(fixtureText) as {
  domain: string
  L: string
  G: string
  rfc9496_multiples: string[]
  rfc9496_invalid: string[]
  alice_secret: string
  pk: string
  message: string
  challenges_for_honest_R: Record<string, string>
  challenges_for_forged_R: Record<string, string>
  proofs: Record<'honest_strong' | 'forged_drop_R' | 'control_drop_pk', { R: string; s: string }>
  verdicts: Record<string, Record<string, boolean>>
  points: Record<'s_forged_times_G' | 'c_no_R_times_pk' | 'pk_plus_G', string>
}

const POLICIES = ['strong', 'G', 'pk', 'R', 'm'] as const
const policyFields = (policy: (typeof POLICIES)[number]) =>
  policy === 'strong' ? STRONG_FIELDS : fieldsOmitting(policy)

const fixtureSetting = (): ForgeSetting => createSetting({ pk: decodePoint(hexToBytes(fixture.pk)), message: fixture.message })
const fixtureGame = (): StudentGame<ForgeAnswer> =>
  createForgeAliceChallenge({ pk: decodePoint(hexToBytes(fixture.pk)), message: fixture.message })

const answerOf = (omit: FieldName, proof: { R: string; s: string }): ForgeAnswer =>
  parseForgeAnswer({ omit, R: hexToBytes(proof.R), s: proof.s })

type Info = { pk: Uint8Array; message: string; G: Uint8Array; L: string; fields: string[] }
const info = async (game: StudentGame<ForgeAnswer>): Promise<Info> => (await game.oracles.info(null)) as unknown as Info

/** The worked solution, step for step: pick s, ask for c at the chosen rung, solve R = [s]G − [c]pk. */
async function solve(game: StudentGame<ForgeAnswer>, omit: FieldName = 'R', s: bigint = randomScalar()): Promise<ForgeAnswer> {
  const given = await info(game)
  const c = (await game.oracles.challenge([omit, given.G])) as string
  const sG = await game.oracles.mul_g(s.toString())
  const cPk = await game.oracles.mul([c, given.pk])
  const R = await game.oracles.sub([sG, cPk])
  return game.parseResult({ omit, R, s: s.toString() })
}

/** What an honest-looking program without the secret does: R = [k]G and s = k. */
async function guess(game: StudentGame<ForgeAnswer>, omit: FieldName): Promise<ForgeAnswer> {
  const k = randomScalar()
  return game.parseResult({ omit, R: await game.oracles.mul_g(k.toString()), s: k.toString() })
}

describe('Frozen Heart Challenge', () => {
  it('pins the free calls, the number format, the field names and what info() discloses', async () => {
    expect(EXERCISE).toBe('forge-alice')
    expect(FREE_LIMIT).toBe(64)
    expect(MAX_DIGITS).toBe(80)
    expect(FIELD_NAMES).toEqual(['G', 'pk', 'R', 'm'])
    expect(ANSWER_KEYS).toEqual(['omit', 'R', 's'])
    expect(MESSAGE_PREFIX).toBe('login as alice - session ')
    const given = await info(fixtureGame())
    expect(Object.keys(given).sort()).toEqual(['G', 'L', 'fields', 'message', 'pk'])
    expect(bytesToHex(given.pk)).toBe(fixture.pk)
    expect(given.message).toBe(fixture.message)
    expect(bytesToHex(given.G)).toBe(fixture.G)
    expect(given.L).toBe(fixture.L)
    expect(given.fields).toEqual(['G', 'pk', 'R', 'm'])
    expect(JSON.stringify(given, (_, value) => (value instanceof Uint8Array ? bytesToHex(value) : value))).not.toContain(fixture.alice_secret)
  })

  it('reproduces the libsodium and hashlib values with the lab’s own functions', async () => {
    expect(L.toString()).toBe(fixture.L)
    expect(bytesToHex(encodePoint(G))).toBe(fixture.rfc9496_multiples[1])
    expect(bytesToHex(encodePoint(mulG(BigInt(fixture.alice_secret))))).toBe(fixture.pk)
    const setting = fixtureSetting()
    for (const [name, R] of [['challenges_for_honest_R', fixture.proofs.honest_strong.R], ['challenges_for_forged_R', fixture.proofs.forged_drop_R.R]] as const) {
      for (const policy of POLICIES) {
        expect(challenge(setting.pk, decodePoint(hexToBytes(R)), setting.messageBytes, policyFields(policy)).toString(), `${name} ${policy}`)
          .toBe(fixture[name][policy])
      }
    }
    for (const [proofName, verdicts] of Object.entries(fixture.verdicts)) {
      const proof = fixture.proofs[proofName as keyof typeof fixture.proofs]
      for (const policy of POLICIES) {
        const result = verify({ pk: setting.pk }, { R: decodePoint(hexToBytes(proof.R)), s: BigInt(proof.s) }, setting.messageBytes, policyFields(policy))
        expect(result.equationHolds, `${proofName} ${policy}`).toBe(verdicts[policy])
      }
    }
    // The four rungs are the lab's own omission ladder, not a copy of it.
    for (const [key, omit] of [['dropG', 'G'], ['dropPk', 'pk'], ['dropR', 'R'], ['dropMessage', 'm']] as const) {
      expect(RUNG_ORDER).toContain(key)
      expect(fieldsOmitting(omit)).toEqual(evaluateRung(key, { pk: setting.pk }, setting.messageBytes).fields)
    }
    expect(evaluateRung('strong', { pk: setting.pk }, setting.messageBytes).fields).toEqual(STRONG_FIELDS)

    // The free helpers are the lab's group operations.
    const game = fixtureGame()
    const forged = fixture.proofs.forged_drop_R
    expect(bytesToHex(await game.oracles.mul_g(forged.s) as Uint8Array)).toBe(fixture.points.s_forged_times_G)
    expect(bytesToHex(await game.oracles.mul([fixture.challenges_for_forged_R.R, hexToBytes(fixture.pk)]) as Uint8Array)).toBe(fixture.points.c_no_R_times_pk)
    expect(bytesToHex(await game.oracles.add([hexToBytes(fixture.pk), hexToBytes(fixture.G)]) as Uint8Array)).toBe(fixture.points.pk_plus_G)
    expect(bytesToHex(await game.oracles.sub([hexToBytes(fixture.points.s_forged_times_G), hexToBytes(fixture.points.c_no_R_times_pk)]) as Uint8Array)).toBe(forged.R)
    expect(await game.oracles.challenge(['R', hexToBytes(forged.R)])).toBe(fixture.challenges_for_forged_R.R)
    for (const omit of FIELD_NAMES) {
      expect(await game.oracles.challenge([omit, hexToBytes(fixture.proofs.honest_strong.R)]), omit).toBe(fixture.challenges_for_honest_R[omit])
    }
    for (let k = 0; k < 4; k += 1) {
      expect(bytesToHex(await game.oracles.mul_g(String(k)) as Uint8Array)).toBe(fixture.rfc9496_multiples[k])
    }
    for (const bad of fixture.rfc9496_invalid.slice(0, 6)) {
      await expect(fixtureGame().oracles.add([hexToBytes(bad), hexToBytes(fixture.G)])).rejects.toThrow(/not the encoding of a group element/)
    }
  })

  it('judges the fixture proofs as the libsodium verdicts require', () => {
    const setting = fixtureSetting()
    const forged = evaluateForgery(answerOf('R', fixture.proofs.forged_drop_R), setting)
    expect(forged).toMatchObject({ rungAccepts: true, boundRejects: true, won: true })
    for (const omit of ['G', 'pk', 'm'] as const) {
      expect(evaluateForgery(answerOf(omit, fixture.proofs.forged_drop_R), setting).won).toBe(false)
    }
    const control = evaluateForgery(answerOf('pk', fixture.proofs.control_drop_pk), setting)
    expect(control).toMatchObject({ rungAccepts: false, won: false })
    for (const omit of FIELD_NAMES) {
      expect(evaluateForgery(answerOf(omit, fixture.proofs.honest_strong), setting).won).toBe(false)
    }
  })

  it('is won by solving for R at the drop-R rung in fresh games, and never one rung higher', async () => {
    for (let trial = 0; trial < 3; trial += 1) {
      const game = createForgeAliceChallenge()
      expect(await game.finish(await solve(game))).toMatchObject({ won: true, title: 'Forged proof accepted' })

      const control = createForgeAliceChallenge()
      const lost = await control.finish(await solve(control, 'pk'))
      expect(lost).toMatchObject({ won: false, title: 'The verifier refused this proof' })
      expect(lost.detail).toContain('still hashes R')
    }
    for (const omit of FIELD_NAMES) {
      const game = createForgeAliceChallenge()
      expect((await game.finish(await guess(game, omit))).won).toBe(false)
    }
  })

  it('makes a new key for Alice and a new message for every game', async () => {
    const [first, second] = [createSetting(), createSetting()]
    expect(bytesToHex(encodePoint(first.pk))).not.toBe(bytesToHex(encodePoint(second.pk)))
    expect(first.pk.equals(IDENTITY)).toBe(false)
    expect(first.message).not.toBe(second.message)
    for (const setting of [first, second]) {
      expect(setting.message).toMatch(/^login as alice - session [0-9a-f]{8}$/)
      expect(new TextDecoder().decode(setting.messageBytes)).toBe(setting.message)
    }
    const [one, two] = [createForgeAliceChallenge(), createForgeAliceChallenge()]
    const [a, b] = [await info(one), await info(two)]
    expect(bytesToHex(a.pk)).not.toBe(bytesToHex(b.pk))
    expect(a.message).not.toBe(b.message)
    // A forgery made in one game names the wrong key and message in the next.
    const answer = await solve(one)
    expect(evaluateForgery(answer, createSetting()).rungAccepts).toBe(false)
    expect(evaluateForgery(answer, createSetting({ pk: decodePoint(a.pk) })).rungAccepts).toBe(false)
    expect(evaluateForgery(answer, createSetting({ message: a.message })).rungAccepts).toBe(false)
  })

  it('needs the chosen rung to accept and the fully bound verifier to refuse, each on its own', () => {
    const setting = fixtureSetting()
    const forged = answerOf('R', fixture.proofs.forged_drop_R)
    const conditions = (answer: ForgeAnswer, boundFields = STRONG_FIELDS) => {
      const { rungAccepts, boundRejects, won } = evaluateForgery(answer, setting, boundFields)
      return { rungAccepts, boundRejects, won }
    }
    expect(conditions(forged)).toEqual({ rungAccepts: true, boundRejects: true, won: true })
    // The same proof, said to be for another rung: that verifier still hashes R.
    expect(conditions({ ...forged, omit: 'G' })).toEqual({ rungAccepts: false, boundRejects: true, won: false })
    // A fully bound verifier that also left R out would accept it, and that is not a win.
    expect(conditions(forged, fieldsOmitting('R'))).toEqual({ rungAccepts: true, boundRejects: false, won: false })
    // Each rung is judged with its own policy. Someone who knew Alice's secret could pass any rung;
    // the game is fair because the secret is dropped when the key is made.
    const x = BigInt(fixture.alice_secret)
    for (const omit of FIELD_NAMES) {
      const k = randomScalar()
      const R = mulG(k)
      const c = challenge(setting.pk, R, setting.messageBytes, fieldsOmitting(omit))
      const s = (k + c * x) % L
      const honest = conditions({ omit, R, RBytes: encodePoint(R), s })
      expect(honest.rungAccepts, omit).toBe(true)
      expect(honest.boundRejects, omit).toBe(true)
    }
    // The response must be smaller than L. Solved for s = 0, the proof R = -[c]pk wins; the same R with
    // s = L, which is 0 modulo L, is refused by the verifier's range check and does not win.
    const cNoR = challenge(setting.pk, G, setting.messageBytes, fieldsOmitting('R'))
    const negCPk = mulG(0n).subtract(setting.pk.multiply(cNoR))
    const zeroS = { omit: 'R' as const, R: negCPk, RBytes: encodePoint(negCPk), s: 0n }
    expect(conditions(zeroS)).toEqual({ rungAccepts: true, boundRejects: true, won: true })
    expect(conditions({ ...zeroS, s: L })).toEqual({ rungAccepts: false, boundRejects: true, won: false })
    // With a key whose secret is 0, one proof satisfies every policy: the fully bound check decides.
    const zero = createSetting({ pk: IDENTITY, message: fixture.message })
    const k = randomScalar()
    const both = evaluateForgery({ omit: 'R', R: mulG(k), RBytes: encodePoint(mulG(k)), s: k }, zero)
    expect(both).toMatchObject({ rungAccepts: true, boundRejects: false, won: false })
  })

  it('names the first thing that went wrong in plain words', () => {
    const setting = fixtureSetting()
    const explain = (answer: ForgeAnswer, boundFields = STRONG_FIELDS): string => {
      const { title, detail } = explainForgery(evaluateForgery(answer, setting, boundFields), answer)
      return `${title}: ${detail}`
    }
    const forged = answerOf('R', fixture.proofs.forged_drop_R)
    expect(explain(forged)).toBe('Forged proof accepted: The verifier that leaves R out of the hash accepted your proof for Alice\'s key. The fully bound verifier, which hashes G, pk, R and m, refused the same proof.')
    expect(explain({ ...forged, s: forged.s + L })).toBe('The verifier refused this proof: It checks the response before any algebra: response s is out of range [0, L). Send str(s % L).')
    expect(explain({ ...forged, s: forged.s + 1n })).toContain('This verifier leaves R out of the hash, so its c is the same for every R. But for your R and s, [s]G is not R + [c]pk.')
    expect(explain({ ...forged, omit: 'pk' })).toBe('The verifier refused this proof: This verifier leaves pk out but still hashes R, so its c changes with every R you try. For your R and s, [s]G is not R + [c]pk.')
    expect(explain({ ...forged, omit: 'm' })).toContain('leaves m out but still hashes R')
    expect(explain(forged, fieldsOmitting('R'))).toBe('Both verifiers accepted this proof: A forgery must fool only the verifier with the missing field. The fully bound verifier, which hashes G, pk, R and m, has to refuse it.')
  })

  it('stops the game on a wrong return type, a wrong argument or too many calls', async () => {
    const game = fixtureGame()
    const R = hexToBytes(fixture.proofs.forged_drop_R.R)
    const s = fixture.proofs.forged_drop_R.s
    expect(game.parseResult({ omit: 'R', R, s }).s).toBe(BigInt(s))
    expect(game.parseResult({ omit: 'R', R, s: `00${s}` }).s).toBe(BigInt(s))
    // s at or above L still reaches the verifier, which refuses it itself.
    expect(game.parseResult({ omit: 'R', R, s: fixture.L }).s).toBe(L)
    const shape = /exactly the keys "omit", "R" and "s"/
    for (const wrong of [null, 7, 'R', [R, s], R, { omit: 'R', R }, { omit: 'R', R, s, pk: R }, { omit: 'R', r: R, s }]) {
      expect(() => game.parseResult(wrong), JSON.stringify(wrong)).toThrow(shape)
    }
    for (const omit of ['r', ' R', 'R ', 'PK', 'commitment R', '', 'none', 3, null]) {
      expect(() => game.parseResult({ omit, R, s })).toThrow(/omit must be one of the texts "G", "pk", "R" or "m"/)
    }
    for (const bad of [R.slice(0, 31), new Uint8Array(33), Array.from(R), bytesToHex(R)]) {
      expect(() => game.parseResult({ omit: 'R', R: bad, s })).toThrow(/R must be exactly 32 bytes/)
    }
    expect(() => game.parseResult({ omit: 'R', R: hexToBytes(fixture.rfc9496_invalid[0]), s })).toThrow(/R is not the encoding of a group element/)
    expect(() => game.parseResult({ omit: 'R', R, s: 12 })).toThrow(/s must be a number written as decimal text/)
    for (const text of ['', '-5', '+5', ' 5', '5 ', '5\n', '1e3', '0x10', '1_000', '٣', '9'.repeat(MAX_DIGITS + 1)]) {
      expect(() => game.parseResult({ omit: 'R', R, s: text }), text).toThrow(/s must be 1 to 80 of the digits 0 to 9/)
    }
    expect(game.parseResult({ omit: 'R', R, s: '9'.repeat(MAX_DIGITS) }).s).toBe(10n ** 80n - 1n)

    const fresh = (): StudentGame<ForgeAnswer> => fixtureGame()
    await expect(fresh().oracles.info('please')).rejects.toThrow(/oracle\.info\(\) with nothing between the parentheses/)
    await expect(fresh().oracles.challenge(R)).rejects.toThrow(/oracle\.challenge takes two arguments/)
    await expect(fresh().oracles.challenge(['R', R, R])).rejects.toThrow(/oracle\.challenge takes two arguments/)
    await expect(fresh().oracles.challenge(['none', R])).rejects.toThrow(/oracle\.challenge: the field must be one of the texts/)
    await expect(fresh().oracles.challenge(['R', R.slice(1)])).rejects.toThrow(/oracle\.challenge: R must be exactly 32 bytes/)
    await expect(fresh().oracles.mul_g(['5'])).rejects.toThrow(/oracle\.mul_g takes one argument/)
    await expect(fresh().oracles.mul_g(5)).rejects.toThrow(/oracle\.mul_g: k must be a number written as decimal text/)
    await expect(fresh().oracles.mul_g(fixture.L)).rejects.toThrow(/oracle\.mul_g: k is not smaller than L\. Reduce it first: str\(value % L\)/)
    await expect(fresh().oracles.mul_g('-1')).rejects.toThrow(/oracle\.mul_g: k must be 1 to 80 of the digits/)
    await expect(fresh().oracles.mul('5')).rejects.toThrow(/oracle\.mul takes two arguments/)
    await expect(fresh().oracles.mul([R, '5'])).rejects.toThrow(/oracle\.mul: k must be a number written as decimal text/)
    await expect(fresh().oracles.mul(['5', '5'])).rejects.toThrow(/oracle\.mul: P must be exactly 32 bytes/)
    await expect(fresh().oracles.add(R)).rejects.toThrow(/oracle\.add takes two arguments/)
    await expect(fresh().oracles.add([R, new Uint8Array(31)])).rejects.toThrow(/oracle\.add: Q must be exactly 32 bytes/)
    await expect(fresh().oracles.sub([new Uint8Array(32).fill(255), R])).rejects.toThrow(/oracle\.sub: P is not the encoding of a group element/)

    const broken = fresh()
    await expect(broken.oracles.mul_g('x')).rejects.toThrow()
    await expect(broken.oracles.info(null)).rejects.toThrow(/ended/)

    const busy = fresh()
    for (let call = 0; call < FREE_LIMIT; call += 1) await busy.oracles.mul_g(String(call))
    await expect(busy.oracles.info(null)).rejects.toThrow(/at most 64 calls/)
  })

  it('records both verdicts and the chosen field with the result', async () => {
    const game = fixtureGame()
    const forged = fixture.proofs.forged_drop_R
    const outcome = await game.finish(game.parseResult({ omit: 'R', R: hexToBytes(forged.R), s: forged.s }))
    expect(outcome.won).toBe(true)
    expect(outcome.record).toMatchObject({
      exercise: 'forge-alice',
      message: fixture.message,
      omitted_field: 'R',
      s: forged.s,
      rung_challenge: fixture.challenges_for_forged_R.R,
      rung_verifier_accepts: true,
      rung_verifier_reason: null,
      fully_bound_challenge: fixture.challenges_for_forged_R.strong,
      fully_bound_verifier_rejects: true,
    })
    const record = outcome.record as Record<string, unknown>
    expect(bytesToHex(record.alice_pk as Uint8Array)).toBe(fixture.pk)
    expect(bytesToHex(record.R as Uint8Array)).toBe(forged.R)

    const late = fixtureGame()
    const refused = await late.finish(late.parseResult({ omit: 'R', R: hexToBytes(forged.R), s: fixture.L }))
    expect(refused.record).toMatchObject({ rung_verifier_accepts: false, rung_verifier_reason: 'response s is out of range [0, L)' })
  })
})
