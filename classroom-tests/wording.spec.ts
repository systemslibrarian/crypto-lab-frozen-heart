import { createHash } from 'node:crypto'
import AxeBuilder from '@axe-core/playwright'
import { expect, test } from '@playwright/test'

async function mountClassroom(page: import('@playwright/test').Page) {
  await page.route('**/src/main.ts', async route => {
    const source = await route.fetch()
    const text = await source.text()
    const comparison = /^function headlineCompare\(\) \{[\s\S]*?^\}/m
    if (!comparison.test(text)) throw new Error('Reviewed comparison function changed')
    await route.fulfill({
      response: source,
      body: text.replace(comparison, 'function headlineCompare() { return document.createElement("div"); }'),
    })
  })
  await page.route('**/src/schnorr/forge.ts', route => route.fulfill({
    contentType: 'text/javascript',
    body: 'export function forgeAgainstTarget() { throw Error("unexpected fixture action"); } export const mintUnboundStatement = forgeAgainstTarget;',
  }))
  await page.route('**/src/schnorr/ladder.ts', route => route.fulfill({
    contentType: 'text/javascript',
    body: 'export function buildLadder() { return []; } export function evaluateRung() { throw Error("unexpected fixture action"); }',
  }))
  await page.goto('.')
}

test('the published explanations distinguish statement evidence from context', async ({ page }) => {
  await mountClassroom(page)
  await expect(page.locator('.cl-hero-sub')).toHaveText('Fiat-Shamir transcript binding in Schnorr proofs')
  const ordering = page.getByRole('group', { name: 'Order of operations' })
  await page.getByRole('button', { name: /Drop pk/ }).press('Enter')
  await expect(ordering.locator('.ordering-tag')).toHaveText('R included')
  await expect(ordering).toContainText('This strip shows commitment binding.')
  await expect(ordering).not.toHaveClass(/\bgood\b/)
  await page.getByRole('button', { name: /Drop R/ }).press('Enter')
  await expect(ordering).toContainText('The hash still determines c.')
  await expect(page.locator('meta[name="description"]')).toHaveAttribute('content', /different effects of omitting the commitment or the statement/)
  await expect(page.locator('.cl-hero-why')).toContainText('The omitted inputs differed by construction.')
  await expect(page.getByText('A proof of knowledge shows that the prover knows a witness.', { exact: false })).toBeVisible()
  await expect(page.getByText('Zero knowledge means that the proof reveals nothing beyond the truth of the statement.', { exact: false })).toBeVisible()
  const honestVerifier = page.locator('#honest-verifier-scope')
  await expect(honestVerifier).toContainText('honest-verifier zero knowledge')
  await expect(honestVerifier).toContainText('samples its challenge after receiving the commitment')
  await expect(honestVerifier).toContainText('Its view can be simulated without the witness.')
  await expect(honestVerifier).toContainText('this run satisfies the verification equation')
  await expect(honestVerifier.getByRole('link', { name: 'RFC 8235 §6' })).toHaveAttribute('href', 'https://www.rfc-editor.org/rfc/rfc8235.html#section-6')
  await expect(page.getByText('The effect of an omission depends on which field is missing.', { exact: false })).toBeVisible()
  await expect(page.locator('#sec-ladder')).toContainText('The helper computes a witness for the newly selected key.')
  await expect(page.locator('#sec-ladder')).toContainText('“Fatal” means the fixed-target check accepted a witness-free proof.')
  await expect(page.locator('#sec-ladder')).toContainText('The other checks measure statement and message binding separately.')
  const explanation = page.getByText('Why is Fiat-Shamir “sound” at all? (random-oracle model)', { exact: true })
  await explanation.press('Enter')
  await expect(page.locator('#sec-frozen')).toContainText('Applying that model to concrete SHA-512 is a separate assumption.')
  await expect(page.getByText('This profile — bind statement, commitment and context', { exact: false })).toBeVisible()
  const audit = page.locator('#sec-audit')
  await expect(audit.getByText('This profile — bind statement, commitment and context', { exact: false })).toBeVisible()
  await expect(audit).toContainText('frame(domain, G, pk, R, msg)')
  await expect(audit).toContainText('Omitting R loses proof soundness against the fixed statement in this profile.')
  await expect(audit).toContainText('In this exhibit, omitting the message permits replay under a different message.')

  const scan = await new AxeBuilder({ page }).include('#sec-frozen').include('#sec-ladder').include('#honest-verifier-scope')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze()
  expect(scan.violations).toEqual([])
})

test('the keyboard stepper verifies the zero challenge and retires old results', async ({ page }) => {
  await page.setViewportSize({ width: 380, height: 844 })
  await page.route('**/src/schnorr/fiatshamir.ts', route => route.fulfill({
    contentType: 'text/javascript',
    body: 'export const challenge = () => { window.__challengeCalls = (window.__challengeCalls ?? 0) + 1; return 0n; }; export const challengeWithoutR = challenge; export const TRANSCRIPT_DOMAIN = "crypto-lab-frozen-heart/schnorr-ristretto255/v1";',
  }))
  await mountClassroom(page)
  const panel = page.locator('#sec-transform')
  const mode = panel.getByRole('button', { name: /Non-interactive/ })
  await mode.press('Enter')
  await expect(mode).toBeFocused()
  await expect(mode).toHaveAttribute('aria-pressed', 'true')
  const diagram = panel.getByRole('img', { name: /Sequence diagram/ })
  await expect(diagram).toHaveAccessibleName(/sends the proof \(R, s\) to the verifier/)
  await expect(diagram.locator('.flow-msg')).toHaveCount(1)
  await expect(diagram.locator('.flow-self')).toHaveCount(2)
  await expect(diagram.locator('.flow-msg')).toContainText('Proof (R, s)')
  await panel.getByRole('button', { name: 'Start: Commit' }).press('Enter')
  const values = panel.locator('.step-values')
  await values.getByText('Inspect the full public proof values', { exact: true }).press('Enter')
  const encodings = values.locator('.proof-encodings')
  await expect(encodings.locator('dt')).toHaveText(['Commitment R'])
  const commitment = await encodings.locator('code').innerText()
  expect(commitment).toMatch(/^[\da-f]{64}$/)
  const next = panel.getByRole('button', { name: 'Next: Challenge' })
  await next.focus()
  await expect(next).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(panel.getByRole('button', { name: 'Next: Respond' })).toBeFocused()
  await expect(panel.locator('.step-explainer')).toContainText('In the random-oracle model')
  await expect(panel.locator('.step-explainer')).toContainText('This lab uses concrete SHA-512')
  await expect(panel.locator('.step-explainer')).toContainText('different inputs can still reduce to the same scalar')
  await expect(values).toHaveJSProperty('open', true)
  await expect(encodings.locator('dt')).toHaveText(['Commitment R', 'Challenge c'])
  await expect(encodings.locator('code').first()).toHaveText(commitment)
  await expect(encodings.locator('code').nth(1)).toHaveText('0'.repeat(64))
  const signatures = panel.getByText('Wait — isn’t this just a Schnorr signature?', { exact: true })
  await signatures.click()
  await expect(panel.getByText('identifying the person who controls that key takes separate evidence', { exact: false })).toBeVisible()
  await panel.getByRole('button', { name: 'Next: Respond' }).focus()
  await page.keyboard.press('Enter')
  await expect(panel.getByRole('button', { name: 'Next: Verify' })).toBeFocused()
  const challengeCalls = () => page.evaluate(() => Reflect.get(window, '__challengeCalls') as number)
  const beforeVerify = await challengeCalls()
  await page.keyboard.press('Enter')
  expect(await challengeCalls()).toBe(beforeVerify + 1)
  await expect(panel.locator('.step-explainer')).toContainText('verifier recomputes c from the transcript')
  await expect(encodings.locator('dt')).toHaveText(['Commitment R', 'Challenge c', 'Response s'])
  await expect(panel).toContainText('Both sides are byte-for-byte identical')
  const points = await panel.locator('.eq-hex').allTextContents()
  expect(points).toHaveLength(2)
  expect(points[0]).toBe(points[1])
  const reset = panel.getByRole('button', { name: 'Reset', exact: true })
  await expect(reset).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(panel.locator('.eqcompare')).toHaveCount(0)
  await expect(values).toHaveCount(0)
  await expect(panel.getByRole('button', { name: 'Start: Commit' })).toBeFocused()
  const scan = await new AxeBuilder({ page }).include('#sec-transform')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze()
  expect(scan.violations).toEqual([])
})

test('displayed honest transcript independently reproduces the challenge', async ({ page }) => {
  await page.setViewportSize({ width: 380, height: 844 })
  await mountClassroom(page)
  const panel = page.locator('#sec-transform')
  await panel.getByRole('button', { name: /Non-interactive/ }).press('Enter')
  await panel.getByRole('button', { name: 'Start: Commit' }).press('Enter')
  const values = panel.locator('.step-values')
  await values.locator('summary').press('Enter')
  await panel.getByRole('button', { name: 'Next: Challenge' }).press('Enter')
  await expect(values.locator('.proof-inputs dt')).toHaveText([
    'Statement public key pk', 'Domain tag (UTF-8)', 'Generator G', 'Message m (UTF-8 bytes, hex)',
  ])
  const [pk, domain, generator, message] = await values.locator('.proof-inputs code').allTextContents()
  const [commitment, challenge] = await values.locator('.proof-encodings code').allTextContents()
  const hash = createHash('sha512')
  const input = [Buffer.from(domain, 'utf8'), ...[generator, pk, commitment, message].map(hex => Buffer.from(hex, 'hex'))]
  for (const [tag, value] of input.entries()) {
    const prefix = Buffer.alloc(5)
    prefix[0] = tag
    prefix.writeUInt32BE(value.length, 1)
    hash.update(prefix).update(value)
  }
  const order = 2n ** 252n + 27742317777372353535851937790883648493n
  const reduced = BigInt(`0x${hash.digest().reverse().toString('hex')}`) % order
  const shown = BigInt(`0x${Buffer.from(challenge, 'hex').reverse().toString('hex')}`)
  expect(shown).toBe(reduced)
  expect(generator).toBe('e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76')
  const { violations } = await new AxeBuilder({ page }).include('#sec-transform')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze()
  expect(violations).toEqual([])
})

test('changing proof mode retires the prior commitment before any new response', async ({ page }) => {
  await mountClassroom(page)
  const panel = page.locator('#sec-transform')
  const ready = panel.getByRole('button', { name: 'Start: Commit' })
  const diagram = panel.getByRole('img', { name: /Sequence diagram/ })

  await ready.press('Enter')
  const commitment = await diagram.locator('.flow-val').first().innerText()
  await panel.getByRole('button', { name: 'Next: Challenge' }).press('Enter')
  await panel.getByRole('button', { name: 'Next: Respond' }).press('Enter')
  await panel.getByRole('button', { name: 'Next: Verify' }).press('Enter')
  await expect(panel.locator('.eqcompare')).toBeVisible()

  const mode = panel.getByRole('button', { name: /Non-interactive/ })
  await mode.press('Space')
  await expect(mode).toBeFocused()
  await expect(ready).toBeEnabled()
  await expect(diagram.locator('.flow-val')).toHaveCount(0)
  await expect(panel.locator('.eqcompare')).toHaveCount(0)
  await ready.press('Enter')
  await expect(diagram.locator('.flow-val')).toHaveCount(1)
  await expect(diagram.locator('.flow-val').first()).not.toHaveText(commitment)
})

for (const mode of ['unavailable', 'denied'] as const) {
  test(`the message sharing disclosure and clipboard fallback are visible when clipboard access is ${mode}`, async ({ page }) => {
    await page.addInitScript((condition) => {
      const clipboard = condition === 'unavailable' ? undefined : {
        writeText: async () => { throw new DOMException('Clipboard denied', 'NotAllowedError') },
      }
      Object.defineProperty(navigator, 'clipboard', { configurable: true, value: clipboard })
    }, mode)
    await mountClassroom(page)
    const panel = page.locator('#sec-break')
    await panel.getByText('Custom transcript (toggle individual fields)', { exact: true }).click()
    const input = panel.getByLabel('Message / context m')
    await expect(input).toHaveAccessibleDescription(/message is included in the page address and in copied links/)
    const example = 'classroom example + 漢 & #'
    await input.fill(example)
    const button = panel.getByRole('button', { name: 'Copy link to this state' })
    await button.press('Enter')
    const status = panel.getByRole('status').filter({ hasText: 'Clipboard copy unavailable' })
    await expect(status).toContainText('Copy the address from your browser')
    await expect(button).toBeFocused()
    expect(new URLSearchParams(new URL(page.url()).hash.slice(1)).get('m')).toBe(example)
    const scan = await new AxeBuilder({ page }).include('#sec-break')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze()
    expect(scan.violations).toEqual([])
  })
}

test('editing a classroom link retires the previous clipboard receipt', async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: async (link: string) => sessionStorage.setItem('classroom-link', link) },
    })
  })
  await mountClassroom(page)
  const panel = page.locator('#sec-break')
  await panel.getByText('Custom transcript (toggle individual fields)', { exact: true }).click()
  const input = panel.getByLabel('Message / context m')
  const button = panel.getByRole('button', { name: 'Copy link to this state' })
  const status = panel.locator('.btn-row + p[role=status]')
  await input.fill('First classroom message')
  await button.press('Enter')
  await expect(status).toContainText('Copied the current settings and message.')
  await input.fill('Second classroom message')
  await expect(status).toBeEmpty()
  await button.press('Enter')
  const copied = await page.evaluate(() => sessionStorage.getItem('classroom-link'))
  expect(new URLSearchParams(new URL(copied!).hash.slice(1)).get('m')).toBe('Second classroom message')
  await panel.locator('#ft-message').press('Space')
  await expect(status).toBeEmpty()
  await expect(panel.locator('#ft-message')).toBeFocused()
  const { violations } = await new AxeBuilder({ page }).include('#sec-break')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze()
  expect(violations).toEqual([])
})

test('a pending clipboard write keeps its place when the classroom message changes', async ({ page }) => {
  await page.addInitScript(() => {
    const writes: string[] = []
    const completions: Array<() => void> = []
    Reflect.set(window, 'classroomClipboardWrites', writes)
    Reflect.set(window, 'finishClassroomClipboardWrite', () => completions.shift()?.())
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: (link: string) => {
        writes.push(link)
        return new Promise<void>(resolve => completions.push(resolve))
      } },
    })
  })
  await mountClassroom(page)
  const panel = page.locator('#sec-break')
  await panel.getByText('Custom transcript (toggle individual fields)', { exact: true }).click()
  const input = panel.getByLabel('Message / context m')
  const button = panel.getByRole('button', { name: 'Copy link to this state' })
  const status = panel.locator('.btn-row + p[role=status]')
  const writes = () => page.evaluate(() => Reflect.get(window, 'classroomClipboardWrites') as string[])
  const finishWrite = () => page.evaluate(() => Reflect.get(window, 'finishClassroomClipboardWrite')())

  await input.fill('First example')
  await button.press('Enter')
  await expect(button).toBeFocused()
  await input.fill('Second example')
  await button.press('Enter')
  expect(await writes()).toHaveLength(1)
  await expect(button).toHaveAttribute('aria-disabled', 'true')
  await expect(status).toContainText('Copy in progress')
  await finishWrite()

  await expect(status).toContainText('Copied earlier settings and message')
  await expect(button).toBeFocused()
  await button.press('Enter')
  const copies = await writes()
  expect(copies.map(link => new URLSearchParams(new URL(link).hash.slice(1)).get('m')))
    .toEqual(['First example', 'Second example'])
  await finishWrite()
  await expect(status).toHaveText('Copied the current settings and message.')
})

test('the historical reference links to the dated coordinated disclosure', async ({ page }) => {
  await mountClassroom(page)
  const panel = page.locator('#sec-frozen')
  await panel.locator('summary').filter({ hasText: /^References$/ }).press('Enter')
  const link = panel.getByRole('link', { name: 'April 13, 2022 coordinated disclosure' })
  await expect(link).toBeVisible()
  await expect(link).toHaveAttribute('href', 'https://blog.trailofbits.com/2022/04/13/part-1-coordinated-disclosure-of-vulnerabilities-affecting-girault-bulletproofs-and-plonk/')
  await link.focus()
  await expect(link).toBeFocused()
  const { violations } = await new AxeBuilder({ page }).include('#sec-frozen')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()
  expect(violations).toEqual([])
})
