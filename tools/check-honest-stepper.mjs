import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { AxeBuilder } from '@axe-core/playwright'
import { chromium, expect } from '@playwright/test'

const directory = process.argv[2] ?? 'dist'
const html = await readFile(join(directory, 'index.html'), 'utf8')
const bundlePath = html.match(/<script type="module"[^>]*src="[^"]*\/(assets\/[^"]+\.js)"/)?.[1]
const stylePath = html.match(/<link rel="stylesheet"[^>]*href="[^"]*\/(assets\/[^"]+\.css)"/)?.[1]
assert.ok(bundlePath && stylePath, 'Cannot locate the production bundle and stylesheet')

const bundle = await readFile(join(directory, bundlePath), 'utf8')
const css = await readFile(join(directory, stylePath), 'utf8')
// Restrict the app's mount to its fourth panel, the ordinary Schnorr stepper.
// The production stepper code and stylesheet run unchanged. Fail closed if
// the bundle no longer has the expected direct mount.
const call = '[$\\w]+\\(\\)'
const mount = new RegExp(
  '(function ([$\\w]+)\\(\\)\\{[$\\w]+\\(\\x60#app\\x60\\)\\.replaceChildren\\()' +
  '((' + call + ',){8}' + call + ')' +
  '(\\)\\}[$\\w]+\\(\\),\\2\\(\\),document\\.documentElement\\.setAttribute\\(\\x60data-app-ready\\x60,\\x60true\\x60\\);\\s*$)',
)
assert.match(bundle, mount)
const ordinaryBundle = bundle.replace(mount, (_match, start, _name, panels, _call, end) => {
  const transform = panels.split(',')[3]
  return start + transform + end
})
const browser = await chromium.launch({ executablePath: process.env.REVIEW_CHROMIUM })
try {
  for (const width of [1280, 390]) {
    const context = await browser.newContext({ viewport: { width, height: 900 }, colorScheme: 'dark' })
    const page = await context.newPage()
    await page.setContent('<!doctype html><html lang="en"><head><title>Honest Schnorr stepper</title></head><body><main id="app"></main></body></html>')
    await page.addStyleTag({ content: css })
    await page.addScriptTag({ type: 'module', content: ordinaryBundle })
    await expect(page.locator('html')).toHaveAttribute('data-app-ready', 'true')
    await expect(page.locator('#app > section')).toHaveCount(1)
    const section = page.locator('#sec-transform')
    const status = section.getByRole('status').filter({ hasText: 'Ready' })
    await expect(status).toHaveAttribute('aria-atomic', 'true')
    const originalStatus = await status.elementHandle()
    assert.ok(originalStatus)
    const announce = async (pattern) => {
      assert.equal(await originalStatus.evaluate((node) => node.isConnected), true)
      await expect.poll(() => originalStatus.textContent()).toMatch(pattern)
    }
    for (const [mode, challenge] of [
      ['Interactive (live verifier)', /Step 2 · Verifier challenges/],
      ['Non-interactive (Fiat-Shamir)', /Step 2 · The hash is the challenge/],
    ]) {
      const toggle = section.getByRole('button', { name: mode, exact: true })
      await toggle.click()
      await expect(toggle).toHaveAttribute('aria-pressed', 'true')
      await announce(/^Ready/)
      await expect(section.locator('.eq-verdict')).toHaveCount(0)
      const denyNextRandomDraw = () => page.evaluate(() => {
        const draw = crypto.getRandomValues.bind(crypto)
        crypto.getRandomValues = () => {
          crypto.getRandomValues = draw
          throw new DOMException('Test: randomness unavailable', 'OperationError')
        }
      })
      const start = section.getByRole('button', { name: 'Start: Commit' })
      await denyNextRandomDraw()
      await start.press('Enter')
      await announce(/Could not complete this step/)
      await expect(section.getByRole('status').filter({ hasText: 'Could not complete this step' })).not.toHaveClass(/sr-only/)
      await expect(start).toBeFocused()
      await expect(section.locator('.step-values')).toHaveCount(0)
      await expect(section.locator('.eq-verdict')).toHaveCount(0)
      await start.press('Enter')
      await announce(/Step 1 · Prover commits/)
      const next = section.getByRole('button', { name: 'Next: Challenge' })
      await expect(next).toBeFocused()
      if (mode.startsWith('Interactive')) {
        const publicValues = section.locator('.proof-encodings')
        const commitment = await publicValues.locator('code').textContent()
        await denyNextRandomDraw()
        await next.press('Enter')
        await announce(/Could not complete this step/)
        await expect(section.getByRole('status').filter({ hasText: 'Could not complete this step' })).not.toHaveClass(/sr-only/)
        await expect(next).toBeFocused()
        await expect(publicValues.locator('dt')).toHaveText(['Commitment R'])
        await expect(publicValues.locator('code')).toHaveText(commitment)
        await expect(section.locator('.eq-verdict')).toHaveCount(0)
      }
      await next.press('Enter')
      await announce(challenge)
      await section.getByRole('button', { name: 'Next: Respond' }).click()
      await announce(/Step 3 · Prover responds/)
      await expect(section.locator('.eq-verdict')).toHaveCount(0)
      await section.getByRole('button', { name: 'Next: Verify' }).click()
      await announce(/Step 4 · Verifier checks.*Honest proof accepted\.$/)
      const sides = await section.locator('.eq-hex').allTextContents()
      assert.equal(sides.length, 2)
      assert.match(sides[0], /^[0-9a-f]{64}$/)
      assert.equal(sides[0], sides[1])
      await expect(section.getByRole('button', { name: 'Done' })).toBeDisabled()
    }
    const axe = await new AxeBuilder({ page }).include('#sec-transform')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()
    assert.deepEqual(axe.violations.map(({ id, nodes }) => ({ id, targets: nodes.map((node) => node.target) })), [])
    await section.getByRole('button', { name: 'Reset' }).click()
    await announce(/^Ready/)
    await expect(section.locator('.eq-verdict')).toHaveCount(0)
    await expect(section.getByRole('button', { name: 'Start: Commit' })).toBeFocused()
    await context.close()
    console.log(`Honest stepper and scoped axe checks passed at ${width}px`)
  }
} finally {
  await browser.close()
}
