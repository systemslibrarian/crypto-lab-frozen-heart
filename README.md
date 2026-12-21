# Frozen Heart

**Fiat-Shamir transcript binding in Schnorr proofs**

This classroom Schnorr verifier over ristretto255 compares the effects of omitting the
prover’s commitment and omitting the public statement from the challenge hash.
[Bernhard, Pereira and Warinschi](https://doi.org/10.1007/978-3-642-34961-4_38) use
“weak Fiat-Shamir” for the variant that retains the commitment and omits the statement.

> **Not production cryptography — a teaching demo.** Everything runs in your browser; keys
> and nonces live only in memory for the session and are never persisted or transmitted.

---

## What It Is

A **Schnorr proof of knowledge** of a discrete logarithm, made non-interactive with the
**Fiat-Shamir transform**, over the **ristretto255** prime-order group (RFC 9496). The
prover convinces a verifier it knows the secret key `x` behind a public key `pk = [x]G`,
without revealing `x`.

The interactive example illustrates honest-verifier zero knowledge. The verifier follows
the protocol and samples a random challenge after receiving the commitment. Under
that model its view can be simulated without the witness. The stepper checks the
verification equation for the displayed proof. See [RFC 8235 §6](https://www.rfc-editor.org/rfc/rfc8235.html#section-6).

Fiat-Shamir replaces the verifier's random challenge with a hash of the transcript. In the non-interactive view, the prover computes the commitment and challenge locally, then sends the pair (R, s). The verifier recomputes the challenge and checks the equation.
In this Schnorr profile the challenge binds the statement and commitment `R`.
Changing the proof mode or resetting returns the stepper to Ready. The next proof generates a fresh nonce and commitment.
Binding the message addresses reuse in a different context. The generator is fixed
by the profile. The security argument models the challenge hash as a random oracle.

- **The primitives are real.** Point arithmetic and canonical encoding come from
  [`@noble/curves`](https://github.com/paulmillr/noble-curves) — audited "at version 2.3.0,
  in Aug 2026, by [Trail of Bits]" with scope "everything", per the library's own README;
  this lab declares the `^2.4.0` dependency range. The [lockfile](package-lock.json)
  selects the exact version used by `npm ci`. The Schnorr
  prover, verifier, Fiat-Shamir challenge, and the forgeries are hand-rolled here so the
  internals are inspectable (`src/schnorr/`).
- **The forgery is real.** It is a byte-exact algebraic construction — pick the response
  `s`, then solve `R = [s]G − [c]pk` — run against the same verifier an honest proof faces.
  No simulation, no warning banner standing in for a broken check.
- **Security model.** A forged proof is an **authentication forgery**: the verifier is made
  to believe you hold a key you do not. It does **not** recover the secret key, does **not**
  break the discrete-log problem, and decrypts nothing.

## Exhibits

1. **The transform, stepped** — a real Schnorr proof walked through Commit → Challenge →
   Respond → Verify, with a toggle between an interactive exchange (the verifier samples a
   random challenge) and the non-interactive Fiat-Shamir version (prover and verifier
   derive the challenge from the transcript hash). Shows how the challenge binds the
   earlier commitment and statement in this profile. The public-value disclosure shows the
   full encodings as they become available and clears them when the proof is reset.
   It includes the statement public key and, in Fiat-Shamir mode, the fixed domain,
   generator, and message bytes needed to reproduce the challenge. If a step cannot run,
   the stepper explains how to retry or reset and keeps the last completed step visible.
2. **What is "the transcript"?** — toggle which of `{G, pk, R, m}` the challenge hash
   covers; the formula `c = H(...)` lists the selected fields. Every policy also hashes the fixed domain tag first. Each transcript field is tagged and length-prefixed.
3. **Break it yourself** — forge a proof for a target public key **whose secret you do not
   have** (the forge code is only ever handed the public key). Two **independent**
   indicators are rendered side by side: the raw *cryptographic result* (did the equation
   balance?) and the *security verdict* (ACCEPTED / HELD / ALARM). With the commitment omitted, you
   see "Equation HOLDS ✓" next to "ALARM ⚠" — a forged proof that verifies is never green.
4. **The omission ladder** — compare three checks in this Schnorr profile. The bench uses
   “Fatal” when its fixed-target check accepts a witness-free proof. Omitting the public
   key weakens statement binding, and omitting the message weakens context binding. The
   generator is fixed by this profile. Each rung's severity is *derived* from three measurements
   taken live against the real verifier — a fixed-target forgery attempt, an adaptive-statement
   key-and-proof check, and a replay of one honest proof under a second message —
   and all three readings are shown next to the chip. The severity is never switched on the
   rung's name, so if the algebra underneath changed the chip would change with it. The
   italic line under each rung is commentary, and is labelled as such.
5. **Frozen Heart (2022)** — the Trail of Bits disclosures that hit independent
   implementations of Girault's proof of knowledge, Bulletproofs, and PlonK with the *same*
   root cause, plus a one-panel note on the random-oracle model.

## When to Use It

- **Use it** to compare proof binding to the statement with binding to the message
  or protocol context.
- **Use it** to explain the Frozen Heart bug class to engineers reviewing a Fiat-Shamir
  implementation.
- **Do NOT use it** as a cryptographic library. This is a teaching build: it favours
  transparency over constant-time discipline and side-channel resistance, and it is not
  audited for production. For real Schnorr signatures use a vetted library and a specified
  scheme (e.g. Ed25519 / BIP-340).

## Live Demo

**https://systemslibrarian.github.io/crypto-lab-frozen-heart/**

Step the transform, toggle the transcript fields, and forge a proof the real verifier
accepts — then watch the security verdict alarm even though the equation balances.

## What Can Go Wrong

The lab *is* the "what can go wrong," reproduced honestly:

- **Drop the commitment `R` from the hash → universal forgery.** The challenge is fixed
  before `R` exists, so a forger picks `s` and solves `R = [s]G − [c]pk`, producing a proof
  that verifies for any target key. This is the Frozen Heart pattern.
- **Drop the message `m` → replay.** The tested fixed-target attempt is rejected, but an
  honest proof replays unchanged under a different message.
- **Drop the public key `pk` → unbound statements.** No fixed-target forgery, but a proof
  is not tied to a pre-existing key. The helper computes a witness for its newly selected key.
  A verifying result is about that key and does not establish a pre-existing identity.
- **Precision matters.** A forgery here is authentication-only. Claiming it recovers the
  secret key or breaks discrete log would be false — and the lab is careful never to.

## Real-World Usage

In its [2022 coordinated disclosure](https://blog.trailofbits.com/2022/04/13/part-1-coordinated-disclosure-of-vulnerabilities-affecting-girault-bulletproofs-and-plonk/),
Trail of Bits described Fiat–Shamir transcript omissions in implementations of Girault's
proof of knowledge, Bulletproofs, and PlonK. The missing challenge inputs and their
effects differed by construction. This lab uses a small Schnorr example to illustrate
the shared lesson: a challenge must bind the public values required by its proof system.

## How to Run Locally

```bash
npm install
npm run dev        # http://localhost:5173/crypto-lab-frozen-heart/
npm test           # unit tests: KATs, round-trips, forgeries, the omission ladder
npm run build      # type-check + production build to dist/
npm run test:e2e   # browser gate: functional claims + axe-core WCAG 2.1 A/AA, dark theme at
                   # 1280px and 380px (light mode is not tested)
npm run test:a11y  # just the accessibility half of that gate
```

## Related Demos

Every one of these Fiat-Shamirs something, and so rests on the transcript-binding
assumption this lab pokes at:

- [zk-proof-lab](https://systemslibrarian.github.io/crypto-lab-zk-proof-lab/) — a
  zero-knowledge on-ramp
- [ec-point-arithmetic](https://systemslibrarian.github.io/crypto-lab-ec-point-arithmetic/)
  — the group underneath
- [bulletproofs](https://systemslibrarian.github.io/crypto-lab-bulletproofs/)
- [snark-arena](https://systemslibrarian.github.io/crypto-lab-snark-arena/)
- [stark-tower](https://systemslibrarian.github.io/crypto-lab-stark-tower/)
- [zk-arena](https://systemslibrarian.github.io/crypto-lab-zk-arena/)
- [mpcith-sign](https://systemslibrarian.github.io/crypto-lab-mpcith-sign/)
- [frost-threshold](https://systemslibrarian.github.io/crypto-lab-frost-threshold/) —
  nonce commitments

## Build & Verify

- The Vitest suite includes **18 known-answer tests**:
  - **16 RFC 9496 ristretto255 vectors** — the canonical encodings of `[0]B`…`[15]B`,
    verifying the group layer is the real ristretto255 bit-for-bit
    (`src/schnorr/group.test.ts`).
  - **2 NIST SHA-512 vectors** — `SHA-512("")` and `SHA-512("abc")`.
- **Group migration controls** retain identity decoding, reject malformed byte lengths,
  preserve scalar reduction across the group order, and pin the little-endian
  SHA-512-to-scalar transcript pipeline against an independently derived value.
- **Correctness** — honest proofs verify (100 randomized round-trips); the verifier rejects
  every tampered response, commitment, message, and wrong key, and rejects out-of-range
  responses fail-closed (`src/schnorr/schnorr.test.ts`).
- **Attack tests** — the commitment-omission forgery is *accepted* by the real verifier across
  50 random targets; the strong transform *rejects* all 50; the omission ladder confirms
  exactly one rung (drop `R`) yields a verifying fixed-target forgery
  (`src/schnorr/forge.test.ts`).
- **22 browser claims tests** (Playwright, `e2e/claims.spec.ts`) — the rendered page is
  driven for real and its verdicts are asserted, not assumed: the forged proof is accepted
  under `drop R` and rejected under every other preset (each with the reason it gives); the
  forgery's own printed `s`, `c`, `R` are fed back through the repo's group code to
  reconstruct the target public key and re-derive the challenge, checking that the derivation shown is the
  arithmetic performed; every omission-ladder severity chip is recomputed from the three
  measurements printed beside it; and the stepped transform's verdict is checked against
  the two hex sides the page itself rendered.
- **Accessibility** — `@axe-core/playwright` scans the production build for zero WCAG 2.1
  A/AA violations in the dark theme at desktop and 380px widths; the GitHub Pages deploy is blocked on any failure.

Run everything: `npm test && npm run build && npm run test:e2e`.

### Public deployment verification

The Pages workflow now distinguishes its local build gate, deployment, and actual
public verification. After successful deployment it checks every published file
against hashes captured from that build, with the checked-out commit and exact
lockfile recorded separately. It then runs the original full 24-test suite on the
deployment URL, without a local server, changed assertions or longer time budgets.
The current suite covers dark desktop and 380px layouts; it does not test light mode.
Missing, failed, skipped, flaky or incomplete reports fail the public verification
job. A successful Pages job alone does not establish successful public verification.

Run the gate's fixture controls with
`node --test tools/verify-public-deployment.test.mjs`. For an independent live run,
set `PUBLIC_DEPLOYMENT_URL=https://systemslibrarian.github.io/crypto-lab-frozen-heart/`
and use `npx playwright test --config playwright.public.config.ts`. This produces
`public-browser-results.json`; the workflow additionally compares discovered test
membership and immutable build evidence before reporting success.

## Performance

All operations are single ristretto255 scalar multiplications and one SHA-512 — sub-
millisecond each; the UI recomputes proofs and the full omission ladder synchronously on
every interaction with no perceptible delay.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

- **Schnorr proof construction.** F. Hao (editor). Schnorr Non-interactive Zero-Knowledge Proof. RFC 8235, 2017. [doi:10.17487/RFC8235](https://doi.org/10.17487/RFC8235). The published Schnorr non-interactive proof specification; an Informational RFC.
- **ristretto255 component.** H. de Valence, J. Grigg, M. Hamburg, I. Lovecruft, G. Tankersley, F. Valsorda. The ristretto255 and decaf448 Groups. RFC 9496, RFC Editor, 2023. [doi:10.17487/RFC9496](https://doi.org/10.17487/RFC9496). The prime-order group encoding specification for the curve-group component.
- **SHA-2 component.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). The defining SHA-256 and SHA-512 function specification for the hash component.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.
