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
- **The Challenge.** After the exhibits, you write the drop-R forgery yourself in Python. You
  choose which field the verifier leaves out of its hash, return a proof for Alice's key, and
  measure how often the lab's real verifier accepts it while the fully bound verifier refuses it.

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
6. **Challenge** — write the forgery yourself in Python, in the page or with the take-home
   kit, and measure its success over fresh games. See [the Challenge section](#challenge-forge-alices-proof-without-her-secret-key).

## Challenge: forge Alice's proof without her secret key

The panel after the exhibits runs your Python inside the page (Pyodide, in a separate worker).
The same game is in the take-home kit, `frozen-heart-python-kit.zip`, linked from the panel.

Run only your own or trusted Python files. The native runner executes the selected file with your
local account’s permissions, including access to files and the network available to that account.

- **What your program receives.** `def forge(oracle) -> dict:`. Every game makes a new key for
  Alice with the lab's own `keygen()` and drops the secret at once, and a new message
  `login as alice - session <8 hex digits>`. `oracle.info()` returns Alice's public key `pk`,
  the message, `G`, the group order `L` and the four field names. `oracle.challenge(omit, R)`
  returns the challenge that the verifier leaving `omit` out computes for a commitment `R`
  (the lab's `challenge()`). `oracle.mul_g`, `oracle.mul`, `oracle.add` and `oracle.sub` are the
  lab's group operations. All six methods are free, up to 64 calls per game. Numbers travel as
  decimal text, points as 32 bytes.
- **What it returns.** `{"omit": "G" | "pk" | "R" | "m", "R": 32 bytes, "s": decimal text}`.
  A wrong type, a wrong argument or a 65th call stops the run as an error, never a win.
- **How a game is won.** The lab's real `verify()` with the chosen field left out accepts the
  proof for Alice's key and this game's message, and `verify()` with every field bound
  (`STRONG_FIELDS`) refuses the same proof. Each condition is tested on its own.
- **Predicted results.** The worked solution leaves R out, picks `s`, asks for `c` (which no
  longer depends on R) and solves `R = [s]G - [c]pk`: it wins every game. The starter, an
  honest-looking proof without the secret, wins none. The control is the solution one rung
  higher (`OMIT = "pk"`): that verifier still hashes R, so it wins none. A program without the
  idea wins with probability about 2^-252 per game.
- **The kit.** `python/` holds the starter, the worked solution, an independent Python version of
  the game (`oracle.py`) with a plain-Python ristretto255 for this classroom game only, and
  `run_game.py`. The fixture `python/fixtures/frozen-heart.json` was computed with libsodium and
  Python's `hashlib`, with the RFC 9496 vectors; the page's tests and the kit's tests both
  reproduce it. The kit needs Python 3.10 or newer and nothing else.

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
npm test           # Python kit tests, then unit tests: KATs, round-trips, forgeries,
                   # the omission ladder and the Challenge game
npm run build      # type-check + production build to dist/
npm run test:e2e   # browser gate: functional claims + axe-core WCAG 2.1 A/AA, dark theme at
                   # 1280px and 380px (light mode is not tested)
npm run test:a11y  # just the accessibility half of that gate
```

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
  A/AA violations in the dark theme at desktop and 380px widths, and two more tests at the same
  widths scan a finished and a stopped Challenge; the GitHub Pages deploy is blocked on any failure.
- **Challenge** — 9 Vitest tests (`src/challenge/forge-alice.test.ts`) reproduce the libsodium
  fixture with the lab's own functions and test each win condition, every explanation and every
  input rule; 13 Python tests (`npm run test:python`) do the same for the kit and run its
  solution, starter and control; `npm run test:challenge-mutations` applies 50 deliberate
  mistakes to the game and requires the named test to catch each one; 14 browser tests
  (`e2e/challenge.spec.ts`) run the starter, the solution and the control in the page.

Run everything: `npm test && npm run build && npm run test:e2e`.

### Public deployment verification

The Pages workflow now distinguishes its local build gate, deployment, and actual
public verification. After successful deployment it checks every published file
against hashes captured from that build, with the checked-out commit and exact
lockfile recorded separately. It then runs the original full 40-test suite on the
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

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original Fiat-Shamir transform paper.** A. Fiat, A. Shamir. How to Prove Yourself: Practical Solutions to Identification and Signature Problems. Advances in Cryptology – CRYPTO '86, Springer, 1987, pp. 186-194. [doi:10.1007/3-540-47721-7_12](https://doi.org/10.1007/3-540-47721-7_12). The paper behind the Fiat-Shamir transform, which removes the verifier's interaction from an identification scheme and so turns it into a signature scheme; the stepped transform compares the interactive exchange with this non-interactive version.
- **Original Schnorr identification and signature paper.** C. P. Schnorr. Efficient Signature Generation by Smart Cards. Journal of Cryptology 4(3), 1991, pp. 161-174. [doi:10.1007/bf00196725](https://doi.org/10.1007/bf00196725). Schnorr's identification and signature scheme based on the discrete logarithm problem, designed for smart cards; the commit, challenge and response that the stepped transform walks through come from its identification protocol.
- **Schnorr proof construction.** F. Hao (editor). Schnorr Non-interactive Zero-Knowledge Proof. RFC 8235, 2017. [doi:10.17487/RFC8235](https://doi.org/10.17487/RFC8235). The published Schnorr non-interactive proof specification; an Informational RFC.
- **Weak and strong Fiat-Shamir.** D. Bernhard, O. Pereira, B. Warinschi. How Not to Prove Yourself: Pitfalls of the Fiat-Shamir Heuristic and Applications to Helios. Advances in Cryptology – ASIACRYPT 2012, Springer, 2012, pp. 626-643. [doi:10.1007/978-3-642-34961-4_38](https://doi.org/10.1007/978-3-642-34961-4_38). Names the weak Fiat-Shamir transformation, which hashes only the commitment and leaves the statement out, shows that its proofs can fail to be sound when the statement is chosen adaptively, and traces the consequences for the Helios voting system; the omission ladder's drop-pk rung shows the same unbound statement.
- **Weak Fiat-Shamir attacks on deployed proof systems.** Q. Dao, J. Miller, O. Wright, P. Grubbs. Weak Fiat-Shamir Attacks on Modern Proof Systems. 2023 IEEE Symposium on Security and Privacy (SP), IEEE, 2023, pp. 199-216. [doi:10.1109/sp46215.2023.10179408](https://doi.org/10.1109/sp46215.2023.10179408). Surveys open-source implementations of modern proof systems, finds 30 weak Fiat-Shamir implementations affecting 12 proof systems and gives knowledge-soundness attacks on four of them, among them Bulletproofs and Plonk, two of the systems in the Frozen Heart panel; the earlier weak Fiat-Shamir breaks of Schnorr's discrete-log proof that it builds on match the omission ladder's drop-pk rung, not the Challenge's drop-R forgery.
- **ristretto255 component.** H. de Valence, J. Grigg, M. Hamburg, I. Lovecruft, G. Tankersley, F. Valsorda. The ristretto255 and decaf448 Groups. RFC 9496, RFC Editor, 2023. [doi:10.17487/RFC9496](https://doi.org/10.17487/RFC9496). The prime-order group encoding specification for the curve-group component.
- **SHA-2 component.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). The defining SHA-256 and SHA-512 function specification for the hash component.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Bulletproofs](https://systemslibrarian.github.io/crypto-lab-bulletproofs/)
- [SNARK Arena](https://systemslibrarian.github.io/crypto-lab-snark-arena/)
- [ZK Proof Lab](https://systemslibrarian.github.io/crypto-lab-zk-proof-lab/)
- [Point Arithmetic](https://systemslibrarian.github.io/crypto-lab-ec-point-arithmetic/)
- [STARK Tower](https://systemslibrarian.github.io/crypto-lab-stark-tower/)
- [ZK Arena](https://systemslibrarian.github.io/crypto-lab-zk-arena/)

<!-- END GENERATED RELATED DEMOS -->
