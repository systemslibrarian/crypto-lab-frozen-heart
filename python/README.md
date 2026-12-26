# Frozen Heart Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-frozen-heart/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

Run only your own or trusted Python files. The native runner executes the selected file with your
local account’s permissions, including access to files and the network available to that account.

## Start here

1. Open `starters/forge_alice.py` and read it. It already reads the game's facts and asks one
   verifier for its challenge.
2. Run it. It makes a proof the way an honest prover would, but without Alice's secret key, so it
   wins no games yet.

   ```sh
   python3 run_game.py starters/forge_alice.py
   ```

3. Change the program until it wins.

On Windows, type `py` instead of `python3`.

## The game

Alice proves that she knows the secret key x behind her public key pk = [x]G. A proof is a pair
(R, s): R is the commitment, a point, and s is the response, a number. The verifier computes the
challenge c by hashing the transcript, and it accepts when [s]G = R + [c]pk.

The fully bound verifier hashes four fields: the generator G, Alice's public key pk, the commitment R
and the message m, with a fixed domain tag first. It is the strong rung of the page's omission ladder.
Four more verifiers each leave one of these fields out of the hash. These are the four lower rungs of
the ladder. You choose which one you attack.

Every game makes a new key for Alice and drops her secret at once, and a new message
`login as alice - session ` followed by 8 hex digits. You win a game when:

1. the verifier you chose accepts your proof for Alice's key and this game's message, and
2. the fully bound verifier refuses the same proof.

## What your program receives

Your program is `def forge(oracle) -> dict:`. All oracle methods are free. Together they may be
called at most 64 times per game. A number always travels as decimal text, such as `"12"`, because
the numbers are too large for the page to send as plain integers. A point is always 32 bytes.

| Call | Returns |
| --- | --- |
| `oracle.info()` | a dict with `"pk"` (32 bytes), `"message"` (text), `"G"` (32 bytes), `"L"` (the group order, as decimal text) and `"fields"` (`["G", "pk", "R", "m"]`) |
| `oracle.challenge(omit, R)` | the challenge c, as decimal text, that the verifier which leaves `omit` out computes for the commitment R, Alice's key and this game's message |
| `oracle.mul_g(k)` | [k]G, 32 bytes |
| `oracle.mul(k, P)` | [k]P, 32 bytes |
| `oracle.add(P, Q)` | P + Q, 32 bytes |
| `oracle.sub(P, Q)` | P - Q, 32 bytes |

`omit` is one of the texts `"G"`, `"pk"`, `"R"` or `"m"`. Every number k must be from 0 to L - 1:
write `str(value % L)`. Every point must be 32 bytes that encode a group element: use bytes that an
oracle method returned, or pk or G.

## What your program returns

A dict with exactly three keys:

```python
return {"omit": "G", "R": R, "s": str(s)}
```

- `"omit"`: the field that your chosen verifier leaves out, `"G"`, `"pk"`, `"R"` or `"m"`;
- `"R"`: the commitment, 32 bytes;
- `"s"`: the response, 1 to 80 of the digits 0 to 9. The verifier refuses an s that is not smaller
  than L.

A wrong type, a wrong argument or a 65th call stops the game as an error. An error is never a win.
If you return a pair of bytes instead, the message says "tuple[bytes, bytes]"; this game wants the
dict above.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

Your program runs in a separate Python process. The runner keeps the game state and exposes the
oracle methods through the classroom interface. The file you select still runs with your local
account’s permissions, including its access to files and the network. Run only your own or
trusted Python files.

Your program may use 4 seconds for each game. An error, a broken rule or more time than that ends
the whole run. Stopped games are excluded from the win and loss counts.

## What is in the kit

- `starters/forge_alice.py`: the program for you to finish.
- `solutions/forge_alice.py`: one worked answer. Try it yourself first.
- `oracle.py`: Alice's key, the five verifiers and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: the ristretto255 group in plain Python, and small helper functions. You do not need to
  read them.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The verifiers here are small teaching programs for this one game. A forged proof fools a verifier
into believing that you hold Alice's key. It does not reveal her secret key.
