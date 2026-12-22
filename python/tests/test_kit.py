"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import ristretto255 as group  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "frozen-heart.json").read_text(encoding="utf-8"))
POLICIES = {"strong": None, "G": "G", "pk": "pk", "R": "R", "m": "m"}
SOLUTION = (ROOT / "solutions" / "forge_alice.py").read_text(encoding="utf-8")


def fixture_setting():
    return oracle.Setting(bytes.fromhex(FIXTURE["pk"]), FIXTURE["message"])


def fixture_game():
    return oracle.Game("forge-alice", fixture_setting())


def proof(name, omit):
    values = FIXTURE["proofs"][name]
    return {"omit": omit, "R": bytes.fromhex(values["R"]), "s": values["s"]}


def program(source):
    """Compile a program from text, as run_game does with a file."""
    namespace = {}
    exec(compile(source, "<test>", "exec"), namespace)
    return namespace["forge"]


class RistrettoTests(unittest.TestCase):
    def test_rfc9496_vectors_are_reproduced(self):
        point = group.ZERO
        for index, expected in enumerate(FIXTURE["rfc9496_multiples"]):
            self.assertEqual(group.encode(point).hex(), expected, index)
            self.assertEqual(group.encode(group.multiply(index, group.BASE)).hex(), expected, index)
            self.assertEqual(group.encode(group.decode(bytes.fromhex(expected))).hex(), expected, index)
            point = group.add(point, group.BASE)
        for bad in FIXTURE["rfc9496_invalid"]:
            self.assertIsNone(group.decode(bytes.fromhex(bad)), bad)
        self.assertEqual(group.encode(group.multiply(group.L + 5, group.BASE)).hex(), FIXTURE["rfc9496_multiples"][5])


class FixtureTests(unittest.TestCase):
    def test_libsodium_and_hashlib_values_are_reproduced(self):
        self.assertEqual(str(oracle.L), FIXTURE["L"])
        self.assertEqual(oracle.G.hex(), FIXTURE["G"])
        self.assertEqual(oracle.DOMAIN.decode(), FIXTURE["domain"])
        pk = bytes.fromhex(FIXTURE["pk"])
        self.assertEqual(group.encode(group.multiply(int(FIXTURE["alice_secret"]), group.BASE)), pk)
        for key, name in (("challenges_for_honest_R", "honest_strong"), ("challenges_for_forged_R", "forged_drop_R")):
            R = bytes.fromhex(FIXTURE["proofs"][name]["R"])
            for policy, omit in POLICIES.items():
                self.assertEqual(str(oracle.challenge(pk, R, FIXTURE["message"], omit)), FIXTURE[key][policy], (key, policy))
        for name, verdicts in FIXTURE["verdicts"].items():
            R, s = bytes.fromhex(FIXTURE["proofs"][name]["R"]), int(FIXTURE["proofs"][name]["s"])
            for policy, omit in POLICIES.items():
                self.assertEqual(oracle.verify(pk, R, s, FIXTURE["message"], omit).accepted, verdicts[policy], (name, policy))

    def test_the_helpers_reproduce_the_fixture_points(self):
        game = fixture_game()
        forged, points = FIXTURE["proofs"]["forged_drop_R"], FIXTURE["points"]
        pk, G = bytes.fromhex(FIXTURE["pk"]), bytes.fromhex(FIXTURE["G"])
        self.assertEqual(game.mul_g(forged["s"]).hex(), points["s_forged_times_G"])
        self.assertEqual(game.mul(FIXTURE["challenges_for_forged_R"]["R"], pk).hex(), points["c_no_R_times_pk"])
        self.assertEqual(game.add(pk, G).hex(), points["pk_plus_G"])
        self.assertEqual(game.sub(bytes.fromhex(points["s_forged_times_G"]), bytes.fromhex(points["c_no_R_times_pk"])).hex(), forged["R"])
        self.assertEqual(game.challenge("R", bytes.fromhex(forged["R"])), FIXTURE["challenges_for_forged_R"]["R"])
        self.assertEqual([game.mul_g(str(k)).hex() for k in range(4)], FIXTURE["rfc9496_multiples"][:4])


class GameTests(unittest.TestCase):
    def test_the_fixture_forgery_wins_only_at_the_drop_R_rung(self):
        self.assertEqual(fixture_game().finish(proof("forged_drop_R", "R")).title, "Forged proof accepted")
        for omit in ("G", "pk", "m"):
            self.assertFalse(fixture_game().finish(proof("forged_drop_R", omit)).won, omit)
        control = fixture_game().finish(proof("control_drop_pk", "pk"))
        self.assertEqual((control.won, control.title), (False, "The verifier refused this proof"))
        for omit in oracle.FIELD_NAMES:
            self.assertFalse(fixture_game().finish(proof("honest_strong", omit)).won, omit)

    def test_each_win_condition_matters_on_its_own(self):
        setting = fixture_setting()
        forged = oracle.parse_answer(proof("forged_drop_R", "R"))

        def conditions(answer, bound_omit=None):
            result = oracle.evaluate(answer, setting, bound_omit)
            return result.rung_accepts, result.bound_rejects, result.won

        self.assertEqual(conditions(forged), (True, True, True))
        self.assertEqual(conditions(forged._replace(omit="G")), (False, True, False))
        self.assertEqual(conditions(forged, bound_omit="R"), (True, False, False))
        # The response must be smaller than L. Solved for s = 0, the proof R = -[c]pk wins; the same R
        # with s = L, which is 0 modulo L, is refused by the range check and does not win.
        c = oracle.challenge(setting.pk, oracle.G, setting.message, "R")
        minus_c_pk = group.encode(group.multiply(oracle.L - c, group.decode(setting.pk)))
        zero = oracle.Answer("R", minus_c_pk, 0)
        self.assertEqual(conditions(zero), (True, True, True))
        self.assertEqual(conditions(zero._replace(s=oracle.L)), (False, True, False))
        self.assertEqual(oracle.evaluate(zero._replace(s=oracle.L), setting).rung.reason, "response s is out of range [0, L)")
        identity = oracle.Setting(bytes(32), FIXTURE["message"])
        k = 12345
        both = oracle.evaluate(oracle.Answer("R", group.encode(group.multiply(k, group.BASE)), k), identity)
        self.assertEqual((both.rung_accepts, both.bound_rejects, both.won), (True, False, False))

    def test_every_explanation_is_the_page_text(self):
        setting = fixture_setting()
        forged = oracle.parse_answer(proof("forged_drop_R", "R"))

        def text(answer, bound_omit=None):
            return ": ".join(oracle.explain(oracle.evaluate(answer, setting, bound_omit), answer))

        self.assertEqual(text(forged), "Forged proof accepted: The verifier that leaves R out of the hash accepted your proof for Alice's key. The fully bound verifier, which hashes G, pk, R and m, refused the same proof.")
        self.assertEqual(text(forged._replace(s=forged.s + oracle.L)), "The verifier refused this proof: It checks the response before any algebra: response s is out of range [0, L). Send str(s % L).")
        self.assertIn("leaves R out of the hash, so its c is the same for every R. But for your R and s", text(forged._replace(s=forged.s + 1)))
        self.assertEqual(text(forged._replace(omit="pk")), "The verifier refused this proof: This verifier leaves pk out but still hashes R, so its c changes with every R you try. For your R and s, [s]G is not R + [c]pk.")
        self.assertEqual(text(forged, bound_omit="R"), "Both verifiers accepted this proof: A forgery must fool only the verifier with the missing field. The fully bound verifier, which hashes G, pk, R and m, has to refuse it.")

    def test_info_gives_public_values_only_and_every_game_is_new(self):
        facts = fixture_game().info()
        self.assertEqual(set(facts), {"pk", "message", "G", "L", "fields"})
        self.assertEqual((facts["pk"].hex(), facts["message"], facts["G"].hex(), facts["L"]), (FIXTURE["pk"], FIXTURE["message"], FIXTURE["G"], FIXTURE["L"]))
        self.assertEqual(facts["fields"], ["G", "pk", "R", "m"])
        self.assertNotIn(FIXTURE["alice_secret"], repr(facts))
        first, second = oracle.create_game("forge-alice").info(), oracle.create_game("forge-alice").info()
        self.assertNotEqual(first["pk"], second["pk"])
        self.assertNotEqual(first["message"], second["message"])
        self.assertRegex(first["message"], r"^login as alice - session [0-9a-f]{8}$")
        self.assertIsNotNone(group.decode(first["pk"]))
        self.assertNotEqual(first["pk"], bytes(32))

    def test_wrong_answers_and_wrong_arguments_stop_the_game(self):
        R, s = bytes.fromhex(FIXTURE["proofs"]["forged_drop_R"]["R"]), FIXTURE["proofs"]["forged_drop_R"]["s"]
        self.assertEqual(oracle.parse_answer({"omit": "R", "R": R, "s": "00" + s}).s, int(s))
        self.assertEqual(oracle.parse_answer({"omit": "R", "R": R, "s": FIXTURE["L"]}).s, oracle.L)
        rows = [
            (None, "exactly the keys"), (7, "exactly the keys"), ((R, s), "exactly the keys"), ({"omit": "R", "R": R}, "exactly the keys"),
            ({"omit": "R", "R": R, "s": s, "pk": R}, "exactly the keys"), ({"omit": "r", "R": R, "s": s}, 'omit must be one of the texts "G", "pk", "R" or "m"'),
            ({"omit": None, "R": R, "s": s}, "omit must be one of"), ({"omit": " R", "R": R, "s": s}, "omit must be one of"),
            ({"omit": "R ", "R": R, "s": s}, "omit must be one of"), ({"omit": "PK", "R": R, "s": s}, "omit must be one of"),
            ({"omit": "R", "R": R[:31], "s": s}, "R must be exactly 32 bytes"), ({"omit": "R", "R": R + b"\x00", "s": s}, "R must be exactly 32 bytes"),
            ({"omit": "R", "R": list(R), "s": s}, "R must be exactly 32 bytes"), ({"omit": "R", "R": R.hex(), "s": s}, "R must be exactly 32 bytes"),
            ({"omit": "R", "R": bytes.fromhex(FIXTURE["rfc9496_invalid"][0]), "s": s}, "R is not the encoding of a group element"),
            ({"omit": "R", "R": R, "s": 12}, "s must be a number written as decimal text"),
        ]
        for text in ("", "-5", "+5", " 5", "5 ", "5\n", "1e3", "0x10", "1_000", "\u0663", "9" * 81):
            rows.append(({"omit": "R", "R": R, "s": text}, "s must be 1 to 80 of the digits 0 to 9"))
        for answer, says in rows:
            with self.assertRaises(ValueError) as caught:
                fixture_game().finish(answer)
            self.assertIn(says, str(caught.exception), answer)

        calls = [
            (lambda g: g.info("please"), "oracle.info() with nothing between the parentheses"),
            (lambda g: g.challenge(R), "oracle.challenge takes two arguments"),
            (lambda g: g.challenge("R", R, R), "oracle.challenge takes two arguments"),
            (lambda g: g.challenge("none", R), "oracle.challenge: the field must be one of the texts"),
            (lambda g: g.challenge("R", R[1:]), "oracle.challenge: R must be exactly 32 bytes"),
            (lambda g: g.mul_g(["5"]), "oracle.mul_g takes one argument"),
            (lambda g: g.mul_g("5", "6"), "oracle.mul_g takes one argument"),
            (lambda g: g.mul_g(5), "oracle.mul_g: k must be a number written as decimal text"),
            (lambda g: g.mul_g(FIXTURE["L"]), "oracle.mul_g: k is not smaller than L. Reduce it first: str(value % L)."),
            (lambda g: g.mul_g("-1"), "oracle.mul_g: k must be 1 to 80 of the digits"),
            (lambda g: g.mul("5"), "oracle.mul takes two arguments"),
            (lambda g: g.mul(R, "5"), "oracle.mul: k must be a number written as decimal text"),
            (lambda g: g.mul("5", "5"), "oracle.mul: P must be exactly 32 bytes"),
            (lambda g: g.add(R), "oracle.add takes two arguments"),
            (lambda g: g.add(R, bytes(31)), "oracle.add: Q must be exactly 32 bytes"),
            (lambda g: g.sub(b"\xff" * 32, R), "oracle.sub: P is not the encoding of a group element"),
        ]
        for call, says in calls:
            with self.assertRaises(ValueError) as caught:
                call(fixture_game())
            self.assertIn(says, str(caught.exception))
        # The page cannot tell f(a, b) from f([a, b]), so neither does the kit.
        game = fixture_game()
        self.assertEqual(game.add([R, R]), game.add(R, R))
        self.assertEqual(game.info(None), game.info())

    def test_the_result_records_both_verdicts_and_the_chosen_field(self):
        forged = FIXTURE["proofs"]["forged_drop_R"]
        result = fixture_game().finish(proof("forged_drop_R", "R"))
        self.assertTrue(result.won)
        self.assertEqual(result.record, {
            "exercise": "forge-alice", "alice_pk": FIXTURE["pk"], "message": FIXTURE["message"], "omitted_field": "R",
            "R": forged["R"], "s": forged["s"], "rung_challenge": FIXTURE["challenges_for_forged_R"]["R"],
            "rung_verifier_accepts": True, "rung_verifier_reason": None,
            "fully_bound_challenge": FIXTURE["challenges_for_forged_R"]["strong"], "fully_bound_verifier_rejects": True,
        })
        late = fixture_game().finish({"omit": "R", "R": bytes.fromhex(forged["R"]), "s": FIXTURE["L"]})
        self.assertEqual((late.won, late.record["rung_verifier_accepts"], late.record["rung_verifier_reason"]),
                         (False, False, "response s is out of range [0, L)"))

    def test_the_free_call_limit_counts_every_method(self):
        game = fixture_game()
        for call in range(oracle.FREE_LIMIT):
            (game.mul_g if call % 2 else game.info)(*(() if call % 2 == 0 else (str(call),)))
        with self.assertRaises(RuntimeError) as caught:
            game.challenge("R", oracle.G)
        self.assertIn("at most 64 calls", str(caught.exception))


class ProgramTests(unittest.TestCase):
    def test_solution_wins_fresh_games_and_the_starter_and_control_do_not(self):
        start = run_game.load_program(ROOT / "solutions" / "forge_alice.py")
        for _ in range(2):
            self.assertTrue(run_game.play(start(), "forge-alice").won)
        control = SOLUTION.replace('OMIT = "R"', 'OMIT = "pk"')
        self.assertNotEqual(control, SOLUTION)
        lost = run_game.play(program(control), "forge-alice")
        self.assertEqual((lost.won, lost.title), (False, "The verifier refused this proof"))
        self.assertIn("still hashes R", lost.detail)

    def test_a_broken_rule_ends_the_game_even_when_the_program_catches_it(self):
        source = (
            "def forge(oracle) -> dict:\n"
            "    try:\n"
            "        oracle.mul_g(5)\n"
            "    except ValueError:\n"
            "        pass\n"
            "    return {'omit': 'R', 'R': oracle.info()['G'], 's': '0'}\n"
        )
        with self.assertRaises(ValueError):
            run_game.play(program(source), "forge-alice")

    def test_the_command_line_counts_the_wins(self):
        for folder, line in (("solutions", "forge-alice: 1/1 wins"), ("starters", "forge-alice: 0/1 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "forge_alice.py"), "--trials", "1"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
