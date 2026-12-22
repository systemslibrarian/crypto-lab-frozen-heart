"""The Frozen Heart game: forge a Schnorr proof for Alice's key without her secret key.

Alice proves that she knows the secret key x behind her public key pk = [x]G. The proof is a
pair (R, s). The verifier computes the challenge c by hashing the transcript, and accepts when
[s]G = R + [c]pk. The fully bound transcript hashes G, pk, R and m (the message). Four other
verifiers each leave one of these fields out. You choose which one you attack.

Every game makes a new key for Alice and drops her secret at once, and a new message. You win
when the verifier you chose accepts your proof for Alice's key and this game's message, and the
fully bound verifier refuses the same proof.

This file is a separate Python version of the page's game. It uses the Python standard library
and labkit/ristretto255.py.
"""

import hashlib
import re
import secrets
from collections import namedtuple

from labkit import ristretto255 as group

EXERCISES = ("forge-alice",)
FIELD_NAMES = ("G", "pk", "R", "m")
FREE_LIMIT = 64
MAX_DIGITS = 80
ANSWER_KEYS = ("omit", "R", "s")
MESSAGE_PREFIX = "login as alice - session "
DOMAIN = b"crypto-lab-frozen-heart/schnorr-ristretto255/v1"
L = group.L  # the group order, as on the page
G = group.encode(group.BASE)

Setting = namedtuple("Setting", "pk message")
Answer = namedtuple("Answer", "omit R s")
Check = namedtuple("Check", "accepted c reason")
Evaluation = namedtuple("Evaluation", "rung_accepts bound_rejects won rung bound")
Result = namedtuple("Result", "won title detail record")

_DIGITS = re.compile(r"[0-9]+")
_TAGS = (("G", 1), ("pk", 2), ("R", 3), ("m", 4))


def _frame(tag, body):
    """One field of the transcript: a one-byte tag, a four-byte big-endian length, the bytes."""
    return bytes([tag]) + len(body).to_bytes(4, "big") + body


def challenge(pk, R, message, omit=None):
    """c = H(domain, G, pk, R, m) without the field `omit`: SHA-512, read little-endian, modulo L.

    pk and R are 32-byte encodings, message is text. omit=None is the fully bound transcript.
    """
    values = {"G": G, "pk": pk, "R": R, "m": message.encode("utf-8")}
    parts = [_frame(0, DOMAIN)]
    parts += [_frame(tag, values[name]) for name, tag in _TAGS if name != omit]
    return int.from_bytes(hashlib.sha512(b"".join(parts)).digest(), "little") % L


def verify(pk, R, s, message, omit=None):
    """The verifier: refuse s outside [0, L) before any algebra, then check [s]G = R + [c]pk."""
    if not 0 <= s < L:
        return Check(False, 0, "response s is out of range [0, L)")
    c = challenge(pk, R, message, omit)
    left = group.multiply(s, group.BASE)
    right = group.add(group.decode(R), group.multiply(c, group.decode(pk)))
    return Check(group.encode(left) == group.encode(right), c, None)


def new_setting():
    """A new key for Alice, whose secret is dropped here, and a new message."""
    secret = 1 + secrets.randbelow(L - 1)
    pk = group.encode(group.multiply(secret, group.BASE))
    return Setting(pk, MESSAGE_PREFIX + secrets.token_hex(4))


def evaluate(answer, setting, bound_omit=None):
    """Judge one answer twice: at the chosen rung, and with every field bound."""
    rung = verify(setting.pk, answer.R, answer.s, setting.message, answer.omit)
    bound = verify(setting.pk, answer.R, answer.s, setting.message, bound_omit)
    rung_accepts, bound_rejects = rung.accepted, not bound.accepted
    return Evaluation(rung_accepts, bound_rejects, rung_accepts and bound_rejects, rung, bound)


def explain(result, answer):
    """Name the first thing that went wrong, in the same words as the page."""
    if result.won:
        return ("Forged proof accepted",
                f"The verifier that leaves {answer.omit} out of the hash accepted your proof for Alice's key. "
                "The fully bound verifier, which hashes G, pk, R and m, refused the same proof.")
    if result.rung.reason:
        return ("The verifier refused this proof",
                f"It checks the response before any algebra: {result.rung.reason}. Send str(s % L).")
    if not result.rung_accepts:
        if answer.omit == "R":
            return ("The verifier refused this proof",
                    "This verifier leaves R out of the hash, so its c is the same for every R. "
                    "But for your R and s, [s]G is not R + [c]pk.")
        return ("The verifier refused this proof",
                f"This verifier leaves {answer.omit} out but still hashes R, so its c changes with every R you try. "
                "For your R and s, [s]G is not R + [c]pk.")
    return ("Both verifiers accepted this proof",
            "A forgery must fool only the verifier with the missing field. "
            "The fully bound verifier, which hashes G, pk, R and m, has to refuse it.")


# ---- Reading what the program sends. Every broken rule is an error, never a loss. ----

def read_number(raw, where):
    if not isinstance(raw, str):
        raise ValueError(f'{where} must be a number written as decimal text, such as "12". Write str(value % L).')
    if len(raw) == 0 or len(raw) > MAX_DIGITS or not _DIGITS.fullmatch(raw):
        raise ValueError(f"{where} must be 1 to {MAX_DIGITS} of the digits 0 to 9 and nothing else. Write str(value % L).")
    return int(raw)


def read_scalar(raw, where):
    value = read_number(raw, where)
    if value >= L:
        raise ValueError(f"{where} is not smaller than L. Reduce it first: str(value % L).")
    return value


def read_point(raw, where):
    if not isinstance(raw, bytes) or len(raw) != 32:
        raise ValueError(f"{where} must be exactly 32 bytes: a point that an oracle method returned, or pk or G from oracle.info().")
    if group.decode(raw) is None:
        raise ValueError(f"{where} is not the encoding of a group element. Use the bytes that an oracle method returns.")
    return raw


def read_field(raw, where):
    if isinstance(raw, str) and raw in FIELD_NAMES:
        return raw
    raise ValueError(f'{where} must be one of the texts "G", "pk", "R" or "m".')


def parse_answer(raw):
    """The dict that forge(oracle) returns, checked in a fixed order."""
    shape = ('forge(oracle) must return a dict with exactly the keys "omit", "R" and "s", '
             'for example return {"omit": "G", "R": R, "s": str(s)}.')
    if not isinstance(raw, dict) or len(raw) != len(ANSWER_KEYS) or set(raw) != set(ANSWER_KEYS):
        raise ValueError(shape)
    omit = read_field(raw["omit"], "omit")
    R = read_point(raw["R"], "R")
    s = read_number(raw["s"], "s")
    return Answer(omit, R, s)


def _argument(args):
    """The page cannot tell f(a, b) from f([a, b]): one argument arrives as itself, several as a list."""
    return args[0] if len(args) == 1 else list(args)


def _two(raw, name, usage):
    if not isinstance(raw, (list, tuple)) or len(raw) != 2:
        raise ValueError(f"oracle.{name} takes two arguments: {usage}")
    return raw[0], raw[1]


_POINTS_USAGE = "two points as 32 bytes each, for example"


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise="forge-alice", setting=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._setting = setting or new_setting()
        self._calls = 0

    def _spend(self):
        self._calls += 1
        if self._calls > FREE_LIMIT:
            raise RuntimeError(f"This game allows at most {FREE_LIMIT} calls to its public helper oracles.")

    def info(self, *args):
        """Alice's public key, this game's message, G, the group order L and the four field names."""
        self._spend()
        raw = _argument(args)
        if not (raw is None or (isinstance(raw, (list, tuple)) and len(raw) == 0)):
            raise ValueError("Call oracle.info() with nothing between the parentheses.")
        return {"pk": self._setting.pk, "message": self._setting.message, "G": G, "L": str(L), "fields": list(FIELD_NAMES)}

    def challenge(self, *args):
        """challenge(omit, R): the c, as decimal text, of the verifier that leaves `omit` out."""
        self._spend()
        field, point = _two(_argument(args), "challenge",
                            'the field that the verifier leaves out ("G", "pk", "R" or "m") and a point R as 32 bytes, '
                            'for example oracle.challenge("m", R).')
        omit = read_field(field, "oracle.challenge: the field")
        R = read_point(point, "oracle.challenge: R")
        return str(challenge(self._setting.pk, R, self._setting.message, omit))

    def mul_g(self, *args):
        """mul_g(k): [k]G as 32 bytes. k is decimal text from 0 to L - 1."""
        self._spend()
        raw = _argument(args)
        if isinstance(raw, (list, tuple)):
            raise ValueError('oracle.mul_g takes one argument: a number k as decimal text, for example oracle.mul_g("5").')
        return group.encode(group.multiply(read_scalar(raw, "oracle.mul_g: k"), group.BASE))

    def mul(self, *args):
        """mul(k, P): [k]P as 32 bytes."""
        self._spend()
        k, point = _two(_argument(args), "mul",
                        "a number k as decimal text and a point P as 32 bytes, for example oracle.mul(str(c), pk).")
        scalar = read_scalar(k, "oracle.mul: k")
        return group.encode(group.multiply(scalar, group.decode(read_point(point, "oracle.mul: P"))))

    def add(self, *args):
        """add(P, Q): P + Q as 32 bytes."""
        self._spend()
        one, two = _two(_argument(args), "add", f"{_POINTS_USAGE} oracle.add(R, pk).")
        one, two = group.decode(read_point(one, "oracle.add: P")), group.decode(read_point(two, "oracle.add: Q"))
        return group.encode(group.add(one, two))

    def sub(self, *args):
        """sub(P, Q): P - Q as 32 bytes."""
        self._spend()
        one, two = _two(_argument(args), "sub", f"{_POINTS_USAGE} oracle.sub(R, pk).")
        one, two = group.decode(read_point(one, "oracle.sub: P")), group.decode(read_point(two, "oracle.sub: Q"))
        return group.encode(group.subtract(one, two))

    def finish(self, raw):
        answer = parse_answer(raw)
        result = evaluate(answer, self._setting)
        title, detail = explain(result, answer)
        record = {
            "exercise": "forge-alice",
            "alice_pk": self._setting.pk.hex(),
            "message": self._setting.message,
            "omitted_field": answer.omit,
            "R": answer.R.hex(),
            "s": str(answer.s),
            "rung_challenge": str(result.rung.c),
            "rung_verifier_accepts": result.rung_accepts,
            "rung_verifier_reason": result.rung.reason,
            "fully_bound_challenge": str(result.bound.c),
            "fully_bound_verifier_rejects": result.bound_rejects,
        }
        return Result(result.won, title, detail, record)


def create_game(exercise):
    return Game(exercise)
