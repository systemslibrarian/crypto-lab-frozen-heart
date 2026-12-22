"""The ristretto255 group, written to be read. For this classroom game only.

The page does its group arithmetic with the @noble/curves library. This file does the same in
plain Python, following RFC 9496 (sections 4.2 to 4.3.2) for decoding and encoding, and the
addition and doubling formulas of RFC 8032 (section 5.1.4). It is slow, it does not protect
secrets, and it is not a library for real use. The kit's tests compare it with the published
vectors of RFC 9496 (Appendix A.1 and A.2).

A point is kept as (X, Y, Z, T): extended coordinates on the Edwards curve behind ristretto255.
Two such tuples can stand for the same group element, so compare encodings, never tuples.
"""

P = 2**255 - 19  # coordinates are numbers modulo P
L = 2**252 + 27742317777372353535851937790883648493  # the group order, called L on the page and in the game

# The constants of RFC 9496, section 4.1.
D = 37095705934669439343138083508754565189542113879843219016388785533085940283555
SQRT_M1 = 19681161376707505956807079304988542015446066515923890162744021073123829784752
INVSQRT_A_MINUS_D = 54469307008909316920995813868745141605393597292927456921205312896311721017578

ZERO = (0, 1, 1, 0)  # the identity element: adding it changes nothing


def _is_negative(value):
    return value % P & 1 == 1


def _abs(value):
    value %= P
    return P - value if value & 1 else value


def sqrt_ratio_m1(u, v):
    """RFC 9496 section 4.2: (True, sqrt(u/v)) when u/v is a square, else (False, a related root)."""
    u, v = u % P, v % P
    r = u * pow(v, 3, P) * pow(u * pow(v, 7, P), (P - 5) // 8, P) % P
    check = v * r * r % P
    correct = check == u
    flipped = check == -u % P
    flipped_i = check == -u * SQRT_M1 % P
    if flipped or flipped_i:
        r = r * SQRT_M1 % P
    return correct or flipped, _abs(r)


def decode(data):
    """RFC 9496 section 4.3.1: 32 bytes to a point, or None if they encode no group element."""
    if not isinstance(data, bytes) or len(data) != 32:
        return None
    s = int.from_bytes(data, "little")
    if s >= P or _is_negative(s):
        return None
    ss = s * s % P
    u1, u2 = (1 - ss) % P, (1 + ss) % P
    u2_sqr = u2 * u2 % P
    v = (-(D * u1 * u1) - u2_sqr) % P
    was_square, invsqrt = sqrt_ratio_m1(1, v * u2_sqr)
    den_x = invsqrt * u2 % P
    den_y = invsqrt * den_x * v % P
    x = _abs(2 * s * den_x)
    y = u1 * den_y % P
    t = x * y % P
    if not was_square or _is_negative(t) or y == 0:
        return None
    return (x, y, 1, t)


def encode(point):
    """RFC 9496 section 4.3.2: the one 32-byte encoding of a group element."""
    x0, y0, z0, t0 = point
    u1 = (z0 + y0) * (z0 - y0) % P
    u2 = x0 * y0 % P
    _, invsqrt = sqrt_ratio_m1(1, u1 * u2 * u2)
    den1, den2 = invsqrt * u1 % P, invsqrt * u2 % P
    z_inv = den1 * den2 * t0 % P
    if _is_negative(t0 * z_inv):
        x, y, den_inv = y0 * SQRT_M1 % P, x0 * SQRT_M1 % P, den1 * INVSQRT_A_MINUS_D % P
    else:
        x, y, den_inv = x0, y0, den2
    if _is_negative(x * z_inv):
        y = -y % P
    return _abs(den_inv * (z0 - y)).to_bytes(32, "little")


def add(one, two):
    """Add two points (RFC 8032, section 5.1.4)."""
    x1, y1, z1, t1 = one
    x2, y2, z2, t2 = two
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = t1 * 2 * D * t2 % P
    d = z1 * 2 * z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def negate(point):
    x, y, z, t = point
    return (-x % P, y, z, -t % P)


def subtract(one, two):
    return add(one, negate(two))


def double(point):
    x1, y1, z1, _ = point
    a, b, c = x1 * x1 % P, y1 * y1 % P, 2 * z1 * z1 % P
    h = a + b
    e = h - (x1 + y1) ** 2
    g = a - b
    f = c + g
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def multiply(number, point):
    """number times point, by doubling and adding from the highest bit."""
    total = ZERO
    for bit in bin(number % L)[2:]:
        total = double(total)
        if bit == "1":
            total = add(total, point)
    return total


# The generator B of RFC 9496: the encoding of [1]B in Appendix A.1.
BASE = decode(bytes.fromhex("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"))
