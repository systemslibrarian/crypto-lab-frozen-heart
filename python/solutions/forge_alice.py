import secrets

OMIT = "R"  # attack the verifier that leaves the commitment R out of the hash


def forge(oracle) -> dict:
    info = oracle.info()
    L = int(info["L"])  # the group order
    pk = info["pk"]

    # 1. Choose the response s first. Any number from 0 to L - 1 will do.
    s = secrets.randbelow(L)

    # 2. This verifier hashes G, pk and m, but not R. So its challenge c is the
    #    same for every R, and you can ask for it before you have an R.
    #    G stands in for R here; any point gives the same c.
    c = oracle.challenge(OMIT, info["G"])

    # 3. The verifier checks [s]G = R + [c]pk. Solve it for R: R = [s]G - [c]pk.
    R = oracle.sub(oracle.mul_g(str(s)), oracle.mul(c, pk))

    # No secret key was used. The fully bound verifier also hashes R, so it
    # computes a different c, and it refuses this proof.
    return {"omit": OMIT, "R": R, "s": str(s)}
