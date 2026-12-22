import secrets


def forge(oracle) -> dict:
    info = oracle.info()
    L = int(info["L"])  # the group order: every number is taken modulo L
    pk = info["pk"]     # Alice's public key, 32 bytes
    print("Alice's public key pk:", pk.hex())
    print("message m:", info["message"])

    # Four verifiers wait for a proof. Each one leaves one field out of the
    # challenge hash c = H(G, pk, R, m). Choose the verifier you attack.
    omit = "G"  # one of "G", "pk", "R", "m"

    # An honest prover picks a secret k, sends R = [k]G, gets c, and answers
    # s = k + c*x mod L, where x is Alice's secret key. You do not know x.
    k = secrets.randbelow(L)
    R = oracle.mul_g(str(k))
    c = int(oracle.challenge(omit, R))  # the c that this verifier computes for this R
    print("c for this R:", c)

    # TODO: find an R and an s with [s]G = R + [c]pk, where c is the challenge
    # that your chosen verifier computes for your R. This guess s = k fails.
    s = k
    # Return a dict: the field, R as 32 bytes, and s as decimal text.
    return {"omit": omit, "R": R, "s": str(s)}
