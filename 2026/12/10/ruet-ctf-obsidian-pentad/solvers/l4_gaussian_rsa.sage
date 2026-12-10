import json
import sys

# Uses the maintained copy of jvdsn/crypto-attacks locally.
sys.path.insert(0, "/path/to/crypto-attacks")
from shared.partial_integer import PartialInteger
from shared.small_roots import herrmann_may_multivariate

data = json.load(open("l4_data.json"))
N = int(data["N"], 16)
masked = int(data["p_masked"], 16)

part = PartialInteger()
part.add_known(masked & ((1 << 40) - 1), 40)
part.add_unknown(24)
part.add_known((masked >> 64) & ((1 << 84) - 1), 84)
part.add_unknown(24)
part.add_known(masked >> 172, 84)

x0, x1 = Zmod(N)["x0", "x1"].gens()
polynomial = part.sub((x0, x1))
bounds = part.get_unknown_bounds()

for roots in herrmann_may_multivariate.modular_multivariate(
    polynomial, N, m=3, t=1, bounds=bounds
):
    p = int(part.sub(roots))
    if 1 < p < N and N % p == 0:
        q = N // p
        print("p =", hex(p))
        print("q =", hex(q))
        break

# Gaussian integer arithmetic mod N: (a+bi)(c+di) = (ac-bd) + (ad+bc)i.
def gaussian_mul(x, y):
    return ((x[0]*y[0] - x[1]*y[1]) % N,
            (x[0]*y[1] + x[1]*y[0]) % N)

def gaussian_pow(x, exponent):
    out = (1, 0)
    while exponent:
        if exponent & 1:
            out = gaussian_mul(out, x)
        x = gaussian_mul(x, x)
        exponent //= 2
    return out

import math
e = int(data["e"])
lam = (p*p - 1) * (q*q - 1) // math.gcd(p*p - 1, q*q - 1)
d = pow(e, -1, lam)

ciphertext = (int(data["ciphertext"]["re"], 16),
              int(data["ciphertext"]["im"], 16))
message = gaussian_pow(ciphertext, d)
assert gaussian_pow(message, e) == ciphertext

print("m_re =", hex(message[0]))
print("m_im =", hex(message[1]))
print("submission =", f"{message[0]:0128x}{message[1]:0128x}")
