import json

p = 0xf833340da0b262acd6d8602fbdc97673
F = GF(p)
round_constants = [F(x) for x in [
    0xbada6384cdacafcfb26b6321a8e13c9c,
    0xf187ceb5c11054ed2f5f8507ca13e810,
    0x8e3498dd73363515f29fcbb8ac1b74d0,
    0x28473994cbfc731b332731620ebd1d33,
    0x686373d2aa44f3e5f71e321268f3573b,
    0x4b96ae377c28f2782ad8730a94b69956,
    0xcd34a3697bcfae93b35f391d7d5d3a06,
]]

# pairs are rows [plain_left, plain_right, cipher_left, cipher_right]
pairs = json.load(open("l3_pairs.json"))
first = pairs[0]
P = (F(first[0]), F(first[1]))
C = (F(first[2]), F(first[3]))

R.<K> = PolynomialRing(F)

def encrypt_round(a, b, key, rc):
    v = a + (b + key + rc)^3
    return b + v, b + 2*v

def encrypt_with_key(a, b, key):
    for rc in round_constants:
        a, b = encrypt_round(a, b, key, rc)
    return a, b

# Build the two output polynomials in the unknown key K.
a, b = R(P[0]), R(P[1])
for rc in round_constants:
    a, b = encrypt_round(a, b, K, rc)

f_left = a - C[0]
f_right = b - C[1]
common = f_left.gcd(f_right)
assert common.degree() >= 1

for root, _ in common.roots():
    good = True
    for plain_left, plain_right, cipher_left, cipher_right in pairs[1:]:
        out = encrypt_with_key(F(plain_left), F(plain_right), root)
        if out != (F(cipher_left), F(cipher_right)):
            good = False
            break
    if good:
        print("recovered Layer 3 key:", hex(int(root)))
        break
