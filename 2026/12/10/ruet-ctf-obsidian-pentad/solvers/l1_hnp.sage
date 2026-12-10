import json

data = json.load(open("l1_data.json"))
curve = data["curve"]
p = int(curve["p"], 16)
n = int(curve["n"], 16)
sigs = data["signatures"]

E = EllipticCurve(GF(p), [int(curve["a"],16), int(curve["b"],16)])
G = E(int(curve["gx"],16), int(curve["gy"],16))
Q = E(int(data["public_key"]["qx"],16), int(data["public_key"]["qy"],16))

def hnp_lattice(m=50, center=True):
    W, V = [], []
    for sg in sigs[:m]:
        z = int(sg["z"], 16)
        r = int(sg["r"], 16)
        s = int(sg["s"], 16)
        known = int(sg["leaked_bits"], 16) << 116

        sinv = inverse_mod(s, n)
        W.append(r * sinv % n)
        v = (z * sinv - known) % n
        if center:
            v = (v - 2^247) % n
        V.append(v)

    bound = 2^247 if center else 2^248
    M = Matrix(QQ, m + 2, m + 2)
    for i in range(m):
        M[i, i] = n
        M[m, i] = W[i]
        M[m + 1, i] = V[i]
    M[m, m] = QQ(bound) / n
    M[m + 1, m + 1] = bound
    return M.LLL(delta=0.999), bound

L, bound = hnp_lattice()
secret = None
for row in L.rows():
    if row[-1] == 0:
        continue
    x = QQ(row[-2]) * n / bound
    if x not in ZZ:
        continue
    for candidate in (ZZ(x) % n, (-ZZ(x)) % n):
        if candidate * G == Q:
            secret = candidate
            break
    if secret is not None:
        break

assert secret is not None
print("recovered ECDSA key:", hex(int(secret)))

for sg in sigs:
    z = int(sg["z"], 16)
    r = int(sg["r"], 16)
    s = int(sg["s"], 16)
    k = (z + r * secret) * inverse_mod(s, n) % n
    leaked = int(sg["leaked_bits"], 16)
    assert k < 2^248
    assert ((k >> 116) & ((1 << 24) - 1)) == leaked
print("all 50 signatures verified")
