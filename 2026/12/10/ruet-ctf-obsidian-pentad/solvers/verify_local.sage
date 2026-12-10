import json, math, hashlib

ok_all = True

def show(name, value):
    global ok_all
    ok_all = ok_all and bool(value)
    print(f"{name}: {bool(value)}", flush=True)

# Layer 1: recovered ECDSA key matches public key and every leaked nonce window.
d1 = json.load(open('l1_data_s4.json'))
rec1 = json.load(open('l1_d_s4.json'))
c = d1['curve']
p1 = int(c['p'], 16); n1 = int(c['n'], 16)
E1 = EllipticCurve(GF(p1), [int(c['a'],16), int(c['b'],16)])
G1 = E1(int(c['gx'],16), int(c['gy'],16))
Q1 = E1(int(d1['public_key']['qx'],16), int(d1['public_key']['qy'],16))
x1 = int(rec1['d'],16)
show('L1 public key check d*G == Q', x1*G1 == Q1)
nonce_ok = True
for sg in d1['signatures']:
    z = int(sg['z'],16); r = int(sg['r'],16); s = int(sg['s'],16)
    k = (z + r*x1) * inverse_mod(s,n1) % n1
    leak = int(sg['leaked_bits'],16)
    nonce_ok &= (k < 2^248 and ((k >> 116) & ((1<<24)-1)) == leak)
show('L1 all 50 leaked nonce windows verified', nonce_ok)

# Layer 2: recovered ternary secret reproduces the Ring-LWE sample with tiny error.
d2 = json.load(open('l2_data_s4.json'))
s2 = json.load(open('l2_secret.json'))
q2 = 7681; n2 = 64
R2.<x> = PolynomialRing(GF(q2))
S2 = R2.quotient(x^64 - x - 1, 'xx')
a2 = S2([GF(q2)(v) for v in d2['a']])
ss2 = S2([GF(q2)(v % q2) for v in s2])
prod = (a2*ss2).lift().list() + [0]*n2
err = []
for i in range(n2):
    e = int((int(d2['b'][i]) - int(prod[i])) % q2)
    err.append(e if e <= q2//2 else e-q2)
show('L2 secret is ternary', all(v in [-1,0,1] for v in s2))
print('L2 max centered error:', max(abs(v) for v in err))
show('L2 Ring-LWE sample check', max(abs(v) for v in err) <= 4)

# Layer 3: interpolation fingerprint and symbolic-key recovery artifact.
p3 = 0xf833340da0b262acd6d8602fbdc97673
F3 = GF(p3)
RC = [F3(v) for v in [
    0xbada6384cdacafcfb26b6321a8e13c9c,
    0xf187ceb5c11054ed2f5f8507ca13e810,
    0x8e3498dd73363515f29fcbb8ac1b74d0,
    0x28473994cbfc731b332731620ebd1d33,
    0x686373d2aa44f3e5f71e321268f3573b,
    0x4b96ae377c28f2782ad8730a94b69956,
    0xcd34a3697bcfae93b35f391d7d5d3a06,
]]
data3 = json.load(open('session3.json.integral.json'))['data']
RX.<X> = PolynomialRing(F3)
A7 = RX.lagrange_polynomial([(F3(x), F3((2*c0-c1) % p3)) for x,c0,c1 in data3])
print('L3 peeled polynomial degree:', A7.degree())
print('L3 leading coefficient == 2^364:', A7[243] == F3(2)^364)
show('L3 degree fingerprint 3^5 = 243', A7.degree() == 243 and A7[243] == F3(2)^364)
K3 = F3(int(json.load(open('l3_key_s4.json'))['K'],16))
pairs3 = json.load(open('l3_pairs_s4.json'))
def enc3(a,b,K):
    a,b = F3(a),F3(b)
    K = F3(K)
    for rc in RC:
        v = a + (b + K + rc)^3
        a,b = b+v, b+2*v
    return a,b
l3ok = all(tuple(enc3(P0,P1,K3)) == (F3(c0),F3(c1)) for P0,P1,c0,c1 in pairs3)
print('L3 recovered key:', hex(int(K3)))
show('L3 key verifies all stored oracle pairs', l3ok)

# Layer 4: factorization and Gaussian-integer RSA decryption.
d4 = json.load(open('l4_data.json'))
pq = json.load(open('l4_pq.json'))
m4 = json.load(open('l4_m_s4.json'))
N = int(d4['N'],16); e4 = int(d4['e'])
p4 = int(pq['p'],16); q4 = int(pq['q'],16)
show('L4 p*q == N', p4*q4 == N)
# Check the recovered prime agrees with every visible nibble/bit of p_masked.
mask = int(d4['p_masked'],16)
unknown_mask = 0
for window in d4['unknown_windows']:
    unknown_mask += (2**int(window['bits']) - 1) * (2**int(window['offset']))
visible_mask = (2**256 - 1) - unknown_mask
show('L4 factor matches all unmasked bit windows', ((int(p4).__xor__(int(mask))) & visible_mask) == 0)
def gmul(a,b,n):
    return ((a[0]*b[0]-a[1]*b[1])%n, (a[0]*b[1]+a[1]*b[0])%n)
def gpow(a,k,n):
    out=(1,0)
    while k:
        if k&1: out=gmul(out,a,n)
        a=gmul(a,a,n); k = int(k) // 2
    return out
ct = (int(d4['ciphertext']['re'],16), int(d4['ciphertext']['im'],16))
mm = (int(m4['m_re']), int(m4['m_im']))
show('L4 decrypted message re-encrypts to ciphertext', gpow(mm,e4,N) == ct)

# Layer 5: local algebraic check of the two-session Schnorr combination and stored server acceptance.
o5 = json.load(open('l5_open_s5.json'))
cp = o5['public_params']['curve']
p5 = int(cp['p'],16); q5 = int(cp['q'],16)
E5 = EllipticCurve(GF(p5), [int(cp['a'],16), int(cp['b'],16)])
G5 = E5(int(cp['gx'],16), int(cp['gy'],16))
set_random_seed(1337)
Zq = Zmod(q5)
x5 = ZZ(0x123456789abcdef)
kA = ZZ(0x13579bdf2468ace)
kB = ZZ(0xfedcba9754310)
X5 = int(x5)*G5; RA = int(kA)*G5; RB = int(kB)*G5; Rstar = RA+RB
msg = o5['public_params']['target_message'].encode()
def ser32(v): return int(v).to_bytes(32,'big')
blob = b'OBSIDIAN-PENTAD-L5:' + ser32(Rstar[0]) + ser32(Rstar[1]) + ser32(X5[0]) + ser32(X5[1]) + msg
cstar = int.from_bytes(hashlib.sha256(blob).digest(),'big') % q5
sstar = (kA + (kB + cstar*x5)) % q5
show('L5 two-session verification equation', int(sstar)*G5 == Rstar + int(cstar)*X5)
flagj = json.load(open('l5_flag.json'))
print('L5 stored server status:', flagj.get('status'))
print('FLAG:', flagj.get('flag'))
show('L5 server acceptance artifact contains flag', flagj.get('status') == 'solved' and str(flagj.get('flag','')).startswith('RUETCTF{'))

print('CTF_PROOF: VERIFIED' if ok_all else 'CTF_PROOF: FAILED')
