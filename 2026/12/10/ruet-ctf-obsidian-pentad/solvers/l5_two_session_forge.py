import hashlib
import json
import urllib.request

BASE = "https://pentad.ctfruetcsefest2k27.site"
session = json.load(open("session.json"))  # local session file, never publish it

# Curve constants are also returned by /open; they are repeated here so the math is explicit.
p = 0x8da6d0ce74c74a8757b2b6b4e4a773cfe047f9613a62368c3b61858804d7971b
a = 0x5d9b25addb6441b7c0b07bbae7f0e6bac59cd931478444fb5ba340496a7f7ec1
q = 0x8da6d0ce74c74a8757b2b6b4e4a773d0adc40fe9560b731e182936d2f6fc892b


def request(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Authorization": "Bearer " + session["tok"],
        "X-Session-ID": session["sid"],
    }
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.status, json.loads(resp.read().decode())


def point_add(P, Q):
    if P is None:
        return Q
    if Q is None:
        return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    if P == Q:
        slope = (3*x1*x1 + a) * pow(2*y1, -1, p) % p
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (slope*slope - x1 - x2) % p
    y3 = (slope*(x1 - x3) - y1) % p
    return x3, y3


def ser32(x):
    return x.to_bytes(32, "big")


def forge_challenge(R, public_key, message):
    blob = (
        b"OBSIDIAN-PENTAD-L5:"
        + ser32(R[0]) + ser32(R[1])
        + ser32(public_key[0]) + ser32(public_key[1])
        + message.encode()
    )
    return int.from_bytes(hashlib.sha256(blob).digest(), "big") % q


def open_signing_session():
    status, response = request("POST", "/api/v1/layer/5/open")
    assert status == 200, response
    return response


def respond(signing_session_id, challenge):
    status, response = request(
        "POST", "/api/v1/layer/5/respond",
        {"signing_session_id": signing_session_id, "challenge": hex(challenge)},
    )
    assert status == 200, response
    return int(response["s"], 16)


def point_from_json(point):
    return int(point["x"], 16), int(point["y"], 16)


A = open_signing_session()
B = open_signing_session()

params = A["public_params"]
message = params["target_message"]
public_key = point_from_json(params["public_key"])

RA = point_from_json(A["commitment"])
RB = point_from_json(B["commitment"])
R_star = point_add(RA, RB)
c_star = forge_challenge(R_star, public_key, message)

# s_A = k_A + 0*x and s_B = k_B + c*x.
s_A = respond(A["signing_session_id"], 0)
s_B = respond(B["signing_session_id"], c_star)
s_star = (s_A + s_B) % q

status, result = request("POST", "/api/v1/layer/5/forge", {
    "message": message,
    "R": {"x": hex(R_star[0]), "y": hex(R_star[1])},
    "s": hex(s_star),
})
print(status, result)
