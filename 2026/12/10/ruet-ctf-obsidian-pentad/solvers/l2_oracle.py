import json
import urllib.request

BASE = "https://pentad.ctfruetcsefest2k27.site"
session = json.load(open("session.json"))  # {"sid": ..., "tok": ...}, kept locally only
q = 7681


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
        return json.loads(resp.read().decode())


def decapsulation_valid(u, v):
    response = request("POST", "/api/v1/layer/2/decaps", {"u": u, "v": v})
    return response["valid"]


secret = []
for position in range(64):
    u = [0] * 64
    u[0] = 1920  # constant polynomial: multiplication only scales every coefficient

    v = [0] * 64
    v[position] = 2000
    positive_hit = decapsulation_valid(u, v)

    v[position] = (-2000) % q
    negative_hit = decapsulation_valid(u, v)

    if positive_hit:
        secret.append(1)
    elif negative_hit:
        secret.append(-1)
    else:
        secret.append(0)

print("secret:", secret)
print("weight:", sum(x != 0 for x in secret))
json.dump(secret, open("l2_secret.json", "w"))
