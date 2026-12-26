"""Storage planet across languages. store.py own|visit KEY FILE: the owner packs FILE and answers, the visitor reads it."""
import hashlib, io, os, sys
sys.path.insert(0, __file__.replace("\\", "/").rsplit("/interop/", 1)[0] + "/python/src")
import osf
role, key, path = sys.argv[1:4]
out = lambda b: print(b.hex(), flush=True)
rd = lambda: bytes.fromhex(sys.stdin.readline().strip())
h = hashlib.sha256()
if role == "own":
    data = os.urandom(2_500_000)
    p = osf.StoragePlanet(len(data), 60_000, "ET")
    with open(path, "wb") as f:
        p.pack(io.BytesIO(data), f)
    h.update(data)
    m = p.meeting(key, "이순신", suite="X25519")
else:
    v = osf.Visitor(open(path, "rb"))
if role == "visit":
    m = v.meeting(key, "ET", "이순신", suite="X25519")
    out(m.start())
while not m.ready:
    r = m.step(rd())
    if r is not None:
        out(r)
if role == "own":
    for _ in range(3):
        out(p.answer(m, rd()))
else:
    assert v.pieces == 3
    for i in range(3):
        out(v.ask(m, i)); h.update(v.read(m, i, rd()))
print("ok " + h.hexdigest(), file=sys.stderr)
