"""Storage planet across languages (see storage.py). store.py pack|own|visit KEY FILE

pack   makes 2,500,000 random bytes, packs them into FILE and writes the saved planet to FILE.planet
own    loads FILE.planet and answers one visitor over stdin/stdout, one hex message per line, until the visitor says it is done
visit  reads FILE with the owner's help
pack and visit print "ok <SHA-256 of the data>" on stderr, own prints "ok".
"""
import hashlib, io, os, sys
sys.path.insert(0, __file__.replace("\\", "/").rsplit("/interop/", 1)[0] + "/python/src")
import osf
role, key, path = sys.argv[1:4]
out = lambda b: print(b.hex(), flush=True)
rd = lambda: bytes.fromhex(sys.stdin.readline().strip())
h = hashlib.sha256()
if role == "pack":
    data = os.urandom(2_500_000)
    p = osf.StoragePlanet(len(data), 60_000, "ET")
    with open(path, "wb") as f:
        p.pack(io.BytesIO(data), f)
    with open(path + ".planet", "w") as f:
        f.write(p.save(key))
    h.update(data)
elif role == "own":
    p = osf.StoragePlanet.load(key, open(path + ".planet").read())
    m = p.meeting(key, "이순신", suite="X25519")
else:
    v = osf.Visitor(open(path, "rb"))
    m = v.meeting(key, "ET", "이순신", suite="X25519")
    out(m.start())
while role != "pack" and not m.ready:
    r = m.step(rd())
    if r is not None:
        out(r)
if role == "own":
    for _ in range(3):
        out(p.answer(m, rd()))
elif role == "visit":
    for i in range(v.pieces):
        out(v.ask(m, i)); h.update(v.read(m, i, rd()))
print("ok" if role == "own" else "ok " + h.hexdigest(), file=sys.stderr)
