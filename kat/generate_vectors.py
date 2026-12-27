"""Write kat/vectors.json from the Python reference with fixed inputs. `--check` compares instead of writing."""
import hashlib
import json
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "python", "src"))
import osf  # noqa: E402
from osf import box, coin, core, link  # noqa: E402

r = random.Random(20261226)
rb = lambda n: bytes(r.randrange(256) for _ in range(n))
out = {"spec": "OSF 0.3.1", "tags": [], "boxes": [], "signed": [], "frames": [], "tokens": [], "tx": []}
AADS = ["", "x", "a|b|c", "한글 aad", "z" * 200]
for i in range(200):
    t0 = r.choice([0, 1, 1767225600000, r.randrange(1 << 53)])
    k = core.Key(t0, rb(32))
    t = r.choice([0, t0, core.MAX_T, r.randrange(1 << 53), 1767225600000 + r.randrange(10**9)])
    n, d, a = rb(16).hex(), r.choice(["auth", "tx", "cmd", "login-c", "data"]), r.choice(AADS)
    p, s = k.planet(), k.planet().at(t)
    out["tags"].append({"key": k.text(), "fingerprint": k.fingerprint(), "t": t, "nonce": n, "domain": d, "aad": a,
                        "planet": [f"{x:016x}" for x in p[1:]], "state": s.canonical(),
                        "stateKey": k.state_key(t).hex(), "tag": osf.tag(k, t, n, d, a)})
for i, m in enumerate([b"", b"a", "안녕하세요 🌍".encode(), rb(1000), rb(65536)]):
    k = core.Key(1767225600000, rb(32))
    for a in ("", "row 7"):
        out["boxes"].append({"key": k.text(), "aad": a, "plainHex": m.hex() if len(m) < 2000 else None,
                             "plainSha256": hashlib.sha256(m).hexdigest(),
                             "box": box._encrypt(k, m, a.encode(), 1767225600000 + i, rb(16), rb(12))})
for i in range(10):
    k, m, t, n = core.Key(5, rb(32)), f"message {i}", 1767225600000 + i, rb(16).hex()
    out["signed"].append({"key": k.text(), "data": m, "purpose": "data",
                          "token": f"osfs.{t}.{n}." + osf.tag(k, t, n, "data", hashlib.sha256(m.encode()).hexdigest())})
for i in range(20):
    kd, t1 = rb(32), 1767225600000
    v = [int.from_bytes(rb(8), "big") for _ in range(5)]
    tok = link.PlanetToken(link.PlanetToken.address(t1, *v[:3]), t1, *v)
    t, seq, ty, m = t1 + r.randrange(3600000), r.randrange(1 << 32), r.randrange(256), rb(r.randrange(100))
    head = bytes((1, ty)) + seq.to_bytes(8, "big") + t.to_bytes(8, "big")
    fk = link.Channel._fk(kd, tok, head, t)
    out["frames"].append({"dirKey": kd.hex(), "token": tok.info(), "type": ty, "seq": seq, "t": t, "dataHex": m.hex(),
                          "frame": (head + link.AESGCM(fk).encrypt(seq.to_bytes(12, "big"), m, head)).hex()})
    out["tokens"].append({"token": tok.info(), "t": t, "predict": tok.predict(t)})
for tx in ({"to": "김좌진", "amount": 5}, {"메모": "a/b\"\\\n", "b": [1, {"d": None, "c": True}], "a": "é"},
           {"empty": {}, "list": [], "0": {"0": "x"}, "10": 1, "9": 2, "\U0001f600": 0, "\uffff": -1}):
    out["tx"].append({"tx": tx, "canonical": coin.canonical_tx(tx)})
text = json.dumps(out, ensure_ascii=False, indent=1) + "\n"
path = os.path.join(ROOT, "kat", "vectors.json")
if "--check" in sys.argv:
    assert open(path, encoding="utf-8").read() == text, "kat/vectors.json differs from the reference"
    print("kat/vectors.json OK")
else:
    open(path, "w", encoding="utf-8", newline="\n").write(text)
    print(len(text), "bytes")
