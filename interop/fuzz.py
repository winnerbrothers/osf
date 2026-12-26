"""Differential fuzzing: 4,000 hostile inputs must get the same accept/refuse answer in every language.

python interop/fuzz.py [seed]      Anything that crashes instead of refusing fails the test.
"""
import json
import os
import random
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "python", "src"))
import osf  # noqa: E402
from osf import core, link  # noqa: E402

seed = int(sys.argv[1]) if len(sys.argv) > 1 else random.randrange(1 << 32)
R = random.Random(seed)
k = osf.new_key()
tok = link.PlanetToken.create(k, "d", core.now_ms())
good = {"decrypt": osf.encrypt(k, "x" * 20), "verify": osf.sign(k, "x"), "key": k, "token": tok.info()}
CH = "0123456789abcdefABCDEFxyzXYZ_-.|=+/ \n\0\x7fé\ud7ff😀"


def mutate(s):
    s = list(s)
    for _ in range(R.choice([1, 1, 1, 2, 5])):
        i, op = R.randrange(len(s) + 1), R.randrange(5)
        if op == 0:
            s.insert(i, R.choice(CH))
        elif s and i < len(s):
            if op == 1:
                s[i] = R.choice(CH)
            elif op == 2:
                del s[i]
            elif op == 3:
                s[i] = s[i].swapcase()
            else:
                j = R.randrange(len(s))
                s[i], s[j] = s[j], s[i]
    if R.random() < .05:
        s.append(R.choice(["\n", "=", ".", "|", " "]))
    if R.random() < .05:
        s = s[:R.randrange(len(s) + 1)]
    return "".join(s)


cases = [[f, g if i % 50 == 0 else mutate(g)] for i in range(1000) for f, g in good.items()]


def py(f, s):
    try:
        if f == "decrypt":
            osf.decrypt(k, s)
        elif f == "verify":
            return osf.verify(k, "x", s)
        elif f == "key":
            osf.Key.parse(s)
        else:
            link.PlanetToken.parse(s)
        return True
    except osf.OsfError:
        return False


with tempfile.TemporaryDirectory() as d:
    path = os.path.join(d, "cases.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"key": k, "cases": cases}, fh)
    res = {"python": "".join("01"[bool(py(*c))] for c in cases)}
    cmds = {"php": ["php", "fuzz.php"], "js": ["node", "fuzz.mjs"]}
    if os.environ.get("OSF_RUST_FUZZ"):
        cmds["rust"] = [os.environ["OSF_RUST_FUZZ"]]
    ps = {n: subprocess.Popen(c + [path], cwd=HERE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) for n, c in cmds.items()}
    for n, p in ps.items():
        res[n] = p.communicate(timeout=100)[0].decode(errors="replace").strip()
bad = 0
for n, r in res.items():
    if len(r) != len(cases):
        bad += 1
        print(n, "crashed:", r[:600])
        continue
    for c, a, b in zip(cases, res["python"], r):
        if a != b:
            bad += 1
            print("differs", n, c, "python", a, "other", b)
ok = res["python"].count("1")
print(f"seed {seed}: {len(cases)} inputs, {ok} accepted, languages {', '.join(res)}, {bad} problems")
sys.exit(bool(bad))
