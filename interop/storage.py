"""Storage planet: every language packs, owns and visits what another one made.

python interop/storage.py [NAME COMMAND...]     NAME: a further language; COMMAND is run as COMMAND... pack|own|visit KEY FILE
"""
import itertools
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "python", "src"))
import osf  # noqa: E402

LANG = {"python": [sys.executable, "store.py"], "js": ["node", "store.mjs"], "php": ["php", "store.php"]}
LANG = {n: c for n, c in LANG.items() if shutil.which(c[0])}
name = sys.argv[1] if len(sys.argv) > 1 else None
if name:
    LANG[name] = sys.argv[2:]


def run(job):
    packs, owns, visits = job
    k, what = osf.new_key(), f"storage: {packs} packs, {owns} owns, {visits} visits"
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "f")
        p = subprocess.run(LANG[packs] + ["pack", k, path], cwd=HERE, capture_output=True, timeout=60)
        if p.returncode:
            return False, what, p.stderr.decode()
        r1, w1 = os.pipe()
        r2, w2 = os.pipe()
        a = subprocess.Popen(LANG[visits] + ["visit", k, path], cwd=HERE, stdin=r2, stdout=w1, stderr=subprocess.PIPE)
        b = subprocess.Popen(LANG[owns] + ["own", k, path], cwd=HERE, stdin=r1, stdout=w2, stderr=subprocess.PIPE)
        [os.close(f) for f in (r1, w1, r2, w2)]
        ea, eb = a.communicate(timeout=60)[1].decode(), b.communicate(timeout=60)[1].decode()
    good = a.returncode == b.returncode == 0 and ea.split() == p.stderr.decode().split() and len(ea.split()) == 2 and eb.strip() == "ok"
    return good, what, "" if good else ea + eb


jobs = [j for j in itertools.product(LANG, repeat=3) if not name or name in j]
if name:                                                 # with python, js and php: this language in one place at a time, and in all
    jobs = [j for j in jobs if j.count(name) == 3 or j.count(name) == 1 and len(set(j)) == 2]
with ThreadPoolExecutor(4) as ex:
    res = list(ex.map(run, jobs))
for good, what, info in res:
    if not good:
        print("FAIL", what, info)
print(f"{len(res)} storage planets between {', '.join(LANG)}: {sum(not r[0] for r in res)} failed")
sys.exit(not all(r[0] for r in res))
