"""File encryption: every language decrypts what another one encrypted, and refuses a damaged file without leaving output.

python interop/files.py [NAME COMMAND...]     NAME: a further language; COMMAND is run as COMMAND... enc|dec KEY SOURCE TARGET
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

LANG = {"python": [sys.executable, "file.py"], "js": ["node", "file.mjs"], "php": ["php", "file.php"]}
LANG = {n: c for n, c in LANG.items() if shutil.which(c[0])}
name = sys.argv[1] if len(sys.argv) > 1 else None
if name:
    LANG[name] = sys.argv[2:]


def run(job):
    enc, dec, size = job
    k = osf.new_key()
    with tempfile.TemporaryDirectory() as d:
        a, b, c = (os.path.join(d, n) for n in "abc")

        def call(lang, *args):
            p = subprocess.run(LANG[lang] + list(args), cwd=HERE, capture_output=True, timeout=60)
            return p.returncode, p.stderr.decode()
        data = os.urandom(size)
        with open(a, "wb") as f:
            f.write(data)
        code, err = call(enc, "enc", k, a, b)
        if code:
            return False, job, err
        code, err = call(dec, "dec", k, b, c)
        if code:
            return False, job, err
        with open(c, "rb") as f:
            if f.read() != data:
                return False, job, "different data"
        os.remove(c)
        with open(b, "rb") as f:
            box = f.read()
        for what, bad in (("altered", box[:-1] + bytes([box[-1] ^ 1])), ("cut between chunks", box[:32 + 65552])):
            if bad == box:
                continue
            with open(b, "wb") as f:
                f.write(bad)
            if not call(dec, "dec", k, b, c)[0] or os.path.exists(c):
                return False, job, what + " file accepted"
    return True, job, ""


jobs = [j for j in itertools.product(LANG, LANG, (0, 131072, 200001)) if not name or name in j]
with ThreadPoolExecutor(4) as ex:
    res = list(ex.map(run, jobs))
for good, (enc, dec, size), info in res:
    if not good:
        print(f"FAIL {enc} -> {dec}, {size} bytes: {info}")
print(f"{len(res)} files between {', '.join(LANG)}: {sum(not r[0] for r in res)} failed")
sys.exit(not all(r[0] for r in res))
