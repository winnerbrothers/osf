"""Run the code blocks of the documentation exactly as printed."""
import os
import re
import subprocess
import sys
import tempfile
import textwrap

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ["PYTHONPATH"] = os.path.join(ROOT, "python", "src")
fail = 0
for doc in ("README.md", "docs/API.md", "docs/GUIDE.ko.md"):
    text = open(os.path.join(ROOT, doc), encoding="utf-8").read()
    for lang, cmd, name in (("python", [sys.executable, "-W", "ignore"], "t.py"), ("php", ["php", "-d", "zend.assertions=1"], "t.php"), ("js", ["node"], "t.mjs")):
        blocks = [textwrap.dedent(b) for b in re.findall(rf"^ *```{lang}\n(.*?)^ *```", text, re.S | re.M)]
        if not blocks:
            continue
        code = "\n".join(blocks)
        if lang == "php":
            code = "<?php\n" + ("" if "require 'osf.php'" in code else "require 'osf.php';\n") + code
        with tempfile.TemporaryDirectory() as d:
            for src, dst in (("php/osf.php", "osf.php"), ("js/osf.js", "osf.mjs")):
                with open(os.path.join(ROOT, src), "rb") as a, open(os.path.join(d, dst), "wb") as b:
                    b.write(a.read())
            with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                f.write(code.replace("'planet-osf'", "'./osf.mjs'"))
            r = subprocess.run(cmd + [name], cwd=d, capture_output=True, timeout=60)
        bad = r.returncode or b"Assertion failed" in r.stderr or b"Warning" in r.stdout
        fail += bool(bad)
        print("FAIL" if bad else "ok  ", doc, lang, len(blocks), "blocks", (r.stdout + r.stderr).decode()[-1500:] if bad else "")
sys.exit(bool(fail))
