"""Run the code blocks of the documentation exactly as printed."""
import os
import re
import shutil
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

# Java: all blocks of java/README.md in one program. Go: every block is part of go/example_test.go, which `go test` runs. .NET has its own test.
blocks = lambda doc, lang: re.findall(rf"^```{lang}\n(.*?)^```", open(os.path.join(ROOT, doc), encoding="utf-8").read(), re.S | re.M)
if shutil.which("javac"):
    lines = "".join(blocks("java/README.md", "java")).split("\n")
    imports = {l for l in lines if l.startswith("import ")} | {f"import {p}.*;" for p in ("org.winnerbrothers.osf", "java.io", "java.nio.file", "java.util")}
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "T.java"), "w", encoding="utf-8") as f:
            f.write("\n".join(sorted(imports)) + "\npublic class T { public static void main(String[] a) throws Exception {\n"
                    + "\n".join(l for l in lines if not l.startswith("import ")) + "\n} }\n")
        with open(os.path.join(d, "a.txt"), "w") as f:       # the file that the page encrypts
            f.write("x")
        src = [os.path.join(p, x) for p, _, files in os.walk(os.path.join(ROOT, "java", "src", "main")) for x in files if x.endswith(".java")]
        r = subprocess.run(["javac", "-encoding", "UTF-8", "-d", ".", "T.java", *src], cwd=d, capture_output=True)
        r = r if r.returncode else subprocess.run(["java", "-cp", ".", "T"], cwd=d, capture_output=True, timeout=60)
    fail += bool(r.returncode)
    print("FAIL" if r.returncode else "ok  ", "java/README.md", (r.stdout + r.stderr).decode()[-1500:] if r.returncode else "")
plain = lambda s: re.sub(r"[ \t]+", " ", re.sub(r"^[ \t]+", "", s, flags=re.M))       # gofmt aligns comments differently in a function
example = plain(open(os.path.join(ROOT, "go", "example_test.go"), encoding="utf-8").read())
for b in blocks("go/README.md", "go"):
    if plain(b) not in example:
        fail += 1
        print("FAIL go/README.md: not in example_test.go:", b)
sys.exit(bool(fail))
