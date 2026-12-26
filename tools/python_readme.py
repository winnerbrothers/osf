"""python/README.md is README.md with absolute links, because PyPI shows it. python tools/python_readme.py [--check]"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = "https://github.com/winnerbrothers/osf/blob/main/"
text = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
text = re.sub(r"\]\((?!https?://|#)([^)\s]+)\)", lambda m: f"]({BASE}{m[1]})", text)
path = os.path.join(ROOT, "python", "README.md")
if "--check" in sys.argv:
    if open(path, encoding="utf-8").read() != text:
        sys.exit("python/README.md is not up to date: python tools/python_readme.py")
else:
    open(path, "w", encoding="utf-8", newline="\n").write(text)
