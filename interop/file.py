"""One side of files.py: file.py enc|dec KEY SOURCE TARGET"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "python", "src"))
import osf  # noqa: E402

(osf.encrypt_file if sys.argv[1] == "enc" else osf.decrypt_file)(*sys.argv[2:])
