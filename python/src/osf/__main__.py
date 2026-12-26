# OSF (Orbital State Function)
# Copyright (c) 2026 Winner Brothers Group. All rights reserved.
# Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
# PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
# Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
# requires a separate commercial license. See LICENSE-COMMERCIAL.md.
# https://github.com/winnerbrothers/osf

"""Command line: ``python -m osf --help`` (or just ``osf``)."""
from __future__ import annotations

import argparse
import getpass
import os
import sys

import osf


def _key(path: str) -> str:
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read().strip()
    except UnicodeDecodeError:
        raise osf.InvalidKey(f"{path} is not a key file") from None
    return osf.unlock_key(text, getpass.getpass("Password: ")) if text.startswith("osfl.") else text


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="osf", description="OSF: authentication and encryption with a time-rotating shared state")
    p.add_argument("--version", action="version", version=osf.__version__)
    s = p.add_subparsers(dest="cmd", required=True)
    c = s.add_parser("keygen", help="create a key file"); c.add_argument("file"); c.add_argument("--password", action="store_true")
    for n in ("encrypt", "decrypt"):
        c = s.add_parser(n, help=f"{n} a file"); c.add_argument("key"); c.add_argument("src"); c.add_argument("dst")
    c = s.add_parser("sign", help="print an authenticator for a file"); c.add_argument("key"); c.add_argument("file")
    c = s.add_parser("verify", help="check a file"); c.add_argument("key"); c.add_argument("file"); c.add_argument("token")
    s.add_parser("attack", help="run the attack suite against this installation")
    a = p.parse_args(argv)
    try:
        if a.cmd == "keygen":
            k = osf.new_key()
            if a.password:
                pw = getpass.getpass("New password: ")
                if not pw or pw != getpass.getpass("Repeat: "):
                    print("passwords differ or are empty", file=sys.stderr)
                    return 1
                k = osf.lock_key(k, pw)
            with os.fdopen(os.open(a.file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as f:
                f.write(k + "\n")
            print(f"Key written to {a.file}. Anyone who has this file has your access: keep it private and back it up.")
        elif a.cmd in ("encrypt", "decrypt") and os.path.exists(a.dst) and os.path.samefile(a.dst, a.key):
            raise osf.OsfError("the output would replace the key file")
        elif a.cmd == "encrypt":
            osf.encrypt_file(_key(a.key), a.src, a.dst)
        elif a.cmd == "decrypt":
            osf.decrypt_file(_key(a.key), a.src, a.dst)
        elif a.cmd == "sign":
            with open(a.file, "rb") as f:
                print(osf.sign(_key(a.key), f.read(), "file"))
        elif a.cmd == "verify":
            with open(a.file, "rb") as f:
                ok = osf.verify(_key(a.key), f.read(), a.token, "file")
            print("OK" if ok else "INVALID")
            return 0 if ok else 1
        elif a.cmd == "attack":
            from osf.attack import run_all
            bad = 0
            for r in run_all():
                bad += not r["as_documented"]
                res = "succeeded" if r["succeeded"] else "refused"
                note = "" if not r["expected"] else "   <- by design: OSF does NOT protect against this"
                print(f"{'  ' if r['as_documented'] else '!!'} {res:9} {r['attack']:18} {r['what']}{note}")
            print("All results as documented." if not bad else f"{bad} result(s) differ from the documentation!")
            return 1 if bad else 0
    except (osf.OsfError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
