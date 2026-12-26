# OSF (Orbital State Function)
# Copyright (c) 2026 Winner Brothers Group. All rights reserved.
# Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
# PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
# Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
# requires a separate commercial license. See LICENSE-COMMERCIAL.md.
# https://github.com/winnerbrothers/osf

"""Shared test bootstrap: make the in-repo `osf` package importable and locate KAT."""
import os
import sys

_TESTS = os.path.dirname(os.path.abspath(__file__))
_PY = os.path.dirname(_TESTS)                    # .../osf-native/python
_ROOT = os.path.dirname(_PY)                     # .../osf-native
SRC = os.path.join(_PY, "src")
KAT_PATH = os.path.join(_ROOT, "kat", "vectors-0.1.0.json")

if SRC not in sys.path:
    sys.path.insert(0, SRC)
