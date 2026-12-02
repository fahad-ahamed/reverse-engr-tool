#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
run_tests.py - launcher shim (Universal RE Toolkit v1.5).

The real verification suite lives in tests/run_tests.py. You can run
either:
    python run_tests.py            (from the repo root - this file)
    python tests/run_tests.py      (directly)
The suite writes tests/TEST-REPORT.md.
"""
import os
import runpy
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
real = os.path.join(HERE, "tests", "run_tests.py")
if os.path.isfile(real):
    sys.argv[0] = real
    runpy.run_path(real, run_name="__main__")
else:
    sys.exit("tests/run_tests.py not found - keep the tests/ folder next "
             "to this file (it carries the ground-truth fixtures).")
