# SPDX-License-Identifier: GPL-2.0-only
"""Check ASLR-aware symbol lookup in an independently linked process."""
import subprocess
import sys

target, prof = sys.argv[1:] or ("tests/test_inject_target", "user/cuw_prof")
with subprocess.Popen([target], stdout=subprocess.PIPE, text=True) as proc:
    try:
        line = proc.stdout.readline()
        ip = line.split("wait_for_sample=")[1].strip()
        result = subprocess.check_output([prof, "symbols", str(proc.pid), ip], text=True)
        assert "wait_for_sample+" in result, result
        print("PASS PID symbol lookup", result.strip())
    finally:
        proc.terminate()
