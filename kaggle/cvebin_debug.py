# -*- coding: utf-8 -*-
"""Diagnostic: why does cve-bin-tool 3.4 not build its database on Kaggle? Tries three update methods and prints the
full error of each, then checks whether the version scanner (product detection) runs without a vulnerability database."""
import os, subprocess, sys, traceback

def sh(cmd, timeout=3600):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout or "")[-3000:], (p.stderr or "")[-6000:]

print(sh("pip install -q cve-bin-tool==3.4 2>&1 | tail -3; cve-bin-tool --version; python -c 'import sys; print(sys.version)'"), flush=True)
os.makedirs(os.path.expanduser("~/.cache/cve-bin-tool"), exist_ok=True)
for method, extra in (("json-mirror", ""), ("api2", ""), ("json-nvd", "")):
    rc, o, e = sh('cve-bin-tool -u now -n %s --disable-version-check --log debug -f json -o /tmp/x.json /usr/bin/true' % method, timeout=2400)
    print("=" * 30, method, "rc", rc, flush=True)
    print("STDOUT", o[-1500:], flush=True)
    print("STDERR", e[-4000:], flush=True)
    rc, o, e = sh("ls -la ~/.cache/cve-bin-tool/; python - <<'P'\nimport sqlite3,os\nc=sqlite3.connect(os.path.expanduser('~/.cache/cve-bin-tool/cve.db'))\nprint([r for r in c.execute(\"select name from sqlite_master where type='table'\")])\nfor t in ('cve_severity','cve_range'):\n    try: print(t, c.execute('select count(*) from %s' % t).fetchone())\n    except Exception as ex: print(t, ex)\nP")
    print("DB", o, e[-500:], flush=True)
# product detection without the vulnerability database
try:
    from cve_bin_tool.version_scanner import VersionScanner
    vs = VersionScanner(should_extract=False)
    print("VersionScanner checkers:", len(vs.checkers), flush=True)
    found = []
    for scan_info in vs.recursive_scan("/usr/bin"):
        if scan_info:
            pi, path = scan_info
            found.append((pi.vendor, pi.product, pi.version, path))
        if len(found) > 20:
            break
    print("products found in /usr/bin (first 20):", found, flush=True)
except Exception:
    traceback.print_exc()
