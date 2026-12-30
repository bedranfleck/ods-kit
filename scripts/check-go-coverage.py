#!/usr/bin/env python3
"""Enforces >= 80% statement coverage (overall and per-package) on ODS-Kit Go engine."""
import os
import re
import subprocess
import sys

MIN_COVERAGE_PCT = 80.0

def main() -> int:
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    go_dir = os.path.join(repo_root, "engine-go")
    cov_file = os.path.join(go_dir, "coverage.out")

    cmd = ["go", "test", "-race", f"-coverprofile={cov_file}", "./..."]
    res = subprocess.run(cmd, cwd=go_dir, capture_output=True, text=True)
    print("=== ODS-Kit Go Risk Engine Test & Coverage ===")
    for line in res.stdout.strip().splitlines():
        print(" ", line)
    if res.returncode != 0:
        print(res.stderr, file=sys.stderr)
        return res.returncode

    failed_pkgs = []
    for line in res.stdout.splitlines():
        m = re.search(r"(\S+)\s+[0-9.]+s\s+coverage:\s+([0-9.]+)%\s+of\s+statements", line)
        if m:
            pkg, pct_s = m.group(1), float(m.group(2))
            if pct_s < MIN_COVERAGE_PCT:
                failed_pkgs.append((pkg, pct_s))

    func_out = subprocess.check_output(["go", "tool", "cover", f"-func={cov_file}"], cwd=go_dir, text=True)
    total_line = [l for l in func_out.splitlines() if l.startswith("total:")][-1]
    m_tot = re.search(r"([0-9.]+)%", total_line)
    total_pct = float(m_tot.group(1)) if m_tot else 0.0

    print("----------------------------------------------")
    print(f"  TOTAL GO ENGINE COVERAGE:  {total_pct:6.2f}% [Gate: >={MIN_COVERAGE_PCT:.1f}%]")

    if failed_pkgs:
        for pkg, pct in failed_pkgs:
            print(f"ERROR: Package {pkg} coverage {pct:.2f}% < {MIN_COVERAGE_PCT:.1f}%", file=sys.stderr)
        return 1
    if total_pct < MIN_COVERAGE_PCT:
        print(f"ERROR: Total Go coverage {total_pct:.2f}% < {MIN_COVERAGE_PCT:.1f}%", file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
