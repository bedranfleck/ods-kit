#!/usr/bin/env python3
"""Enforces >= 80% line coverage (overall and per-file) on ODS-Kit C++20 core."""
import glob
import os
import re
import subprocess
import sys

MIN_COVERAGE_PCT = 80.0

def main() -> int:
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    gcno_dir = os.path.join(repo_root, "core", "build", "CMakeFiles", "odskit_core.dir", "src")
    gcno_files = sorted(glob.glob(os.path.join(gcno_dir, "*.gcno")))
    if not gcno_files:
        print(f"ERROR: No .gcno files found in {gcno_dir}. Build with -DODSKIT_ENABLE_COVERAGE=ON.", file=sys.stderr)
        return 1

    out = subprocess.check_output(["gcov", "-n"] + gcno_files, text=True)

    file_stats: dict[str, tuple[int, int, float]] = {}
    current_file = None

    for line in out.splitlines():
        if not line.strip():
            current_file = None
            continue
        m_file = re.match(r"^File '(.+)'$", line)
        if m_file:
            current_file = os.path.abspath(m_file.group(1))
            continue
        m_cov = re.match(r"^Lines executed:([0-9.]+)% of ([0-9]+)$", line)
        if m_cov and current_file:
            if current_file.startswith(os.path.join(repo_root, "core")) and "/tests/" not in current_file:
                pct = float(m_cov.group(1))
                cnt = int(m_cov.group(2))
                cov = round(pct * cnt / 100.0)
                rel = os.path.relpath(current_file, repo_root)
                # Keep max coverage if header is included in multiple TUs
                if rel not in file_stats or cov > file_stats[rel][0]:
                    file_stats[rel] = (cov, cnt, pct)
            current_file = None

    total_cov = sum(v[0] for v in file_stats.values())
    total_cnt = sum(v[1] for v in file_stats.values())
    overall_pct = (total_cov / total_cnt * 100.0) if total_cnt > 0 else 0.0

    print("=== ODS-Kit C++20 Core Code Coverage ===")
    failed_files = []
    for rel, (cov, cnt, pct) in sorted(file_stats.items()):
        status = "PASS" if pct >= MIN_COVERAGE_PCT else "FAIL"
        print(f"  [{status}] {rel:<34} {pct:6.2f}% ({cov}/{cnt} lines)")
        if pct < MIN_COVERAGE_PCT and cnt >= 5:
            failed_files.append(rel)

    print(f"----------------------------------------")
    print(f"  TOTAL C++20 CORE COVERAGE:          {overall_pct:6.2f}% ({total_cov}/{total_cnt} lines) [Gate: >={MIN_COVERAGE_PCT:.1f}%]")

    if overall_pct < MIN_COVERAGE_PCT or failed_files:
        print("ERROR: C++20 code coverage gate (< 80%) FAILED.", file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
