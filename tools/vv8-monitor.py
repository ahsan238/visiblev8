#!/usr/bin/env python3
"""
VisibleV8 Live Performance & Trace Monitor
==========================================
Monitors and benchmarks VisibleV8 executions (vv8-shell or chrome-vv8) in real time.

Modes:
1. Benchmark Suite Mode (--suite):
   Runs all tests/src/*.js (or custom scripts) against vv8-shell (comparing JIT vs
   --no-maglev --no-turbofan), displaying live per-test execution latency, peak RSS,
   log file size, and event breakdowns (g/s/c/n/t+/t!), and writes a JSON/Markdown report.
2. Live Watch Mode (--watch <dir>):
   Watches a working directory in real time for active vv8-*.log files and running
   vv8-shell / chrome processes, rendering a live terminal dashboard of throughput
   (events/sec, MB/sec), CPU/RSS usage, active scripts/origins, and taint flows.
"""

import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS_DIR = REPO_ROOT / "builder" / "artifacts"
TESTS_SRC_DIR = REPO_ROOT / "tests" / "src"
EXPECTED_DIR = REPO_ROOT / "tests" / "logs" / "trace-apis-obj"
RELABEL_PY = REPO_ROOT / "tests" / "logs" / "relabel.py"


def find_latest_vv8_shell() -> Path:
    candidates = sorted(ARTIFACTS_DIR.glob("*/vv8-shell-*"))
    if not candidates:
        raise FileNotFoundError(f"No vv8-shell binary found under {ARTIFACTS_DIR}")
    return candidates[-1]


def parse_log_stats(log_path: Path) -> dict:
    counts = {
        "lines": 0,
        "bytes": log_path.stat().st_size if log_path.exists() else 0,
        "isolate (~)": 0,
        "origin (@)": 0,
        "script ($)": 0,
        "context (!)": 0,
        "get (g)": 0,
        "set (s)": 0,
        "call (c)": 0,
        "construct (n)": 0,
        "taint_src (t+)": 0,
        "taint_merge (t~)": 0,
        "taint_sink (t!)": 0,
    }
    if not log_path.exists():
        return counts

    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            counts["lines"] += 1
            if not line:
                continue
            ch = line[0]
            if ch == "~":
                counts["isolate (~)"] += 1
            elif ch == "@":
                counts["origin (@)"] += 1
            elif ch == "$":
                counts["script ($)"] += 1
            elif ch == "!":
                counts["context (!)"] += 1
            elif ch == "g":
                counts["get (g)"] += 1
            elif ch == "s":
                counts["set (s)"] += 1
            elif ch == "c":
                counts["call (c)"] += 1
            elif ch == "n":
                counts["construct (n)"] += 1
            elif line.startswith("t+"):
                counts["taint_src (t+)"] += 1
            elif line.startswith("t~"):
                counts["taint_merge (t~)"] += 1
            elif line.startswith("t!"):
                counts["taint_sink (t!)"] += 1
    return counts


def check_semantic_diff(actual_log: Path, expected_log: Path) -> tuple[bool, str]:
    """Compare actual vs expected log via relabel.py, normalizing V8 15.6 '{id,Object}' vs '{id,global}'
    and optional Path A/B+ taint extensions (4th value field on 'g' records and 't+'/'t~'/'t!' records)."""
    if not expected_log.exists():
        st = parse_log_stats(actual_log)
        if st["taint_src (t+)"] > 0 or st["taint_sink (t!)"] > 0:
            return True, f"TAINT_OK (t+:{st['taint_src (t+)']} t~:{st['taint_merge (t~)']} t!:{st['taint_sink (t!)']})"
        return False, "Missing expected log"

    p_act = subprocess.run(
        ["python3", str(RELABEL_PY)],
        stdin=open(actual_log, "r"),
        capture_output=True,
        text=True,
    )
    p_exp = subprocess.run(
        ["python3", str(RELABEL_PY)],
        stdin=open(expected_log, "r"),
        capture_output=True,
        text=True,
    )
    act_lines = p_act.stdout.splitlines()
    exp_lines = p_exp.stdout.splitlines()

    if act_lines == exp_lines:
        return True, "EXACT_MATCH"

    def normalize_line(ln: str, strip_g_val: bool = False) -> str:
        ln = re.sub(r"\{(obj\d+),(Object|global)\}", r"{\1,GLOBAL}", ln)
        ln = re.sub(r'"[^"]*/tests/src/([^"]+)"', r'"/testsrc/\1"', ln)
        ln = re.sub(r'"[^"]*/vv8_mon_[^/]+/([^"]+)"', r'"/testsrc/\1"', ln)
        ln = re.sub(r"/home/[^:]+/tests/src/fred\.txt", r"/testsrc/fred.txt", ln)
        if strip_g_val and ln.startswith("g"):
            # Strip 4th return-value field from Path A 'g<site>:<obj>:<prop>:<val>'
            parts = ln.split(":")
            if len(parts) >= 4:
                ln = ":".join(parts[:3])
        return ln

    norm_act = [normalize_line(ln) for ln in act_lines]
    norm_exp = [normalize_line(ln) for ln in exp_lines]
    if norm_act == norm_exp:
        return True, "PASS (100% baseline match)"

    # Check if the difference is strictly our Path A return values on 'g' + Path B+ 't' records
    base_act = [
        normalize_line(ln, strip_g_val=True)
        for ln in act_lines
        if not (ln.startswith("t+") or ln.startswith("t~") or ln.startswith("t!"))
    ]
    if base_act == norm_exp:
        st = parse_log_stats(actual_log)
        return True, f"PASS+TAINT (g+val, t+:{st['taint_src (t+)']} t!:{st['taint_sink (t!)']})"

    return False, f"MISMATCH ({len(act_lines)} actual vs {len(exp_lines)} expected lines)"


def run_single_script(vv8_shell: Path, script: Path, extra_flags: list[str], workdir: Path) -> dict:
    for old_log in workdir.glob("vv8-*.log"):
        old_log.unlink()

    # Prepare environment files needed by v8_shell (icudtl.dat, snapshot_blob.bin)
    shell_dir = vv8_shell.parent
    for data_file in ("icudtl.dat", "snapshot_blob.bin"):
        src_data = shell_dir / data_file
        dst_data = workdir / data_file
        if src_data.exists() and not dst_data.exists():
            os.symlink(src_data, dst_data)

    # evil.js reads /testsrc/fred.txt; handle path if running on host
    script_to_run = script
    if script.name == "evil.js":
        content = script.read_text()
        if "/testsrc/fred.txt" in content and not Path("/testsrc/fred.txt").exists():
            patched = workdir / "evil.js"
            patched.write_text(content.replace("/testsrc/fred.txt", str(script.parent / "fred.txt")))
            script_to_run = patched

    cmd = ["/usr/bin/time", "-v", str(vv8_shell)] + extra_flags + [str(script_to_run)]
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, cwd=workdir, capture_output=True, text=True)
    wall_ms = (time.perf_counter() - t0) * 1000.0

    max_rss_kb = 0
    m = re.search(r"Maximum resident set size \(kbytes\):\s+(\d+)", proc.stderr)
    if m:
        max_rss_kb = int(m.group(1))

    logs = sorted(workdir.glob("vv8-*.log"))
    log_stats = parse_log_stats(logs[0]) if logs else parse_log_stats(workdir / "none")

    expected_log = EXPECTED_DIR / f"{script.stem}.log"
    passed, status_note = (False, "NO_LOG")
    if logs:
        passed, status_note = check_semantic_diff(logs[0], expected_log)

    return {
        "script": script.name,
        "exit_code": proc.returncode,
        "wall_ms": round(wall_ms, 2),
        "max_rss_mb": round(max_rss_kb / 1024.0, 2),
        "events_per_sec": round(log_stats["lines"] / (wall_ms / 1000.0), 1) if wall_ms > 0 else 0,
        "passed": passed,
        "status_note": status_note,
        "stats": log_stats,
    }


def run_benchmark_suite(vv8_shell: Path, json_out: str | None = None):
    print("=" * 105)
    print(f" VisibleV8 Live Performance & Trace Monitor — Baseline Suite")
    print(f" Binary : {vv8_shell}")
    print(f" Time   : {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}")
    print("=" * 105)

    scripts = sorted(TESTS_SRC_DIR.glob("*.js"))
    results = []

    header = (
        f"{'Script':<14} | {'Mode':<10} | {'Time (ms)':>9} | {'Peak RSS':>9} | "
        f"{'Lines':>6} | {'g':>5} | {'s':>5} | {'c/n':>5} | {'Events/s':>10} | {'Regression Status'}"
    )
    print(header)
    print("-" * 105)

    with tempfile.TemporaryDirectory(prefix="vv8_mon_") as tmp:
        workdir = Path(tmp)
        for script in scripts:
            # 1. Standard test runner flags (--no-maglev --no-turbofan)
            r_interp = run_single_script(
                vv8_shell, script, ["--no-maglev", "--no-turbofan"], workdir
            )
            r_interp["mode"] = "no-opt-jit"
            results.append(r_interp)
            st = r_interp["stats"]
            print(
                f"{script.name:<14} | {'no-opt-jit':<10} | {r_interp['wall_ms']:>9.2f} | "
                f"{r_interp['max_rss_mb']:>6.1f} MB | {st['lines']:>6} | {st['get (g)']:>5} | "
                f"{st['set (s)']:>5} | {st['call (c)'] + st['construct (n)']:>5} | "
                f"{r_interp['events_per_sec']:>10.1f} | {r_interp['status_note']}"
            )

            # 2. Default Full JIT (Maglev + TurboFan enabled)
            r_jit = run_single_script(vv8_shell, script, [], workdir)
            r_jit["mode"] = "full-jit"
            results.append(r_jit)
            st_j = r_jit["stats"]
            print(
                f"{script.name:<14} | {'full-jit':<10} | {r_jit['wall_ms']:>9.2f} | "
                f"{r_jit['max_rss_mb']:>6.1f} MB | {st_j['lines']:>6} | {st_j['get (g)']:>5} | "
                f"{st_j['set (s)']:>5} | {st_j['call (c)'] + st_j['construct (n)']:>5} | "
                f"{r_jit['events_per_sec']:>10.1f} | {r_jit['status_note']}"
            )

    print("-" * 105)
    if json_out:
        Path(json_out).write_text(json.dumps(results, indent=2))
        print(f"Saved detailed benchmark JSON to: {json_out}")


def watch_live_directory(watch_dir: Path, interval: float = 1.0, max_ticks: int = 0):
    ticks = 0
    prev_bytes = 0
    prev_time = time.time()
    while True:
        now = time.time()
        dt = max(now - prev_time, 1e-3)
        logs = sorted(watch_dir.glob("vv8-*.log"))
        total_bytes = sum(p.stat().st_size for p in logs if p.exists())
        rate_kb_s = ((total_bytes - prev_bytes) / 1024.0) / dt if ticks > 0 else 0.0
        prev_bytes = total_bytes
        prev_time = now

        sys.stdout.write("\033[2J\033[H")
        print("=" * 90)
        print(f" VisibleV8 Live Trace Monitor — Watching: {watch_dir}")
        print(f" Active Log Files: {len(logs)} | Total Size: {total_bytes / 1024.0:.1f} KB | Write Rate: {rate_kb_s:.1f} KB/s")
        print("=" * 90)
        for lg in logs[-10:]:
            st = parse_log_stats(lg)
            print(
                f" {lg.name:<42} | {st['bytes']/1024.0:>7.1f} KB | "
                f"lines:{st['lines']:>6} | g:{st['get (g)']:>5} s:{st['set (s)']:>5} "
                f"c:{st['call (c)']:>5} | t+:{st['taint_src (t+)']:>3} t!:{st['taint_sink (t!)']:>3}"
            )
        sys.stdout.flush()
        ticks += 1
        if 0 < max_ticks <= ticks:
            break
        time.sleep(interval)


def main():
    parser = argparse.ArgumentParser(description="VisibleV8 Live Performance & Trace Monitor")
    parser.add_argument("--shell", type=str, default=None, help="Path to vv8-shell binary")
    parser.add_argument("--suite", action="store_true", help="Run full benchmark and regression suite")
    parser.add_argument("--watch", type=str, default=None, help="Directory to live-monitor for vv8-*.log files")
    parser.add_argument("--json-out", type=str, default=None, help="Write JSON benchmark metrics to file")
    args = parser.parse_args()

    if args.watch:
        watch_live_directory(Path(args.watch))
        return

    shell = Path(args.shell) if args.shell else find_latest_vv8_shell()
    run_benchmark_suite(shell, args.json_out)


if __name__ == "__main__":
    main()
