#!/usr/bin/env python3
"""
Layer 1 Controlled Ground-Truth Benchmark Runner & Evaluator.

1. Starts local multi-origin server (server.py on 127.0.0.1:8765)
2. Runs taint-instrumented Chromium with --host-resolver-rules="MAP *.test 127.0.0.1"
3. Post-processes VV8 logs with `vv8-post-processor -aggs taint`
4. Extracts candidates with Tier 0 asymmetric gate (`extract_candidates.py`)
5. Runs Text-LLM Escalation (`vv8-llm-escalate.py --mode escalate`)
6. Scores Tier 0 alone vs. Escalation (Tier 0 + Text-LLM) against ground_truth.json
"""

import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

REPO = Path("/home/azafar2/visiblev8-tracker")
CHROME = REPO / "builder/build/156.0.8078.79/src/out/Release/chrome"
POSTPROC = REPO / "post-processor/vv8-post-processor"
EXTRACT = REPO / "tools/extract_candidates.py"
ESCALATE = REPO / "tools/vv8-llm-escalate.py"
L1_DIR = REPO / "benchmarks/layer1"


def compute_metrics(pairs: list[tuple[str, str]]) -> dict:
    """pairs = list of (ground_truth, predicted) where positive='tracking', negative='functional'."""
    tp = fp = tn = fn = unc = 0
    for gt, pred in pairs:
        if pred == "uncertain" or pred == "ambiguous":
            unc += 1
            continue
        if gt == "tracking" and pred == "tracking":
            tp += 1
        elif gt == "functional" and pred == "tracking":
            fp += 1
        elif gt == "functional" and pred == "functional":
            tn += 1
        elif gt == "tracking" and pred == "functional":
            fn += 1
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0
    return {
        "TP": tp, "FP": fp, "TN": tn, "FN": fn, "uncertain": unc,
        "precision": round(prec, 3),
        "recall": round(rec, 3),
        "f1": round(f1, 3),
        "fpr": round(fpr, 3),
        "fnr": round(fnr, 3),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--work-dir", type=Path, default=Path("/tmp/vv8_layer1"))
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--model", default="qwen2.5vl:7b")
    parser.add_argument("--mode", choices=["escalate", "all"], default="escalate")
    args = parser.parse_args()

    if args.work_dir.exists():
        shutil.rmtree(args.work_dir)
    args.work_dir.mkdir(parents=True)
    prof_dir = args.work_dir / "profile"
    prof_dir.mkdir()

    # 1. Start local multi-origin server
    srv = subprocess.Popen(
        [sys.executable, str(L1_DIR / "server.py"), "--port", str(args.port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    time.sleep(0.6)

    try:
        # 2. Run taint-instrumented Chromium
        url = f"http://shop.site.test:{args.port}/checkout"
        cmd = [
            str(CHROME),
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            f"--user-data-dir={prof_dir}",
            "--host-resolver-rules=MAP *.test 127.0.0.1",
            "--virtual-time-budget=5000",
            "--dump-dom",
            url,
        ]
        print(f"[1/4] Crawling Layer 1 synthetic site: {url}", flush=True)
        subprocess.run(cmd, cwd=args.work_dir, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=45)
    finally:
        srv.terminate()
        srv.wait(timeout=5)

    # Combine all vv8-*.log files (main frame + widget.paymap.test iframe!)
    logs = sorted(glob.glob(str(args.work_dir / "vv8-*.log")))
    if not logs:
        print("ERROR: No vv8-*.log files generated!", file=sys.stderr)
        sys.exit(1)

    print(f"[2/4] Post-processing {len(logs)} VV8 log(s) with -aggs taint ...", flush=True)
    # Run post-processor on each log and merge flows
    merged_flows = []
    total_nodes = 0
    for idx, lg in enumerate(logs):
        out_p = args.work_dir / f"taint_{idx}.json"
        res = subprocess.run(
            [str(POSTPROC), "-aggs", "taint", "-output", "stdout", lg],
            capture_output=True,
            text=True,
            check=True,
        )
        # vv8-post-processor outputs pretty-printed JSON objects; decode sequentially
        dec = json.JSONDecoder()
        text = res.stdout
        pos = 0
        while pos < len(text):
            idx_b = text.find("[", pos)
            if idx_b == -1:
                break
            try:
                obj, end = dec.raw_decode(text, idx_b)
                pos = end
                if isinstance(obj, list) and len(obj) == 2 and obj[0] == "taint_report":
                    merged_flows.extend(obj[1].get("flows", []))
                    total_nodes += obj[1].get("summary", {}).get("total_taint_nodes", 0)
            except json.JSONDecodeError:
                pos = idx_b + 1
        out_p.write_text(res.stdout, encoding="utf-8")

    merged_report = args.work_dir / "layer1_taint_report.json"
    merged_report.write_text(
        json.dumps(["taint_report", {"summary": {"total_taint_nodes": total_nodes}, "flows": merged_flows}]),
        encoding="utf-8",
    )
    print(f"      Merged {len(merged_flows)} raw taint flows ({total_nodes} DAG nodes)", flush=True)

    # 3. Extract candidates + Tier 0 asymmetric gate
    cands_path = args.work_dir / "layer1_candidates.json"
    subprocess.run(
        [sys.executable, str(EXTRACT), str(merged_report), "--page-url", url, "--max-candidates", "40", "-o", str(cands_path)],
        check=True,
    )

    # 4. Run Escalation pipeline
    verdicts_path = args.work_dir / f"layer1_{args.mode}_results.json"
    print(f"[3/4] Running Text-LLM pipeline (--mode {args.mode}) ...", flush=True)
    subprocess.run(
        [
            sys.executable, str(ESCALATE),
            "--candidates", str(cands_path),
            "--mode", args.mode,
            "--model", args.model,
            "--max-flows", "40",
            "--out", str(verdicts_path),
        ],
        check=True,
    )

    # 5. Score against Layer 1 Ground Truth
    gt_data = json.loads((L1_DIR / "ground_truth.json").read_text(encoding="utf-8"))
    gt_by_path = {s["script_path"]: s for s in gt_data["scenarios"]}
    verdicts = json.loads(verdicts_path.read_text(encoding="utf-8"))
    cands_data = json.loads(cands_path.read_text(encoding="utf-8"))
    cand_by_id = {c["flow_id"]: c for c in cands_data["candidates"]}

    matched_rows = []
    seen_scenarios = set()
    for r in verdicts["results"]:
        c = cand_by_id[r["flow_id"]]
        path = urlparse(c["script_url"]).path
        if path not in gt_by_path:
            continue
        sc = gt_by_path[path]
        seen_scenarios.add(sc["id"])
        matched_rows.append(
            {
                "scenario_id": sc["id"],
                "difficulty": sc["difficulty"],
                "ground_truth": sc["label"],
                "flow_id": r["flow_id"],
                "script_host": r["script_host"],
                "sink_target": r["sink_target"],
                "tier0_decision": r["tier0"]["decision"],
                "tier0_label": r["tier0"]["label"],
                "final_verdict": r["final_verdict"],
                "final_source": r["final_source"],
                "llm_reasoning": r["llm"]["reasoning"] if r.get("llm") else r["tier0"]["reason"],
            }
        )

    matched_rows.sort(key=lambda x: x["scenario_id"])
    missing = sorted(set(s["id"] for s in gt_data["scenarios"]) - seen_scenarios)

    # Score Tier 0 alone (treating escalate as uncertain) vs Escalation final
    t0_metrics = compute_metrics([(r["ground_truth"], r["tier0_label"]) for r in matched_rows])
    esc_metrics = compute_metrics([(r["ground_truth"], r["final_verdict"]) for r in matched_rows])

    eval_out = {
        "benchmark": "layer1_synthetic",
        "mode": args.mode,
        "scenarios_total": len(gt_data["scenarios"]),
        "scenarios_captured": len(seen_scenarios),
        "scenarios_missing": missing,
        "tier0_only_metrics": t0_metrics,
        "escalation_metrics": esc_metrics,
        "usage": verdicts["usage"],
        "timing": verdicts["timing"],
        "rows": matched_rows,
    }
    eval_path = args.work_dir / "layer1_eval.json"
    eval_path.write_text(json.dumps(eval_out, indent=2), encoding="utf-8")

    print(f"\n[4/4] LAYER 1 GROUND-TRUTH EVALUATION ({len(seen_scenarios)}/{len(gt_data['scenarios'])} scenarios captured; missing={missing})")
    print(f"  Tier 0 Only : {t0_metrics}")
    print(f"  Escalation  : {esc_metrics}")
    print(f"  Saved report: {eval_path}")


if __name__ == "__main__":
    main()
