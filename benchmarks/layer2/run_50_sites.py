#!/usr/bin/env python3
"""
50-Site Diverse Benchmark Orchestrator & Live Terminal Dashboard.

Runs end-to-end across 50 balanced websites (news, ecommerce, tech/saas, docs/gov/edu, media):
  Phase 1: Parallel VV8 Taint Chromium Crawl + Go `-aggs taint` + Tier 0 Asymmetric Gate
  Phase 2: Cross-Site Flow Deduplication + Layer 2 Multi-List GT (EasyPrivacy + EasyList + Disconnect)
  Phase 3: Classical ML Baseline (5-fold Stratified CV Gradient-Boosted Decision Stumps on VV8 features)
  Phase 4: Text-Only LLM Escalation (concise 1-sentence reasoning, KV-cache reuse, resumable cache)

Usage:
  python3 benchmarks/layer2/run_50_sites.py --workers 4 --model qwen2.5vl:7b --resume
  python3 benchmarks/layer2/run_50_sites.py --limit 10 --workers 4   # quick 10-site run
"""

import argparse
import concurrent.futures
import glob
import json
import math
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

import numpy as np

REPO = Path("/home/azafar2/visiblev8-tracker")
CHROME = REPO / "builder/build/156.0.8078.79/src/out/Release/chrome"
POSTPROC = REPO / "post-processor/vv8-post-processor"
L2_DIR = REPO / "benchmarks/layer2"
LISTS_DIR = L2_DIR / "lists"

sys.path.insert(0, str(REPO / "tools"))
sys.path.insert(0, str(L2_DIR))
import extract_candidates as ec
import tag_ground_truth as l2

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
CYAN = "\033[36m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
RED = "\033[31m"
MAGENTA = "\033[35m"

COST_7B_IN = 0.10
COST_7B_OUT = 0.20
COST_32B_IN = 0.40
COST_32B_OUT = 0.80

IS_TTY = sys.stdout.isatty()


def fmt_v(v: str, w: int = 10) -> str:
    if v == "tracking":
        return f"{YELLOW}{BOLD}{v:<{w}}{RESET}"
    if v == "functional":
        return f"{GREEN}{v:<{w}}{RESET}"
    if v in ("uncertain", "ambiguous"):
        return f"{MAGENTA}{v:<{w}}{RESET}"
    return f"{DIM}{v:<{w}}{RESET}"


def fmt_eta(sec: float) -> str:
    if sec <= 0 or math.isinf(sec) or math.isnan(sec):
        return "--"
    m, s = divmod(int(sec), 60)
    h, m = divmod(m, 60)
    if h:
        return f"{h}h{m:02d}m"
    if m:
        return f"{m}m{s:02d}s"
    return f"{s}s"


# ---------------------------------------------------------------------------
# Phase 1: Single-Site Crawl + VV8 Taint Post-Processing
# ---------------------------------------------------------------------------
def crawl_one_site(site: dict, sites_dir: Path, budget_ms: int, resume: bool) -> dict:
    sid = site["id"]
    url = site["url"]
    cat = site["category"]
    host = urlparse(url).netloc
    sdir = sites_dir / sid
    cands_file = sdir / "candidates.json"

    if resume and cands_file.exists():
        try:
            d = json.loads(cands_file.read_text(encoding="utf-8"))
            cands = d.get("candidates", [])
            t0_sum = {"auto_tracking": 0, "auto_functional": 0, "escalate": 0}
            for c in cands:
                c["tier0"] = ec.tier0_gate(c)
                t0_sum[c["tier0"]["decision"]] += 1
            return {
                "id": sid, "category": cat, "url": url, "host": host,
                "status": "CACHED", "wall_sec": 0.0,
                "raw_flows": d.get("raw_total_flows", 0),
                "dag_nodes": d.get("raw_total_dag_nodes", 0),
                "candidates": cands,
                "tier0_summary": t0_sum,
            }
        except Exception:
            pass

    if sdir.exists():
        shutil.rmtree(sdir)
    prof = sdir / "profile"
    prof.mkdir(parents=True)

    t0 = time.monotonic()
    cmd = [
        str(CHROME),
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        f"--user-data-dir={prof}",
        f"--virtual-time-budget={budget_ms}",
        "--dump-dom",
        url,
    ]
    status = "OK"
    try:
        subprocess.run(cmd, cwd=sdir, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=40)
    except subprocess.TimeoutExpired:
        status = "TIMEOUT"
    except Exception:
        status = "ERR"

    logs = sorted(glob.glob(str(sdir / "vv8-*.log")))
    merged_flows = []
    total_nodes = 0
    for lg in logs:
        try:
            res = subprocess.run(
                [str(POSTPROC), "-aggs", "taint", "-output", "stdout", lg],
                capture_output=True, text=True, timeout=30,
            )
            dec = json.JSONDecoder()
            text = res.stdout
            pos = 0
            while pos < len(text):
                i = text.find("[", pos)
                if i == -1:
                    break
                try:
                    obj, end = dec.raw_decode(text, i)
                    pos = end
                    if isinstance(obj, list) and len(obj) == 2 and obj[0] == "taint_report":
                        merged_flows.extend(obj[1].get("flows", []))
                        total_nodes += obj[1].get("summary", {}).get("total_taint_nodes", 0)
                except json.JSONDecodeError:
                    pos = i + 1
        except Exception:
            continue

    # Clean up large raw vv8 logs & profile dir to save disk space
    shutil.rmtree(prof, ignore_errors=True)
    for lg in logs:
        try:
            os.remove(lg)
        except OSError:
            pass

    if not merged_flows:
        status = "NO_FLOWS" if status == "OK" else status
        out_cands = {
            "page_url": url, "page_host": host,
            "raw_total_flows": 0, "raw_total_dag_nodes": total_nodes,
            "deduplicated_candidates": 0,
            "tier0_summary": {"auto_tracking": 0, "auto_functional": 0, "escalate": 0},
            "candidates": [],
        }
    else:
        rep_path = sdir / "taint_report.json"
        rep_path.write_text(
            json.dumps(["taint_report", {"summary": {"total_taint_nodes": total_nodes}, "flows": merged_flows}]),
            encoding="utf-8",
        )
        out_cands = ec.extract_candidates(rep_path, url, max_candidates=25)
        try:
            os.remove(rep_path)
        except OSError:
            pass

    cands_file.write_text(json.dumps(out_cands, indent=2), encoding="utf-8")
    wall = round(time.monotonic() - t0, 1)
    return {
        "id": sid, "category": cat, "url": url, "host": host,
        "status": status, "wall_sec": wall,
        "raw_flows": out_cands["raw_total_flows"],
        "dag_nodes": out_cands["raw_total_dag_nodes"],
        "candidates": out_cands["candidates"],
        "tier0_summary": out_cands["tier0_summary"],
    }


# ---------------------------------------------------------------------------
# Phase 3: Pure-NumPy 5-Fold CV Gradient-Boosted Decision Stumps (ML Baseline)
# ---------------------------------------------------------------------------
def extract_ml_features(u: dict) -> list[float]:
    roots = u["root_sources"]
    sink = u["sink_target"]
    sv = u["sink_value"]
    return [
        1.0 if u["script_party"] == "third_party" else 0.0,
        1.0 if u["script_party"] == "same_entity" else 0.0,
        1.0 if u["dest_party"] == "third_party" else 0.0,
        1.0 if u["sink_category"] == "network" else 0.0,
        1.0 if u["sink_category"] == "storage" else 0.0,
        1.0 if u["sink_category"] == "cross_frame" else 0.0,
        1.0 if "sendBeacon" in sink else 0.0,
        1.0 if "Image.src" in sink else 0.0,
        1.0 if "HTMLScriptElement.src" in sink else 0.0,
        1.0 if "cookie" in sink else 0.0,
        1.0 if "setItem" in sink else 0.0,
        float(len(roots)),
        float(len(u["transforms"])),
        1.0 if any(any(t in r for t in ec.FP_SOURCE_TOKENS) for r in roots) else 0.0,
        1.0 if any("HTMLDocument.cookie" in r for r in roots) else 0.0,
        1.0 if any("getItem" in r or "Storage" in r for r in roots) else 0.0,
        1.0 if any("Location." in r for r in roots) else 0.0,
        1.0 if sv.startswith("data:") else 0.0,
        1.0 if bool(ec.EXPLICIT_TRACKING_PAYLOAD_RE.search(sv)) else 0.0,
        math.log1p(float(len(sv))),
        math.log1p(float(u["occurrences"])),
        math.log1p(float(u["site_count"])),
    ]


def fit_gbdt_stumps(X: np.ndarray, y: np.ndarray, n_estimators: int = 40, lr: float = 0.25):
    """Lightweight binary Gradient-Boosted Decision Stumps in pure NumPy."""
    p0 = np.clip(np.mean(y), 1e-4, 1.0 - 1e-4)
    base_logit = float(np.log(p0 / (1.0 - p0)))
    F = np.full(len(y), base_logit, dtype=np.float64)
    stumps = []
    n_feat = X.shape[1]

    for _ in range(n_estimators):
        probs = 1.0 / (1.0 + np.exp(-np.clip(F, -15.0, 15.0)))
        resid = y - probs
        best_loss = float("inf")
        best_stump = None

        for j in range(n_feat):
            col = X[:, j]
            vals = np.unique(col)
            if len(vals) <= 1:
                continue
            thresholds = (vals[:-1] + vals[1:]) * 0.5
            if len(thresholds) > 12:
                thresholds = np.quantile(col, np.linspace(0.1, 0.9, 10))
            for th in thresholds:
                left = col <= th
                right = ~left
                if not np.any(left) or not np.any(right):
                    continue
                l_val = float(np.mean(resid[left]))
                r_val = float(np.mean(resid[right]))
                pred = np.where(left, l_val, r_val)
                loss = float(np.mean((resid - pred) ** 2))
                if loss < best_loss:
                    best_loss = loss
                    best_stump = (j, float(th), l_val, r_val)

        if best_stump is None:
            break
        j, th, l_val, r_val = best_stump
        F += lr * np.where(X[:, j] <= th, l_val, r_val)
        stumps.append(best_stump)
    return base_logit, stumps, lr


def predict_gbdt_stumps(model_tuple, X: np.ndarray) -> np.ndarray:
    base_logit, stumps, lr = model_tuple
    F = np.full(X.shape[0], base_logit, dtype=np.float64)
    for j, th, l_val, r_val in stumps:
        F += lr * np.where(X[:, j] <= th, l_val, r_val)
    return 1.0 / (1.0 + np.exp(-np.clip(F, -15.0, 15.0)))


def run_5fold_ml(unique_flows: list[dict]) -> tuple[dict, list[str]]:
    """Runs 5-fold stratified CV on VV8 structural features against Layer 2 GT."""
    if len(unique_flows) < 10:
        return {"TP": 0, "FP": 0, "TN": 0, "FN": 0, "precision": 0.0, "recall": 0.0, "f1": 0.0, "fpr": 0.0, "fnr": 0.0}, ["uncertain"] * len(unique_flows)

    X = np.array([extract_ml_features(u) for u in unique_flows], dtype=np.float64)
    y = np.array([1.0 if u["layer2_gt"] == "tracking" else 0.0 for u in unique_flows], dtype=np.float64)

    if len(np.unique(y)) < 2:
        preds = ["tracking" if y[0] == 1.0 else "functional"] * len(unique_flows)
        return l2.compute_metrics([(u["layer2_gt"], p) for u, p in zip(unique_flows, preds)]), preds

    # Stratified 5-fold indices (deterministic seed)
    rng = np.random.default_rng(42)
    pos_idx = rng.permutation(np.where(y == 1.0)[0])
    neg_idx = rng.permutation(np.where(y == 0.0)[0])
    k = min(5, len(pos_idx), len(neg_idx))
    k = max(k, 2)

    oof_probs = np.zeros(len(y), dtype=np.float64)
    for fold in range(k):
        val_p = pos_idx[fold::k]
        val_n = neg_idx[fold::k]
        val_idx = np.concatenate([val_p, val_n])
        mask = np.ones(len(y), dtype=bool)
        mask[val_idx] = False
        m = fit_gbdt_stumps(X[mask], y[mask])
        oof_probs[val_idx] = predict_gbdt_stumps(m, X[val_idx])

    preds = ["tracking" if p >= 0.5 else "functional" for p in oof_probs]
    metrics = l2.compute_metrics([(u["layer2_gt"], p) for u, p in zip(unique_flows, preds)])
    return metrics, preds


# ---------------------------------------------------------------------------
# Phase 4: Concise Single-Flow Text-LLM Call (KV-Cache Reused)
# ---------------------------------------------------------------------------
def call_llm_concise(endpoint: str, model: str, system_prompt: str, u: dict, on_token=None) -> dict:
    compact = {
        "flow_id": u["uid"],
        "sample_page": u["sample_page"],
        "seen_on_sites": u["site_count"],
        "script_host": u["script_host"],
        "script_url": u["script_url"],
        "script_party": u["script_party"],
        "sink_category": u["sink_category"],
        "sink_target": u["sink_target"],
        "dest_host": u["dest_host"],
        "dest_party": u["dest_party"],
        "root_sources": u["root_sources"],
        "transforms": u["transforms"],
        "sink_value": u["sink_value"],
    }
    user_msg = (
        "Classify this VisibleV8 taint flow. Keep reasoning to ONE short sentence (<20 words). "
        "Return ONLY valid JSON.\n" + json.dumps(compact, separators=(",", ":"))
    )
    payload = {
        "model": model,
        "stream": True,
        "format": "json",
        "think": False,
        "keep_alive": "15m",
        "options": {"temperature": 0.0, "num_ctx": 4096, "num_predict": 160},
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_msg},
        ],
    }
    req = urllib.request.Request(
        f"{endpoint.rstrip('/')}/api/chat",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    t0 = time.monotonic()
    first_t = None
    chunks = []
    in_tok = out_tok = 0
    with urllib.request.urlopen(req, timeout=300) as resp:
        for raw in resp:
            line = raw.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            tok = ev.get("message", {}).get("content", "")
            if tok:
                if first_t is None:
                    first_t = time.monotonic()
                chunks.append(tok)
                if on_token:
                    on_token("".join(chunks))
            if ev.get("done"):
                in_tok = ev.get("prompt_eval_count", 0)
                out_tok = ev.get("eval_count", 0)
                break
    t1 = time.monotonic()
    raw_txt = "".join(chunks).strip()
    try:
        parsed = json.loads(raw_txt)
    except json.JSONDecodeError:
        parsed = {"verdict": "uncertain", "category": "parse_error", "confidence": 0.0, "reasoning": raw_txt[:80]}
    return {
        "verdict": parsed.get("verdict", "uncertain"),
        "category": parsed.get("category", "other"),
        "confidence": float(parsed.get("confidence", 0.0)),
        "reasoning": str(parsed.get("reasoning", "")),
        "in_tok": in_tok,
        "out_tok": out_tok,
        "sec": round(t1 - t0, 2),
    }


# ---------------------------------------------------------------------------
# Live ANSI Dashboards
# ---------------------------------------------------------------------------
def render_crawl_tui(done_sites: list[dict], total: int, active: list[str], elapsed: float):
    if not IS_TTY:
        return
    sys.stdout.write("\033[2J\033[H")
    bar_w = 32
    pct = len(done_sites) / total if total else 1.0
    bar = "█" * int(pct * bar_w) + "░" * (bar_w - int(pct * bar_w))
    rate = len(done_sites) / elapsed if elapsed > 1 else 0.0
    eta = (total - len(done_sites)) / rate if rate > 0 else 0.0

    tot_raw = sum(s["raw_flows"] for s in done_sites)
    tot_cands = sum(len(s["candidates"]) for s in done_sites)
    tot_t0_tr = sum(s["tier0_summary"]["auto_tracking"] for s in done_sites)
    tot_t0_fn = sum(s["tier0_summary"]["auto_functional"] for s in done_sites)
    tot_esc = sum(s["tier0_summary"]["escalate"] for s in done_sites)

    print(f"{BOLD}{CYAN}╔══════════════════════════════════════════════════════════════════════════════════════════════════╗{RESET}")
    print(f"{BOLD}{CYAN}║  VisibleV8 50-Site Benchmark Dashboard  —  [PHASE 1/4: PARALLEL VV8 TAINT CRAWL]                 ║{RESET}")
    print(f"{BOLD}{CYAN}╚══════════════════════════════════════════════════════════════════════════════════════════════════╝{RESET}")
    print(f"  {BOLD}Crawl:{RESET} [{GREEN}{bar}{RESET}] {len(done_sites)}/{total} ({pct*100:4.0f}%)   {BOLD}Elapsed:{RESET} {elapsed:.0f}s   {BOLD}ETA:{RESET} {fmt_eta(eta)}")
    print(f"  {BOLD}Totals:{RESET} RawFlows={tot_raw:,} | Cands={tot_cands} (T0:track={YELLOW}{tot_t0_tr}{RESET}, T0:func={GREEN}{tot_t0_fn}{RESET}, Escalate={CYAN}{tot_esc}{RESET})")
    print(f"  {BOLD}Active Workers:{RESET} {DIM}{', '.join(active[:4]) or 'idle'}{RESET}")
    print(f"{DIM}{'─'*100}{RESET}")
    print(f"  {BOLD}{'ID':<4} {'Category':<12} {'Host':<28} {'Status':<8} {'Time':<6} {'Raw':<7} {'Cands':<6} {'T0:Tr':<6} {'Esc':<5}{RESET}")
    for s in done_sites[-14:]:
        st_col = GREEN if s["status"] in ("OK", "CACHED") else YELLOW
        print(
            f"  {s['id']:<4} {s['category']:<12} {s['host'][:27]:<28} "
            f"{st_col}{s['status']:<8}{RESET} {s['wall_sec']:<6.1f} {s['raw_flows']:<7} "
            f"{len(s['candidates']):<6} {s['tier0_summary']['auto_tracking']:<6} {s['tier0_summary']['escalate']:<5}"
        )
    sys.stdout.flush()


def render_llm_tui(
    n_sites: int,
    total_cands_raw: int,
    unique_flows: list[dict],
    t0_metrics: dict,
    ml_metrics: dict,
    esc_metrics: dict,
    blindspots: int,
    llm_done: int,
    llm_total: int,
    active_uid: str,
    live_stream: str,
    in_tok: int,
    out_tok: int,
    elapsed: float,
    recent_judged: list[dict],
    model: str,
):
    if not IS_TTY:
        return
    sys.stdout.write("\033[2J\033[H")
    bar_w = 30
    pct = llm_done / llm_total if llm_total else 1.0
    bar = "█" * int(pct * bar_w) + "░" * (bar_w - int(pct * bar_w))
    rate = llm_done / elapsed if elapsed > 1 and llm_done > 0 else 0.0
    eta = (llm_total - llm_done) / rate if rate > 0 else 0.0
    tok_s = out_tok / elapsed if elapsed > 0 else 0.0
    c7 = (in_tok * COST_7B_IN + out_tok * COST_7B_OUT) / 1e6
    c32 = (in_tok * COST_32B_IN + out_tok * COST_32B_OUT) / 1e6
    dedup_pct = (1.0 - len(unique_flows) / max(1, total_cands_raw)) * 100.0

    print(f"{BOLD}{CYAN}╔══════════════════════════════════════════════════════════════════════════════════════════════════╗{RESET}")
    print(f"{BOLD}{CYAN}║  VisibleV8 50-Site Benchmark Dashboard  —  [PHASE 4/4: TEXT-LLM ESCALATION vs ML vs TIER 0]      ║{RESET}")
    print(f"{BOLD}{CYAN}╚══════════════════════════════════════════════════════════════════════════════════════════════════╝{RESET}")
    print(f"  {BOLD}Sites:{RESET} {n_sites}   {BOLD}Cross-Site Dedup:{RESET} {total_cands_raw} → {len(unique_flows)} unique ({GREEN}-{dedup_pct:.0f}%{RESET})   {BOLD}Model:{RESET} {model}")
    print(f"  {BOLD}LLM Progress:{RESET} [{GREEN}{bar}{RESET}] {llm_done}/{llm_total} ({pct*100:4.0f}%)   {BOLD}Elapsed:{RESET} {elapsed:.0f}s   {BOLD}ETA:{RESET} {fmt_eta(eta)}")
    print(f"  {BOLD}Tokens:{RESET} {in_tok:,} in / {out_tok:,} out ({tok_s:.1f} tok/s)   {BOLD}API Equiv:{RESET} 7B=${c7:.4f} | 32B=${c32:.4f} | Local=$0.00")
    print(f"{DIM}{'─'*100}{RESET}")
    print(f"  {BOLD}LIVE SCORECARD vs Layer 2 Tracker GT (EasyPrivacy + Disconnect):{RESET}")
    print(
        f"    Tier 0 Only   : P={t0_metrics['precision']:.3f}  R={t0_metrics['recall']:.3f}  F1={t0_metrics['f1']:.3f}  "
        f"FPR={t0_metrics['fpr']:.3f}  (auto={t0_metrics['TP']+t0_metrics['FP']+t0_metrics['TN']+t0_metrics['FN']}, esc={t0_metrics['uncertain']})"
    )
    print(
        f"    ML (5-fold CV): P={ml_metrics['precision']:.3f}  R={ml_metrics['recall']:.3f}  F1={ml_metrics['f1']:.3f}  "
        f"FPR={ml_metrics['fpr']:.3f}  (TP={ml_metrics['TP']} FP={ml_metrics['FP']} TN={ml_metrics['TN']} FN={ml_metrics['FN']})"
    )
    print(
        f"    {BOLD}Escalation{RESET}    : {BOLD}P={esc_metrics['precision']:.3f}  R={esc_metrics['recall']:.3f}  F1={esc_metrics['f1']:.3f}{RESET}  "
        f"FPR={esc_metrics['fpr']:.3f}  | {YELLOW}Unlisted Blindspots Caught: {blindspots}{RESET}"
    )
    print(f"{DIM}{'─'*100}{RESET}")
    print(f"  {BOLD}{'UID':<5} {'Sites':<5} {'Party':<11} {'Script Host':<26} {'Sink':<12} {'L2 GT':<11} {'ML':<11} {'LLM':<11} {'Tag'}{RESET}")
    for u in recent_judged[-12:]:
        tag = f"{GREEN}MATCH{RESET}" if u["final_verdict"] == u["layer2_gt"] else (
            f"{YELLOW}BLINDSPOT?{RESET}" if (u["layer2_gt"] == "functional" and u["final_verdict"] == "tracking") else f"{RED}MISS{RESET}"
        )
        print(
            f"  {u['uid']:<5} {u['site_count']:<5} {u['script_party']:<11} {u['script_host'][:25]:<26} "
            f"{u['sink_target'][:11]:<12} {fmt_v(u['layer2_gt'], 11)} {fmt_v(u['ml_pred'], 11)} "
            f"{fmt_v(u['final_verdict'], 11)} {tag}"
        )
    if live_stream:
        print(f"{DIM}{'─'*100}{RESET}")
        print(f"  {BOLD}Live LLM ({active_uid}):{RESET} {DIM}{live_stream[-155:].replace(chr(10), ' ')}{RESET}")
    sys.stdout.flush()


# ---------------------------------------------------------------------------
# Main Orchestrator
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="50-Site VV8 Taint + ML + Text-LLM Escalation Benchmark")
    parser.add_argument("--sites", type=Path, default=L2_DIR / "sites_50.json")
    parser.add_argument("--work-dir", type=Path, default=Path("/tmp/vv8_50sites"))
    parser.add_argument("--limit", type=int, default=50, help="Number of sites to run (default: 50)")
    parser.add_argument("--workers", type=int, default=4, help="Parallel headless Chromium workers")
    parser.add_argument("--budget-ms", type=int, default=6000, help="Virtual time budget per page load (ms)")
    parser.add_argument("--model", default="qwen2.5vl:7b", help="Local Ollama model name (text-only mode)")
    parser.add_argument("--endpoint", default="http://127.0.0.1:11434")
    parser.add_argument("--resume", action="store_true", help="Resume from cached crawls and LLM verdicts")
    parser.add_argument("--skip-llm", action="store_true", help="Run Phases 1-3 only (Crawl + L2 + ML, ~4 min)")
    args = parser.parse_args()

    sites_all = json.loads(args.sites.read_text(encoding="utf-8"))["sites"][: args.limit]
    sites_dir = args.work_dir / "sites"
    sites_dir.mkdir(parents=True, exist_ok=True)
    safe_model = args.model.replace(":", "_").replace("/", "_")
    llm_cache_path = args.work_dir / f"llm_cache_{safe_model}.json"
    llm_cache = json.loads(llm_cache_path.read_text(encoding="utf-8")) if (args.resume and llm_cache_path.exists()) else {}

    # --- PHASE 1: Parallel VV8 Taint Crawl ---
    t_crawl = time.monotonic()
    done_sites = []
    active = []
    lock = threading.Lock()

    if not IS_TTY:
        print(f"[PHASE 1/4] Crawling {len(sites_all)} sites with {args.workers} VV8 Chromium workers...", flush=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        fut_to_site = {}
        for s in sites_all:
            with lock:
                active.append(urlparse(s["url"]).netloc)
            fut = pool.submit(crawl_one_site, s, sites_dir, args.budget_ms, args.resume)
            fut_to_site[fut] = s

        for fut in concurrent.futures.as_completed(fut_to_site):
            s = fut_to_site[fut]
            res = fut.result()
            with lock:
                h = urlparse(s["url"]).netloc
                if h in active:
                    active.remove(h)
                done_sites.append(res)
            if IS_TTY:
                render_crawl_tui(done_sites, len(sites_all), active, time.monotonic() - t_crawl)
            else:
                print(
                    f"  [{len(done_sites):>2}/{len(sites_all)}] {res['id']} {res['host']:<28} "
                    f"{res['status']:<8} {res['wall_sec']:4.1f}s | raw={res['raw_flows']:<6} cands={len(res['candidates']):<2} "
                    f"esc={res['tier0_summary']['escalate']}",
                    flush=True,
                )

    # --- PHASE 2: Cross-Site Deduplication + Layer 2 Tracker Ground Truth ---
    ep_blk, ep_exc, ep_paths = l2.load_abp_rules(LISTS_DIR / "easyprivacy.txt")
    dc_set = set(l2.load_disconnect_domains(LISTS_DIR / "disconnect_services.json").keys())

    total_cands_raw = 0
    dedup_map = {}
    for s in done_sites:
        for c in s["candidates"]:
            total_cands_raw += 1
            sbase = c["script_url"].split("?")[0] if c["script_url"] else c["script_host"]
            key = f"{sbase}|{c['sink_target']}|{c['dest_host']}"
            if key not in dedup_map:
                hosts = [h for h in (c["script_host"], c["dest_host"]) if h and h != "inline"]
                urls = [u for u in (c["script_url"], c["sink_value"]) if u and u.startswith("http")]
                matched = []
                if any(l2.host_matches_domain_set(h, ep_blk) and not l2.host_matches_domain_set(h, ep_exc) for h in hosts) or l2.url_matches_path_rules(urls, ep_paths):
                    matched.append("easyprivacy")
                if any(l2.host_matches_domain_set(h, dc_set) for h in hosts):
                    matched.append("disconnect")

                dedup_map[key] = {
                    "key": key,
                    "sample_page": s["url"],
                    "sites": {s["id"]},
                    "script_host": c["script_host"],
                    "script_url": c["script_url"],
                    "script_party": c["script_party"],
                    "sink_category": c["sink_category"],
                    "sink_target": c["sink_target"],
                    "dest_host": c["dest_host"],
                    "dest_party": c["dest_party"],
                    "root_sources": c["root_sources"],
                    "transforms": c["transforms"],
                    "sink_value": c["sink_value"],
                    "occurrences": c["occurrences"],
                    "tier0": c["tier0"],
                    "matched_lists": matched,
                    "layer2_gt": "tracking" if matched else "functional",
                }
            else:
                dedup_map[key]["sites"].add(s["id"])
                dedup_map[key]["occurrences"] += c["occurrences"]

    unique_flows = []
    for idx, u in enumerate(sorted(dedup_map.values(), key=lambda x: (-len(x["sites"]), -x["occurrences"])), start=1):
        u["uid"] = f"u{idx}"
        u["site_count"] = len(u["sites"])
        u["sites"] = sorted(u["sites"])
        u["final_verdict"] = u["tier0"]["label"] if u["tier0"]["decision"] != "escalate" else "pending"
        u["final_source"] = "tier0" if u["tier0"]["decision"] != "escalate" else "pending"
        u["llm"] = None
        unique_flows.append(u)

    # --- PHASE 3: Classical ML Baseline (5-Fold CV GBDT) ---
    t0_metrics = l2.compute_metrics([(u["layer2_gt"], u["tier0"]["label"]) for u in unique_flows])
    ml_metrics, ml_preds = run_5fold_ml(unique_flows)
    for u, mp in zip(unique_flows, ml_preds):
        u["ml_pred"] = mp

    to_escalate = [u for u in unique_flows if u["tier0"]["decision"] == "escalate"]
    if not IS_TTY:
        print(
            f"[PHASE 2-3] Cross-site dedup: {total_cands_raw} -> {len(unique_flows)} unique flows "
            f"(T0 auto={len(unique_flows)-len(to_escalate)}, escalate={len(to_escalate)})",
            flush=True,
        )
        print(f"  Tier 0 Only : {t0_metrics}", flush=True)
        print(f"  ML 5-fold CV: {ml_metrics}", flush=True)

    # --- PHASE 4: Text-LLM Escalation ---
    policy_text = (REPO / "docs/TRACKER_POLICY.md").read_text(encoding="utf-8")
    t_llm = time.monotonic()
    in_tok = out_tok = 0
    llm_done = 0
    recent_judged = []

    if not args.skip_llm:
        for u in to_escalate:
            if u["key"] in llm_cache:
                res = llm_cache[u["key"]]
                u["llm"] = res
                u["final_verdict"] = res["verdict"]
                u["final_source"] = "llm_cached"
                llm_done += 1
                recent_judged.append(u)
                continue

            last_r = [0.0]

            def cur_esc_metrics():
                resolved = [x for x in unique_flows if x["final_verdict"] != "pending"]
                m = l2.compute_metrics([(x["layer2_gt"], x["final_verdict"]) for x in resolved])
                bs = sum(1 for x in resolved if x["layer2_gt"] == "functional" and x["final_verdict"] == "tracking")
                return m, bs

            def on_tok(buf):
                now = time.monotonic()
                if IS_TTY and now - last_r[0] >= 0.2:
                    last_r[0] = now
                    em, bs = cur_esc_metrics()
                    render_llm_tui(
                        len(done_sites), total_cands_raw, unique_flows, t0_metrics, ml_metrics, em, bs,
                        llm_done, len(to_escalate), u["uid"], buf, in_tok, out_tok, now - t_llm, recent_judged, args.model,
                    )

            em, bs = cur_esc_metrics()
            render_llm_tui(
                len(done_sites), total_cands_raw, unique_flows, t0_metrics, ml_metrics, em, bs,
                llm_done, len(to_escalate), u["uid"], "", in_tok, out_tok, time.monotonic() - t_llm, recent_judged, args.model,
            )

            res = call_llm_concise(args.endpoint, args.model, policy_text, u, on_token=on_tok)
            in_tok += res["in_tok"]
            out_tok += res["out_tok"]
            u["llm"] = res
            u["final_verdict"] = res["verdict"]
            u["final_source"] = "llm"
            llm_done += 1
            recent_judged.append(u)
            llm_cache[u["key"]] = res
            llm_cache_path.write_text(json.dumps(llm_cache, indent=2), encoding="utf-8")

            if not IS_TTY:
                print(
                    f"  [LLM {llm_done:>3}/{len(to_escalate)}] {u['uid']:<4} ({u['site_count']} sites) "
                    f"{u['script_host'][:26]:<26} L2={u['layer2_gt']:<10} ML={u['ml_pred']:<10} "
                    f"LLM={res['verdict']:<10} [{res['sec']:.1f}s]",
                    flush=True,
                )

    final_resolved = [x for x in unique_flows if x["final_verdict"] != "pending"]
    esc_metrics = l2.compute_metrics([(x["layer2_gt"], x["final_verdict"]) for x in final_resolved])
    blindspots = [x for x in final_resolved if x["layer2_gt"] == "functional" and x["final_verdict"] == "tracking"]

    if IS_TTY and not args.skip_llm:
        render_llm_tui(
            len(done_sites), total_cands_raw, unique_flows, t0_metrics, ml_metrics, esc_metrics, len(blindspots),
            llm_done, len(to_escalate), "DONE", "", in_tok, out_tok, time.monotonic() - t_llm, recent_judged, args.model,
        )

    summary = {
        "sites_attempted": len(sites_all),
        "sites_with_flows": sum(1 for s in done_sites if s["raw_flows"] > 0),
        "total_candidates_before_dedup": total_cands_raw,
        "unique_flows_after_dedup": len(unique_flows),
        "escalated_to_llm": len(to_escalate),
        "tier0_only_metrics": t0_metrics,
        "ml_5fold_cv_metrics": ml_metrics,
        "escalation_metrics": esc_metrics,
        "unlisted_blindspots_caught": len(blindspots),
        "usage": {
            "prompt_tokens": in_tok,
            "completion_tokens": out_tok,
            "api_cost_7b_usd": round((in_tok * COST_7B_IN + out_tok * COST_7B_OUT) / 1e6, 5),
            "api_cost_32b_usd": round((in_tok * COST_32B_IN + out_tok * COST_32B_OUT) / 1e6, 5),
        },
        "site_stats": [{k: v for k, v in s.items() if k != "candidates"} for s in done_sites],
        "unique_flows": unique_flows,
    }
    report_path = args.work_dir / f"benchmark_50sites_{safe_model}.json"
    report_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(f"\n[COMPLETE] Saved full report -> {report_path}")
    print(f"  Tier 0 Only : {t0_metrics}")
    print(f"  ML 5-fold CV: {ml_metrics}")
    print(f"  Escalation  : {esc_metrics} | Unlisted Blindspots Flagged: {len(blindspots)}")


if __name__ == "__main__":
    main()
