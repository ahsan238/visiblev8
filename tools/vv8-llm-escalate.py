#!/usr/bin/env python3
"""
VisibleV8 + Text-LLM Asymmetric Escalation Judge & Live Terminal Dashboard.

Two modes:
  --mode escalate (default):
      Tier 0 resolves high-confidence `auto_tracking` and provably inert
      `auto_functional` flows in <1ms; ONLY `escalate` flows are sent to
      the local Text-LLM judge (1 flow per call, KV-cache reused).
  --mode all (Offline Teacher audit):
      Sends ALL deduplicated candidate flows to the Text-LLM judge so you
      can directly audit Tier 0's decisions and check for missed trackers.

Usage:
  python3 tools/vv8-llm-escalate.py \
    --candidates /tmp/vv8_live_crawl/guardian_candidates.json \
    --mode escalate \
    --model qwen2.5vl:7b \
    --out /tmp/vv8_live_crawl/guardian_escalate_results.json
"""

import argparse
import json
import sys
import time
import urllib.request
from pathlib import Path

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
CYAN = "\033[36m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
RED = "\033[31m"
MAGENTA = "\033[35m"

# Cloud API reference pricing (USD per 1M tokens)
COST_7B_IN = 0.10
COST_7B_OUT = 0.20
COST_32B_IN = 0.40
COST_32B_OUT = 0.80

IS_TTY = sys.stdout.isatty()


def fmt_verdict(v: str, width: int = 11) -> str:
    if v == "tracking":
        return f"{YELLOW}{BOLD}{v:<{width}}{RESET}"
    if v == "functional":
        return f"{GREEN}{v:<{width}}{RESET}"
    if v == "uncertain":
        return f"{MAGENTA}{v:<{width}}{RESET}"
    if v == "escalate" or v == "ambiguous":
        return f"{CYAN}{v:<{width}}{RESET}"
    return f"{DIM}{v:<{width}}{RESET}"


def call_ollama_single_flow(
    endpoint: str,
    model: str,
    system_prompt: str,
    page_url: str,
    cand: dict,
    on_token=None,
) -> dict:
    """Streams a single text-only flow verdict from Ollama /api/chat (no images)."""
    compact_flow = {
        "flow_id": cand["flow_id"],
        "page_url": page_url,
        "script_host": cand["script_host"],
        "script_url": cand["script_url"],
        "script_party": cand["script_party"],
        "sink_category": cand["sink_category"],
        "sink_target": cand["sink_target"],
        "dest_host": cand["dest_host"],
        "dest_party": cand["dest_party"],
        "root_sources": cand["root_sources"],
        "transforms": cand["transforms"],
        "sink_value": cand["sink_value"],
        "occurrences": cand["occurrences"],
    }

    user_msg = (
        "Classify this single VisibleV8 taint flow according to the policy. "
        "Return ONLY one valid JSON object.\n"
        + json.dumps(compact_flow, separators=(",", ":"))
    )

    payload = {
        "model": model,
        "stream": True,
        "format": "json",
        "keep_alive": "10m",
        "options": {
            "temperature": 0.0,
            "num_ctx": 4096,
            "num_predict": 220,
        },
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
    first_tok_t = None
    chunks = []
    prompt_tokens = 0
    completion_tokens = 0

    with urllib.request.urlopen(req, timeout=300) as resp:
        for raw_line in resp:
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue

            tok = ev.get("message", {}).get("content", "")
            if tok:
                if first_tok_t is None:
                    first_tok_t = time.monotonic()
                chunks.append(tok)
                if on_token:
                    on_token("".join(chunks))

            if ev.get("done"):
                prompt_tokens = ev.get("prompt_eval_count", 0)
                completion_tokens = ev.get("eval_count", 0)
                break

    t1 = time.monotonic()
    raw_text = "".join(chunks).strip()
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError:
        parsed = {
            "flow_id": cand["flow_id"],
            "verdict": "uncertain",
            "category": "parse_error",
            "confidence": 0.0,
            "reasoning": f"Failed to parse JSON: {raw_text[:120]}",
        }

    prefill_s = (first_tok_t - t0) if first_tok_t else (t1 - t0)
    decode_s = (t1 - first_tok_t) if first_tok_t else 0.0
    return {
        "parsed": parsed,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_sec": round(t1 - t0, 2),
        "prefill_sec": round(prefill_s, 2),
        "decode_sec": round(decode_s, 2),
    }


def render_tui(
    page_url: str,
    model: str,
    mode: str,
    rows: list[dict],
    current_fid: str,
    live_stream: str,
    done_llm: int,
    total_llm: int,
    total_in_tok: int,
    total_out_tok: int,
    elapsed: float,
):
    if not IS_TTY:
        return
    sys.stdout.write("\033[2J\033[H")
    bar_w = 30
    pct = (done_llm / total_llm) if total_llm else 1.0
    filled = int(pct * bar_w)
    bar = "█" * filled + "░" * (bar_w - filled)

    c7 = (total_in_tok * COST_7B_IN + total_out_tok * COST_7B_OUT) / 1e6
    c32 = (total_in_tok * COST_32B_IN + total_out_tok * COST_32B_OUT) / 1e6
    tok_s = (total_out_tok / elapsed) if elapsed > 0 else 0.0

    print(f"{BOLD}{CYAN}╔══════════════════════════════════════════════════════════════════════════════════════════════╗{RESET}")
    print(f"{BOLD}{CYAN}║  VisibleV8 Taint + Text-LLM Escalation Dashboard  (NO VLM / Text-Only)                       ║{RESET}")
    print(f"{BOLD}{CYAN}╚══════════════════════════════════════════════════════════════════════════════════════════════╝{RESET}")
    print(f"  {BOLD}Site:{RESET} {page_url}   {BOLD}Model:{RESET} {model}   {BOLD}Mode:{RESET} {CYAN}{mode}{RESET}")
    print(f"  {BOLD}LLM Progress:{RESET} [{GREEN}{bar}{RESET}] {done_llm}/{total_llm} ({pct*100:4.0f}%)   {BOLD}Active:{RESET} {current_fid or 'DONE'}   {BOLD}Elapsed:{RESET} {elapsed:.1f}s")
    print(f"  {BOLD}Tokens:{RESET} {total_in_tok} in / {total_out_tok} out ({tok_s:.1f} out tok/s)   {BOLD}API Equiv:{RESET} 7B=${c7:.5f} | 32B=${c32:.5f} | Local=$0.00")
    print(f"{DIM}{'─'*96}{RESET}")
    print(f"  {BOLD}{'ID':<4} {'Party':<11} {'Script Host':<27} {'Sink':<13} {'Tier 0':<15} {'Final / LLM':<13} {'Conf':<5}{RESET}")
    for r in rows:
        t0 = r["tier0"]["decision"]
        t0_str = fmt_verdict(t0.replace("auto_", "T0:"), 15)
        final_v = r.get("final_verdict", "...")
        final_str = fmt_verdict(final_v, 13)
        conf = f"{r['llm']['confidence']:.2f}" if r.get("llm") else ("1.00" if t0 != "escalate" else " -  ")
        src = "(LLM)" if r.get("llm") else "(T0) "
        print(
            f"  {r['flow_id']:<4} {r['script_party']:<11} {r['script_host'][:26]:<27} "
            f"{r['sink_target'][:12]:<13} {t0_str} {final_str} {conf} {DIM}{src}{RESET}"
        )
    if live_stream:
        print(f"{DIM}{'─'*96}{RESET}")
        print(f"  {BOLD}Live LLM Stream ({current_fid}):{RESET} {DIM}{live_stream[-160:].replace(chr(10), ' ')}{RESET}")
    sys.stdout.flush()


def main():
    parser = argparse.ArgumentParser(description="VisibleV8 + Text-LLM Asymmetric Escalation Judge")
    parser.add_argument("--candidates", type=Path, required=True, help="Candidates JSON from extract_candidates.py")
    parser.add_argument("--policy", type=Path, default=Path(__file__).resolve().parent.parent / "docs" / "TRACKER_POLICY.md")
    parser.add_argument("--mode", choices=["escalate", "all"], default="escalate", help="'escalate' (Tier 0 + LLM on ambiguous) or 'all' (Offline Teacher audit)")
    parser.add_argument("--model", default="qwen2.5vl:7b", help="Local Ollama model name (called in text-only mode)")
    parser.add_argument("--endpoint", default="http://127.0.0.1:11434", help="Ollama HTTP base URL")
    parser.add_argument("--max-flows", type=int, default=25, help="Max candidate flows to process")
    parser.add_argument("--out", type=Path, default=None, help="Write JSON results to file")
    args = parser.parse_args()

    data = json.loads(args.candidates.read_text(encoding="utf-8"))
    policy_text = args.policy.read_text(encoding="utf-8")
    page_url = data["page_url"]
    candidates = data["candidates"][: args.max_flows]

    to_judge = [
        c for c in candidates
        if args.mode == "all" or c["tier0"]["decision"] == "escalate"
    ]

    rows = []
    for c in candidates:
        t0_dec = c["tier0"]["decision"]
        init_final = c["tier0"]["label"] if (args.mode == "escalate" and t0_dec != "escalate") else "..."
        rows.append(
            {
                "flow_id": c["flow_id"],
                "script_host": c["script_host"],
                "script_party": c["script_party"],
                "sink_target": c["sink_target"],
                "dest_host": c["dest_host"],
                "tier0": c["tier0"],
                "llm": None,
                "final_verdict": init_final,
                "final_source": "tier0" if init_final != "..." else "pending",
            }
        )
    row_by_id = {r["flow_id"]: r for r in rows}

    t_start = time.monotonic()
    total_in_tok = 0
    total_out_tok = 0
    total_prefill_s = 0.0
    total_decode_s = 0.0
    done_llm = 0

    if not IS_TTY:
        print(
            f"[START] mode={args.mode} model={args.model} total_candidates={len(candidates)} "
            f"llm_calls={len(to_judge)} tier0_resolved={len(candidates) - len(to_judge)}",
            flush=True,
        )

    for cand in to_judge:
        fid = cand["flow_id"]
        last_render = [0.0]

        def on_tok(buf):
            now = time.monotonic()
            if IS_TTY and (now - last_render[0] >= 0.15):
                last_render[0] = now
                render_tui(
                    page_url, args.model, args.mode, rows, fid, buf,
                    done_llm, len(to_judge), total_in_tok, total_out_tok, now - t_start,
                )

        render_tui(
            page_url, args.model, args.mode, rows, fid, "",
            done_llm, len(to_judge), total_in_tok, total_out_tok, time.monotonic() - t_start,
        )

        res = call_ollama_single_flow(
            args.endpoint, args.model, policy_text, page_url, cand, on_token=on_tok
        )
        parsed = res["parsed"]
        total_in_tok += res["prompt_tokens"]
        total_out_tok += res["completion_tokens"]
        total_prefill_s += res["prefill_sec"]
        total_decode_s += res["decode_sec"]
        done_llm += 1

        r = row_by_id[fid]
        r["llm"] = {
            "verdict": parsed.get("verdict", "uncertain"),
            "category": parsed.get("category", "other"),
            "confidence": parsed.get("confidence", 0.0),
            "reasoning": parsed.get("reasoning", ""),
            "timing_sec": res["total_sec"],
            "prompt_tokens": res["prompt_tokens"],
            "completion_tokens": res["completion_tokens"],
        }
        r["final_verdict"] = r["llm"]["verdict"]
        r["final_source"] = "llm"

        if not IS_TTY:
            print(
                f"  [{done_llm:>2}/{len(to_judge)}] {fid:<3} {cand['script_host'][:28]:<28} "
                f"T0={cand['tier0']['decision']:<15} -> LLM={r['llm']['verdict']:<10} "
                f"({r['llm']['category']:<16}, {r['llm']['confidence']:.2f}) "
                f"[{res['total_sec']:.1f}s | {res['prompt_tokens']}in/{res['completion_tokens']}out]",
                flush=True,
            )

    total_elapsed = round(time.monotonic() - t_start, 2)
    render_tui(
        page_url, args.model, args.mode, rows, "", "",
        done_llm, len(to_judge), total_in_tok, total_out_tok, total_elapsed,
    )

    # Compute Tier 0 vs LLM agreement (for flows where Tier 0 made an auto decision AND LLM ran)
    t0_audit_total = 0
    t0_audit_agree = 0
    t0_missed_trackers = []
    for r in rows:
        if r["tier0"]["decision"] != "escalate" and r["llm"] is not None:
            t0_audit_total += 1
            if r["tier0"]["label"] == r["llm"]["verdict"]:
                t0_audit_agree += 1
            elif r["tier0"]["label"] == "functional" and r["llm"]["verdict"] == "tracking":
                t0_missed_trackers.append(r["flow_id"])

    cost_7b = (total_in_tok * COST_7B_IN + total_out_tok * COST_7B_OUT) / 1e6
    cost_32b = (total_in_tok * COST_32B_IN + total_out_tok * COST_32B_OUT) / 1e6

    summary = {
        "page_url": page_url,
        "model": args.model,
        "mode": args.mode,
        "total_candidates": len(candidates),
        "tier0_summary": data["tier0_summary"],
        "llm_calls": len(to_judge),
        "timing": {
            "total_sec": total_elapsed,
            "prefill_sec": round(total_prefill_s, 2),
            "decode_sec": round(total_decode_s, 2),
            "avg_sec_per_llm_call": round(total_elapsed / len(to_judge), 2) if to_judge else 0.0,
            "decode_tok_s": round(total_out_tok / total_decode_s, 2) if total_decode_s > 0 else 0.0,
        },
        "usage": {
            "prompt_tokens": total_in_tok,
            "completion_tokens": total_out_tok,
            "total_tokens": total_in_tok + total_out_tok,
            "api_cost_7b_usd": round(cost_7b, 6),
            "api_cost_32b_usd": round(cost_32b, 6),
        },
        "tier0_audit": {
            "audited_auto_flows": t0_audit_total,
            "agreed": t0_audit_agree,
            "missed_trackers_by_tier0": t0_missed_trackers,
        },
        "verdict_counts": {
            "tracking": sum(1 for r in rows if r["final_verdict"] == "tracking"),
            "functional": sum(1 for r in rows if r["final_verdict"] == "functional"),
            "uncertain": sum(1 for r in rows if r["final_verdict"] == "uncertain"),
        },
        "results": rows,
    }

    if args.out:
        args.out.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(
        f"\n[DONE] mode={args.mode} | Total={total_elapsed:.1f}s (avg {summary['timing']['avg_sec_per_llm_call']:.1f}s/call, "
        f"{summary['timing']['decode_tok_s']:.1f} tok/s) | Tokens={total_in_tok}in+{total_out_tok}out={total_in_tok+total_out_tok} | "
        f"API 7B=${cost_7b:.5f}/site (${cost_7b*1000:.2f}/1k) | Verdicts={summary['verdict_counts']}",
        flush=True,
    )
    if t0_audit_total > 0:
        print(
            f"[TIER0 AUDIT] {t0_audit_agree}/{t0_audit_total} agreed | Missed trackers by Tier0: {t0_missed_trackers}",
            flush=True,
        )


if __name__ == "__main__":
    main()
