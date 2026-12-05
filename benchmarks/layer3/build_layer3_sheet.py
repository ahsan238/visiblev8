#!/usr/bin/env python3
"""
Builds the Layer 3 Gold-Standard Adjudication Sample from the 50-site benchmark report.

Stratified sample (120 unique flows):
  - 100% of L2=functional / Esc=tracking disagreements (24)
  - 100% of L2=tracking / Esc=functional disagreements (63)
  - 100% of uncertain verdicts (2)
  - Random stratified sample of agreements (16 both-tracking + 15 both-functional, seed=42)
    to audit for shared errors where both filter lists and LLM agreed incorrectly.

Outputs:
  - benchmarks/layer3/layer3_gold.json       (used by adjudicate.py & score_layer3.py)
  - benchmarks/layer3/layer3_adjudication.csv (spreadsheet-friendly view)
"""

import argparse
import csv
import json
import random
from pathlib import Path

L3_DIR = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--report",
        type=Path,
        default=Path("/tmp/vv8_50sites/benchmark_50sites_qwen3_30b-a3b.json"),
    )
    parser.add_argument("--agree-sample", type=int, default=31, help="Number of agreement flows to sample")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    d = json.loads(args.report.read_text(encoding="utf-8"))
    flows = d["unique_flows"]

    disagree_fp = [f for f in flows if f["layer2_gt"] == "functional" and f["final_verdict"] == "tracking"]
    disagree_fn = [f for f in flows if f["layer2_gt"] == "tracking" and f["final_verdict"] == "functional"]
    uncertain = [f for f in flows if f["final_verdict"] not in ("tracking", "functional")]
    agree_tr = [f for f in flows if f["layer2_gt"] == "tracking" and f["final_verdict"] == "tracking"]
    agree_fn = [f for f in flows if f["layer2_gt"] == "functional" and f["final_verdict"] == "functional"]

    rng = random.Random(args.seed)
    n_tr = args.agree_sample // 2 + (args.agree_sample % 2)
    n_fn = args.agree_sample // 2
    samp_tr = rng.sample(agree_tr, min(n_tr, len(agree_tr)))
    samp_fn = rng.sample(agree_fn, min(n_fn, len(agree_fn)))

    selected = []
    for stratum, group in [
        ("disagree_esc_track_l2_func", disagree_fp),
        ("disagree_esc_func_l2_track", disagree_fn),
        ("uncertain", uncertain),
        ("agree_both_track", samp_tr),
        ("agree_both_func", samp_fn),
    ]:
        for f in group:
            llm = f.get("llm") or {}
            selected.append(
                {
                    "uid": f["uid"],
                    "stratum": stratum,
                    "site_count": f["site_count"],
                    "sample_page": f["sample_page"],
                    "script_party": f["script_party"],
                    "script_host": f["script_host"],
                    "script_url": f["script_url"],
                    "sink_category": f["sink_category"],
                    "sink_target": f["sink_target"],
                    "dest_host": f["dest_host"],
                    "dest_party": f["dest_party"],
                    "root_sources": f["root_sources"],
                    "transforms": f["transforms"],
                    "sink_value": f["sink_value"],
                    "l2_matched_lists": f["matched_lists"],
                    "l2_gt": f["layer2_gt"],
                    "tier0_decision": f["tier0"]["decision"],
                    "tier0_label": f["tier0"]["label"],
                    "ml_pred": f["ml_pred"],
                    "esc_verdict": f["final_verdict"],
                    "esc_source": f["final_source"],
                    "llm_category": llm.get("category", f["tier0"].get("category", "")),
                    "llm_reasoning": llm.get("reasoning", f["tier0"].get("reason", "")),
                    "gold_label": "",
                    "gold_tag": "",
                    "notes": "",
                }
            )

    out_json = L3_DIR / "layer3_gold.json"
    out_csv = L3_DIR / "layer3_adjudication.csv"

    meta = {
        "source_report": str(args.report),
        "total_unique_flows_in_corpus": len(flows),
        "strata_counts": {
            "disagree_esc_track_l2_func": len(disagree_fp),
            "disagree_esc_func_l2_track": len(disagree_fn),
            "uncertain": len(uncertain),
            "agree_both_track_sampled": len(samp_tr),
            "agree_both_func_sampled": len(samp_fn),
        },
        "total_in_layer3": len(selected),
        "items": selected,
    }
    out_json.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    cols = [
        "uid", "stratum", "site_count", "sample_page", "script_party",
        "script_host", "script_url", "sink_target", "dest_host",
        "root_sources", "sink_value", "l2_matched_lists", "l2_gt",
        "ml_pred", "esc_verdict", "llm_category", "llm_reasoning",
        "gold_label", "gold_tag", "notes",
    ]
    with open(out_csv, "w", newline="", encoding="utf-8") as cf:
        w = csv.DictWriter(cf, fieldnames=cols)
        w.writeheader()
        for row in selected:
            flat = dict(row)
            flat["root_sources"] = "; ".join(row["root_sources"])
            flat["l2_matched_lists"] = ",".join(row["l2_matched_lists"])
            w.writerow({k: flat.get(k, "") for k in cols})

    print(f"Built Layer 3 Gold-Standard sheet ({len(selected)} flows):")
    for k, v in meta["strata_counts"].items():
        print(f"  {k:<32}: {v}")
    print(f"  JSON -> {out_json}")
    print(f"  CSV  -> {out_csv}")


if __name__ == "__main__":
    main()
