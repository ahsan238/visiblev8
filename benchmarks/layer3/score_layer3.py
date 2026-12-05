#!/usr/bin/env python3
"""
Scores Layer 2 Filter Lists, Tier 0 Only, Classical ML, and Qwen3 Escalation
against manually adjudicated Layer 3 Gold Standard (`layer3_gold.json` or CSV).
"""

import argparse
import csv
import json
from collections import Counter
from pathlib import Path

L3_DIR = Path(__file__).resolve().parent


def metrics(pairs: list[tuple[str, str]]) -> dict:
    tp = fp = tn = fn = unc = 0
    for gt, pr in pairs:
        if pr not in ("tracking", "functional"):
            unc += 1
            continue
        if gt == "tracking" and pr == "tracking":
            tp += 1
        elif gt == "functional" and pr == "tracking":
            fp += 1
        elif gt == "functional" and pr == "functional":
            tn += 1
        elif gt == "tracking" and pr == "functional":
            fn += 1
    p = tp / (tp + fp) if (tp + fp) else 0.0
    r = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * p * r / (p + r) if (p + r) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0
    return {
        "TP": tp, "FP": fp, "TN": tn, "FN": fn, "unc": unc,
        "P": round(p, 3), "R": round(r, 3), "F1": round(f1, 3),
        "FPR": round(fpr, 3), "FNR": round(fnr, 3),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--gold", type=Path, default=L3_DIR / "layer3_gold.json")
    parser.add_argument("--from-csv", type=Path, default=None, help="Optional: import gold_label/gold_tag edits from CSV")
    args = parser.parse_args()

    data = json.loads(args.gold.read_text(encoding="utf-8"))
    items = data["items"]

    if args.from_csv:
        by_uid = {x["uid"]: x for x in items}
        with open(args.from_csv, newline="", encoding="utf-8") as cf:
            for row in csv.DictReader(cf):
                if row["uid"] in by_uid and row.get("gold_label", "").strip():
                    by_uid[row["uid"]]["gold_label"] = row["gold_label"].strip().lower()
                    by_uid[row["uid"]]["gold_tag"] = row.get("gold_tag", "").strip()
                    by_uid[row["uid"]]["notes"] = row.get("notes", "").strip()
        args.gold.write_text(json.dumps(data, indent=2), encoding="utf-8")

    labeled = [x for x in items if x["gold_label"] in ("tracking", "functional")]
    if not labeled:
        print("No gold labels found yet. Run `python3 benchmarks/layer3/adjudicate.py` first.")
        return

    print(f"=== LAYER 3 GOLD-STANDARD EVALUATION ({len(labeled)}/{len(items)} adjudicated) ===")
    print("  Gold label counts:", dict(Counter(x["gold_label"] for x in labeled)))
    print("  Gold tag counts  :", dict(Counter(x["gold_tag"] for x in labeled if x["gold_tag"])))
    print()
    for name, key in [
        ("Filter Lists (EP+DC)", "l2_gt"),
        ("Tier 0 Only (Behav.)", "tier0_label"),
        ("Classical ML (GBDT) ", "ml_pred"),
        ("Qwen3-30B Escalation", "esc_verdict"),
    ]:
        m = metrics([(x["gold_label"], x[key]) for x in labeled])
        print(
            f"  {name}: P={m['P']:.3f}  R={m['R']:.3f}  F1={m['F1']:.3f}  "
            f"FPR={m['FPR']:.3f}  FNR={m['FNR']:.3f}  "
            f"(TP={m['TP']} FP={m['FP']} TN={m['TN']} FN={m['FN']} unc={m['unc']})"
        )


if __name__ == "__main__":
    main()
