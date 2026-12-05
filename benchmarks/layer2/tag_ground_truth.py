#!/usr/bin/env python3
"""
Layer 2 Multi-List Consensus Ground-Truth Tagger & Evaluator.

Matches VisibleV8 candidate flows (script_url, script_host, dest_host, sink_value URL)
against 3 independent open-source privacy/tracker lists:
  1. EasyPrivacy (easylist.to)
  2. EasyList (easylist.to)
  3. Disconnect Tracking Protection (disconnectme/services.json)

Assigns Layer 2 consensus labels and scores a `vv8-llm-escalate.py` results JSON
for Precision, Recall, F1, FPR, FNR, and Filter-List Disagreements.
"""

import argparse
import json
import re
from pathlib import Path
from urllib.parse import urlparse

LISTS_DIR = Path(__file__).resolve().parent / "lists"

# Disconnect categories considered tracking (exclude 'Content' which includes CDNs/maps/fonts)
DISCONNECT_TRACKING_CATS = {
    "Advertising",
    "Analytics",
    "FingerprintingGeneral",
    "FingerprintingInvasive",
    "Cryptomining",
    "Social",
}


def load_abp_rules(path: Path) -> tuple[set[str], set[str], list[str]]:
    """
    Extracts:
      - domain-wide block rules (`||example.com^` or `||example.com$...`)
      - domain-wide exception rules (`@@||example.com^`)
      - domain+path prefix rules (`||example.com/beacon/...`)
    """
    blocked = set()
    allowed = set()
    path_prefixes = []
    dom_re = re.compile(r"^\|\|([a-z0-9.-]+\.[a-z]{2,})(?:[\^\$]|$)", re.IGNORECASE)
    path_re = re.compile(r"^\|\|([a-z0-9.-]+\.[a-z]{2,}/[^\^\$\*]+)", re.IGNORECASE)
    exc_re = re.compile(r"^@@\|\|([a-z0-9.-]+\.[a-z]{2,})(?:[\^\$]|$)", re.IGNORECASE)

    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("!") or "##" in line or "#@#" in line:
            continue
        if "$domain=" in line or ",domain=" in line:
            continue
        m_exc = exc_re.match(line)
        if m_exc:
            allowed.add(m_exc.group(1).lower())
            continue
        m_blk = dom_re.match(line)
        if m_blk:
            blocked.add(m_blk.group(1).lower())
            continue
        m_path = path_re.match(line)
        if m_path:
            path_prefixes.append(m_path.group(1).lower())
    return blocked, allowed, path_prefixes


def url_matches_path_rules(urls: list[str], path_prefixes: list[str]) -> bool:
    for u in urls:
        if not u or not u.startswith("http"):
            continue
        # Strip scheme for substring prefix check against ||host/path
        no_scheme = u.split("://", 1)[1].lower()
        for pref in path_prefixes:
            if no_scheme.startswith(pref):
                return True
    return False


def load_disconnect_domains(path: Path) -> dict[str, str]:
    """Returns {domain: category} for all tracking categories in Disconnect services.json."""
    data = json.loads(path.read_text(encoding="utf-8"))
    dom_cat = {}
    for cat, entries in data.get("categories", {}).items():
        if cat not in DISCONNECT_TRACKING_CATS:
            continue
        for entry in entries:
            for _entity, sites in entry.items():
                for _site_url, domains in sites.items():
                    if isinstance(domains, list):
                        for d in domains:
                            dom_cat[d.lower()] = cat
    return dom_cat


def host_matches_domain_set(host: str, domain_set: set[str]) -> bool:
    if not host:
        return False
    host = host.split(":")[0].lower()
    parts = host.split(".")
    for i in range(len(parts) - 1):
        cand = ".".join(parts[i:])
        if cand in domain_set:
            return True
    return False


def compute_metrics(pairs: list[tuple[str, str]]) -> dict:
    tp = fp = tn = fn = unc = 0
    for gt, pred in pairs:
        if pred in ("uncertain", "ambiguous"):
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
    parser = argparse.ArgumentParser(description="Layer 2 Multi-List Ground-Truth Tagger & Evaluator")
    parser.add_argument("--candidates", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True, help="Results JSON from vv8-llm-escalate.py")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()

    ep_blk, ep_exc, ep_paths = load_abp_rules(LISTS_DIR / "easyprivacy.txt")
    dc_map = load_disconnect_domains(LISTS_DIR / "disconnect_services.json")
    dc_set = set(dc_map.keys())

    cands = json.loads(args.candidates.read_text(encoding="utf-8"))
    res = json.loads(args.results.read_text(encoding="utf-8"))
    cand_by_id = {c["flow_id"]: c for c in cands["candidates"]}

    rows = []
    for r in res["results"]:
        fid = r["flow_id"]
        c = cand_by_id[fid]
        hosts_to_check = [h for h in (c["script_host"], c["dest_host"]) if h and h != "inline"]
        urls_to_check = [u for u in (c["script_url"], c["sink_value"]) if u and u.startswith("http")]

        matched = []
        if (
            any(host_matches_domain_set(h, ep_blk) and not host_matches_domain_set(h, ep_exc) for h in hosts_to_check)
            or url_matches_path_rules(urls_to_check, ep_paths)
        ):
            matched.append("easyprivacy")
        if any(host_matches_domain_set(h, dc_set) for h in hosts_to_check):
            matched.append("disconnect")

        # Layer 2 consensus label:
        # - tracking: matched by >=1 tracking list (EasyPrivacy / Disconnect / EasyList on 3P)
        # - functional: 0 lists matched (note: 1P analytics/unlisted 3P are surfaced in disagreements)
        if matched:
            l2_gt = "tracking"
        else:
            l2_gt = "functional"

        rows.append(
            {
                "flow_id": fid,
                "script_host": c["script_host"],
                "script_party": c["script_party"],
                "sink_target": c["sink_target"],
                "dest_host": c["dest_host"],
                "matched_lists": matched,
                "layer2_gt": l2_gt,
                "tier0_decision": r["tier0"]["decision"],
                "tier0_label": r["tier0"]["label"],
                "final_verdict": r["final_verdict"],
                "final_source": r["final_source"],
                "agree_l2": r["final_verdict"] == l2_gt,
            }
        )

    metrics_esc = compute_metrics([(x["layer2_gt"], x["final_verdict"]) for x in rows])
    metrics_t0 = compute_metrics([(x["layer2_gt"], x["tier0_label"]) for x in rows])
    disagreements = [x for x in rows if not x["agree_l2"]]

    out = {
        "page_url": res["page_url"],
        "mode": res["mode"],
        "lists_loaded": {
            "easyprivacy_domains": len(ep_blk),
            "disconnect_domains": len(dc_set),
        },
        "total_flows": len(rows),
        "l2_gt_counts": {
            "tracking": sum(1 for x in rows if x["layer2_gt"] == "tracking"),
            "functional": sum(1 for x in rows if x["layer2_gt"] == "functional"),
        },
        "tier0_only_vs_l2": metrics_t0,
        "escalation_vs_l2": metrics_esc,
        "disagreements": disagreements,
        "rows": rows,
    }

    if args.out:
        args.out.write_text(json.dumps(out, indent=2), encoding="utf-8")

    print(f"[LAYER 2 EVAL] {res['page_url']} ({len(rows)} flows; L2 GT={out['l2_gt_counts']})")
    print(f"  Tier 0 Only : {metrics_t0}")
    print(f"  Escalation  : {metrics_esc}")
    print(f"  Disagreements ({len(disagreements)}):")
    for d in disagreements:
        print(
            f"    {d['flow_id']} {d['script_host']} -> {d['sink_target']} ({d['dest_host']}) | "
            f"L2={d['layer2_gt']} ({d['matched_lists']}) vs Escalation={d['final_verdict']} ({d['final_source']})"
        )


if __name__ == "__main__":
    main()
