#!/usr/bin/env python3
"""
Tier 0 Candidate Flow Deduplicator & Asymmetric Escalation Gate for VisibleV8 Taint Reports.

Reads a `vv8-post-processor -aggs taint` JSON report and:
  1. Deduplicates thousands of raw sink flows into ~15-30 unique candidate flows.
  2. Resolves entity relationships (first_party, same_entity, third_party).
  3. Extracts structural taint features and applies an ASYMMETRIC deterministic gate:
     - `auto_tracking`:   High-precision airtight taint signatures only.
     - `auto_functional`: Ultra-conservative (ONLY provably inert flows like data: URIs
                          or zero-taint 1P static asset loads).
     - `escalate`:        Everything else crossing a network, storage, or postMessage
                          boundary with tainted state (including 1P/same-entity telemetry
                          and opaque 3P flows) -> routed to Tier 1 Text-LLM judge.
"""

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

EXFIL_SINKS = (
    "fetch",
    "sendBeacon",
    "open",
    "send",
    "Image.src",
    "HTMLScriptElement.src",
    "HTMLIFrameElement.src",
    "cookie",
    "setItem",
    "postMessage",
)

NOISE_SOURCES = {
    "Window.JSON",
    "Window.Reflect",
    "Window.Math",
    "Window.Object",
    "HTMLDocument.head",
    "HTMLDocument.body",
    "createElement",
    "getAttribute",
    "getElementById",
    "querySelector",
    "querySelectorAll",
}

# Self-reliant behavioral Tier 0: NO hardcoded vendor/domain presets or external entity lists.
ENTITY_GROUPS = []

FP_SOURCE_TOKENS = (
    "Canvas",
    "WebGL",
    "AudioBuffer",
    "AudioContext",
    "Navigator.userAgent",
    "Navigator.plugins",
    "Navigator.hardwareConcurrency",
    "Navigator.platform",
    "Screen.",
    "Intl.",
)

STORAGE_COOKIE_TOKENS = (
    "HTMLDocument.cookie",
    "getItem",
    "Storage",
    "IndexedDB",
)

# Purely structural / behavioral (NO vendor domain names)
EXPLICIT_TRACKING_PAYLOAD_RE = re.compile(r"$^")  # disabled: Tier 0 is strictly behavioral taint


def get_etld1(host: str) -> str:
    if not host:
        return ""
    host = host.split(":")[0].lower()
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    if parts[-2] in ("co", "com", "org", "net", "gov", "ac", "edu") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def resolve_party(page_etld1: str, target_etld1: str) -> str:
    if not target_etld1 or not page_etld1:
        return "unknown"
    if target_etld1 == page_etld1:
        return "first_party"
    for grp in ENTITY_GROUPS:
        if page_etld1 in grp and target_etld1 in grp:
            return "same_entity"
    return "third_party"


def classify_sink_category(sink_target: str) -> str:
    if any(k in sink_target for k in ("cookie", "setItem")):
        return "storage"
    if "postMessage" in sink_target:
        return "cross_frame"
    return "network"


def tier0_gate(cand: dict) -> dict:
    """
    Asymmetric deterministic Tier 0 scorer.
    Returns:
      decision: 'auto_tracking' | 'auto_functional' | 'escalate'
      label:    'tracking' | 'functional' | 'ambiguous'
      rule:     short rule identifier
      reason:   concise explanation
    """
    roots = cand["root_sources"]
    transforms = cand["transforms"]
    sink = cand["sink_target"]
    sink_cat = cand["sink_category"]
    sink_val = cand["sink_value"]
    script_party = cand["script_party"]
    dest_party = cand["dest_party"]
    is_3p = (script_party == "third_party") or (dest_party == "third_party")

    has_fp = any(any(tok in r for tok in FP_SOURCE_TOKENS) for r in roots)
    has_cookie_src = any("HTMLDocument.cookie" in r for r in roots)
    has_storage_src = any(any(tok in r for tok in STORAGE_COOKIE_TOKENS) for r in roots)
    has_explicit_tracker_payload = bool(
        EXPLICIT_TRACKING_PAYLOAD_RE.search(sink_val)
        or EXPLICIT_TRACKING_PAYLOAD_RE.search(cand["dest_host"])
    )

    # 1. ULTRA-CONSERVATIVE auto_functional (provably inert, never leaves browser)
    if sink_val.startswith("data:"):
        return {
            "decision": "auto_functional",
            "label": "functional",
            "category": "core_asset",
            "rule": "F1_DATA_URI_INERT",
            "reason": "Inline data: URI assigned locally; no external network or persistent storage exfiltration.",
        }

    # 2. HIGH-PRECISION BEHAVIORAL auto_tracking (strictly structural taint signatures — NO vendor lists)
    #    - T1: Direct cross-storage ID sync (cookie -> localStorage) on a 3rd-party script
    if script_party == "third_party" and has_cookie_src and "setItem" in sink:
        return {
            "decision": "auto_tracking",
            "label": "tracking",
            "category": "cross_storage_sync",
            "rule": "T1_3P_COOKIE_TO_LOCALSTORAGE",
            "reason": "Direct cross-storage sync: third-party script flows HTMLDocument.cookie into Storage.setItem.",
        }

    #    - T2: Multi-source browser fingerprinting (>=2 distinct FP APIs -> encode/network) on 3P script
    fp_count = sum(1 for r in roots if any(tok in r for tok in FP_SOURCE_TOKENS))
    if script_party == "third_party" and fp_count >= 2 and sink_cat in ("network", "cross_frame"):
        return {
            "decision": "auto_tracking",
            "label": "tracking",
            "category": "fingerprinting",
            "rule": "T2_3P_MULTI_FINGERPRINT_EXFIL",
            "reason": "Multiple entropy-bearing fingerprinting sources flow to a third-party sink.",
        }

    # 3. ESCALATE EVERYTHING ELSE (including 3P storage/cookies that could be CMPs,
    #    single-source FP that could be CAPTCHA/anti-bot, 1P/same-entity flows, postMessage, etc.)
    if script_party in ("first_party", "same_entity") and dest_party != "third_party":
        esc_rule = "E1_1P_OR_SAME_ENTITY_STATE_FLOW"
        esc_reason = "First-party/same-entity script sends or stores tainted state; semantic intent needed (core app vs. 1P tracking)."
    elif sink_cat == "cross_frame":
        esc_rule = "E2_CROSS_FRAME_POSTMESSAGE"
        esc_reason = "Cross-frame postMessage with tainted state and opaque/indirect destination; semantic intent needed."
    else:
        esc_rule = "E3_AMBIGUOUS_3P_FLOW"
        esc_reason = "Third-party taint flow without an airtight Tier 0 signature; semantic intent needed."

    return {
        "decision": "escalate",
        "label": "ambiguous",
        "category": "unknown",
        "rule": esc_rule,
        "reason": esc_reason,
    }


def extract_candidates(
    report_path: Path,
    page_url: str,
    max_candidates: int = 30,
) -> dict:
    with open(report_path, "r", encoding="utf-8") as f:
        raw = json.load(f)

    rep = raw[1] if isinstance(raw, list) and len(raw) == 2 else raw
    flows = rep.get("flows", [])

    page_host = urlparse(page_url).netloc
    page_etld1 = get_etld1(page_host)

    grouped = {}
    for fl in flows:
        sink_target = fl.get("sink_target", "")
        if not any(s in sink_target for s in EXFIL_SINKS):
            continue

        all_roots = fl.get("root_sources", [])
        meaningful_roots = [r for r in all_roots if r not in NOISE_SOURCES]
        if not meaningful_roots:
            continue

        script_url = fl.get("script_url", "")
        script_host = urlparse(script_url).netloc or "inline"
        sink_val = fl.get("sink_value", "")
        dest_host = urlparse(sink_val).netloc if sink_val.startswith("http") else ""

        script_etld1 = get_etld1(script_host) if script_host != "inline" else page_etld1
        dest_etld1 = get_etld1(dest_host) if dest_host else ""

        script_party = resolve_party(page_etld1, script_etld1)
        dest_party = resolve_party(page_etld1, dest_etld1) if dest_etld1 else "none"

        script_url_base = script_url.split("?")[0] if script_url else script_host
        dedup_key = (script_url_base, sink_target, dest_host)
        if dedup_key not in grouped:
            grouped[dedup_key] = {
                "script_url": script_url[:140],
                "script_host": script_host,
                "script_party": script_party,
                "sink_kind": fl.get("sink_kind", ""),
                "sink_category": classify_sink_category(sink_target),
                "sink_target": sink_target,
                "dest_host": dest_host,
                "dest_party": dest_party,
                "root_sources": set(meaningful_roots[:10]),
                "transforms": set(fl.get("transform_path", [])),
                "sample_sink_value": sink_val[:220],
                "occurrences": 1,
            }
        else:
            entry = grouped[dedup_key]
            entry["occurrences"] += 1
            entry["root_sources"].update(meaningful_roots[:10])
            entry["transforms"].update(fl.get("transform_path", []))
            if len(sink_val) > len(entry["sample_sink_value"]):
                entry["sample_sink_value"] = sink_val[:220]

    ranked = sorted(
        grouped.values(),
        key=lambda e: (
            int(e["script_party"] == "third_party" or e["dest_party"] == "third_party"),
            len(e["root_sources"]),
            e["occurrences"],
        ),
        reverse=True,
    )[:max_candidates]

    candidates = []
    tier0_counts = {"auto_tracking": 0, "auto_functional": 0, "escalate": 0}
    for idx, e in enumerate(ranked, start=1):
        cand = {
            "flow_id": f"f{idx}",
            "script_host": e["script_host"],
            "script_url": e["script_url"],
            "script_party": e["script_party"],
            "sink_category": e["sink_category"],
            "sink_target": e["sink_target"],
            "dest_host": e["dest_host"],
            "dest_party": e["dest_party"],
            "root_sources": sorted(e["root_sources"])[:8],
            "transforms": sorted(e["transforms"])[:5],
            "sink_value": e["sample_sink_value"],
            "occurrences": e["occurrences"],
        }
        cand["tier0"] = tier0_gate(cand)
        tier0_counts[cand["tier0"]["decision"]] += 1
        candidates.append(cand)

    return {
        "page_url": page_url,
        "page_host": page_host,
        "raw_total_flows": len(flows),
        "raw_total_dag_nodes": rep.get("summary", {}).get("total_taint_nodes", 0),
        "deduplicated_candidates": len(candidates),
        "tier0_summary": tier0_counts,
        "candidates": candidates,
    }


def main():
    parser = argparse.ArgumentParser(description="Tier 0 Candidate Deduplicator & Asymmetric Escalation Gate")
    parser.add_argument("report_json", type=Path, help="Path to vv8-post-processor -aggs taint JSON")
    parser.add_argument("--page-url", required=True, help="Visited page URL")
    parser.add_argument("--max-candidates", type=int, default=25, help="Max candidate flows to keep")
    parser.add_argument("-o", "--output", type=Path, default=None, help="Output candidates JSON file")
    args = parser.parse_args()

    result = extract_candidates(args.report_json, args.page_url, args.max_candidates)
    text = json.dumps(result, indent=2)
    if args.output:
        args.output.write_text(text, encoding="utf-8")
        s = result["tier0_summary"]
        print(
            f"Extracted {result['deduplicated_candidates']} candidates (from {result['raw_total_flows']} raw flows): "
            f"auto_tracking={s['auto_tracking']}, auto_functional={s['auto_functional']}, escalate={s['escalate']} "
            f"-> {args.output}",
            file=sys.stderr,
        )
    else:
        print(text)


if __name__ == "__main__":
    main()
