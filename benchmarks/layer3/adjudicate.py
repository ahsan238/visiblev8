#!/usr/bin/env python3
"""
Fast Interactive Terminal Adjudicator for Layer 3 Gold Standard.

Keybindings per flow:
  [t] tracking
  [f] functional
  [r] functional (tag: rum_telemetry)
  [c] functional (tag: cmp)
  [a] functional (tag: antibot_security)
  [p] functional (tag: paywall_media)
  [s] skip (leave unlabeled for now)
  [b] back one flow
  [q] save & quit (resumes automatically next time!)
"""

import json
import sys
from pathlib import Path

L3_JSON = Path(__file__).resolve().parent / "layer3_gold.json"

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
CYAN = "\033[36m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
MAGENTA = "\033[35m"


def main():
    data = json.loads(L3_JSON.read_text(encoding="utf-8"))
    items = data["items"]

    # Jump to first unlabeled item
    idx = 0
    for i, it in enumerate(items):
        if not it["gold_label"]:
            idx = i
            break

    while 0 <= idx < len(items):
        it = items[idx]
        done = sum(1 for x in items if x["gold_label"])
        sys.stdout.write("\033[2J\033[H")
        print(f"{BOLD}{CYAN}=== LAYER 3 GOLD-STANDARD ADJUDICATOR ({done}/{len(items)} labeled) ==={RESET}")
        print(f"  Item {idx+1}/{len(items)}   {BOLD}UID:{RESET} {it['uid']}   {BOLD}Stratum:{RESET} {MAGENTA}{it['stratum']}{RESET}   {BOLD}Sites:{RESET} {it['site_count']}")
        print(f"  {BOLD}Sample Page :{RESET} {it['sample_page']}")
        print(f"  {BOLD}Script Party:{RESET} {it['script_party']}   {BOLD}Host:{RESET} {it['script_host']}")
        print(f"  {BOLD}Script URL  :{RESET} {it['script_url']}")
        print(f"  {BOLD}Sink        :{RESET} {it['sink_category']} / {BOLD}{it['sink_target']}{RESET}  ->  dest={it['dest_host'] or '(none)'} ({it['dest_party']})")
        print(f"  {BOLD}Root Sources:{RESET} {', '.join(it['root_sources'])}")
        print(f"  {BOLD}Transforms  :{RESET} {', '.join(it['transforms']) or '(none)'}")
        print(f"  {BOLD}Sink Value  :{RESET} {YELLOW}{it['sink_value']}{RESET}")
        print(f"{DIM}{'─'*92}{RESET}")
        print(f"  {BOLD}L2 Lists:{RESET} {it['l2_gt']} ({it['l2_matched_lists']})   |   {BOLD}ML:{RESET} {it['ml_pred']}   |   {BOLD}Qwen3:{RESET} {it['esc_verdict']} ({it['llm_category']})")
        print(f"  {BOLD}Qwen3 Reasoning:{RESET} {it['llm_reasoning']}")
        if it["gold_label"]:
            print(f"  {BOLD}Current Gold:{RESET} {GREEN}{it['gold_label']}{RESET} (tag={it['gold_tag']})")
        print(f"{DIM}{'─'*92}{RESET}")
        print("  Keys: [t] tracking  [f] functional  [r] func:RUM  [c] func:CMP  [a] func:AntiBot  [p] func:Paywall/Media  [s] skip  [b] back  [q] quit")

        choice = input("  > ").strip().lower()
        if choice == "q":
            break
        elif choice == "b":
            idx = max(0, idx - 1)
            continue
        elif choice == "s":
            idx += 1
            continue
        elif choice == "t":
            it["gold_label"], it["gold_tag"] = "tracking", "tracking"
        elif choice == "f":
            it["gold_label"], it["gold_tag"] = "functional", "functional"
        elif choice == "r":
            it["gold_label"], it["gold_tag"] = "functional", "rum_telemetry"
        elif choice == "c":
            it["gold_label"], it["gold_tag"] = "functional", "cmp"
        elif choice == "a":
            it["gold_label"], it["gold_tag"] = "functional", "antibot_security"
        elif choice == "p":
            it["gold_label"], it["gold_tag"] = "functional", "paywall_media"
        else:
            continue

        L3_JSON.write_text(json.dumps(data, indent=2), encoding="utf-8")
        idx += 1

    done = sum(1 for x in items if x["gold_label"])
    print(f"\nSaved {done}/{len(items)} gold labels to {L3_JSON}")


if __name__ == "__main__":
    main()
