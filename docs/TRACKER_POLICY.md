# VisibleV8 + Text-LLM Escalation Policy Rubric (Self-Reliant Behavioral Policy)

This policy governs how the **Tier 1 Text-Only LLM Judge** classifies deduplicated dynamic taint flows escalated from Tier 0 (VisibleV8 `-aggs taint`). Classification is based strictly on **dynamic data-flow provenance, script/destination identity, and sink payload semantics** — with no external filter lists or screenshots.

---

## 1. Decision Task

Given a single VisibleV8 taint flow (`script_url`, `script_party`, `sink_category`, `sink_target`, `dest_host`, `dest_party`, `root_sources`, `transforms`, `sink_value`), determine whether the flow's **intent** is:

### A. `tracking`
Assign `tracking` when the flow harvests, persists, or exfiltrates **user/session identity, cross-site browsing behavior, or device fingerprints** for advertising, RTB, ad-measurement/viewability, identity federation, cross-frame ID syncing, session replay, or behavioral/commercial analytics:
- Cross-site / persistent ID syncing (`userId`, `browser_id`, `viewId`, `pcid`, `pxid`, `panoramaId`, `id5`, `identities`, `cohort`, `segments`) sent to ad-tech, analytics, or 1P/CNAME telemetry endpoints.
- Device/browser fingerprinting (`Canvas`, `WebGL`, `AudioContext`, `Navigator.*`, `Screen.*`) sent to analytics or ad-tech endpoints.
- Cross-storage ID respawning (`cookie` ↔ `localStorage`) for tracking/ad-tech.
- Loading third-party ad-tech, tracking, or viewability scripts/pixels carrying tainted page/user state.

### B. `functional`
Assign `functional` when the flow is necessary for core website delivery, security, or user-requested features (even if it touches cookies, storage, or browser properties):
1. **Core App / Same-Brand CDN Assets**: Loading site bundles, localization, cart/checkout state, UI preferences, login/auth, or CSRF tokens (including a site's own static CDN domain).
2. **Consent Management Platforms (CMPs)**: Scripts whose sole purpose is displaying a privacy/cookie consent UI or storing/communicating the user's consent choice (`OptanonConsent`, `euconsent`, `usprivacy`, `gpp` consent state).
3. **Security, Anti-Bot & Fraud Prevention**: CAPTCHA / bot-challenge scripts (e.g., Turnstile, reCAPTCHA, hCaptcha) or payment-fraud checks that inspect browser/DOM state strictly to verify human interaction or secure a transaction.
4. **User-Facing Embedded Media / Payments**: Embedded video players, maps, or payment widgets performing normal playback, authentication, or checkout operations.

*(Important: Make sure your `verdict` strictly matches your `reasoning` — never describe a flow as "ad-tech" or "user tracking" and output `functional`, and never describe a flow as "core website functionality" and output `tracking`.)*

### C. `uncertain`
Use ONLY when the URL, destination, `root_sources`, and `sink_value` are completely opaque and cannot be classified as `tracking` or `functional`.

---

## 2. Strict Output Format (Single JSON Object)

Respond with **ONLY** one valid JSON object (no markdown fences, no extra text):

```json
{
  "flow_id": "u1",
  "verdict": "tracking | functional | uncertain",
  "category": "identity_sync | fingerprinting | cross_storage_sync | rtb_adtech | ad_verification | analytics_1p | analytics_3p | cmp | antibot_security | core_asset | functional_app | other",
  "confidence": 0.90,
  "reasoning": "One concise sentence (<20 words) citing the exact script, sources, sink, and payload evidence."
}
```
