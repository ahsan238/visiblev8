#!/usr/bin/env python3
"""
Populates evidence-backed Gold-Standard assessments for all 120 Layer 3 flows,
combining public documentation/vendor intelligence with VV8 dynamic taint evidence.

Writes:
  - benchmarks/layer3/layer3_assessed.json
  - benchmarks/layer3/layer3_assessed.csv
(Leaves layer3_gold.json / layer3_adjudication.csv untouched until user approves.)
"""

import csv
import json
from pathlib import Path

L3_DIR = Path(__file__).resolve().parent

# uid -> (gold_label, gold_tag, reasoning)
ASSESSMENTS = {
    # --- STRATUM 1: disagree_esc_track_l2_func (24 flows) ---
    "u61": ("functional", "cmp", "Google Funding Choices CMP (fundingchoicesmessages.google.com); VV8 shows postMessage returning __uspapiReturn consent API object."),
    "u77": ("tracking", "identity_sync", "ID5 cross-site identity resolution (id5-api.js hosted on cdn.delivrfy.cloud, unlisted in EP/DC); VV8 shows Location/MessageEvent -> cross-frame postMessage."),
    "u78": ("functional", "antibot_security", "HUMAN/PerimeterX anti-bot iframe (js.crcldu.com with PerimeterX app ID a=PXu6b0qd2S on Walmart); VV8 shows frameReady handshake postMessage."),
    "u124": ("functional", "antibot_security", "HUMAN/PerimeterX bot mitigation (client.px-cloud.net/PXJ770cP7Y); VV8 shows Navigator.platform + _pxAppId -> base64 localStorage token for bot defense."),
    "u125": ("functional", "antibot_security", "HUMAN/PerimeterX bot mitigation cookie (_px2); VV8 shows cookie/hostname -> HTMLDocument.cookie persistence for Home Depot bot defense."),
    "u150": ("functional", "antibot_security", "HUMAN/PerimeterX bot mitigation on TechCrunch (client.px-cloud.net/PXz2KODxPc); VV8 shows base64 challenge TTL token written to localStorage."),
    "u151": ("functional", "antibot_security", "HUMAN/PerimeterX bot mitigation session cookie (pxcts) on TechCrunch; VV8 shows cookie/DOM state -> HTMLDocument.cookie for bot defense."),
    "u184": ("tracking", "identity_sync", "Permutive CDP/audience-targeting Web Worker running from blob:https://www.wired.com (evades domain filter lists); VV8 shows IndexedDB/XHR -> XHR send of UUID + cohort IDs."),
    "u198": ("functional", "cmp", "Google Funding Choices CMP storing FCCDCF consent state cookie on TechCrunch; VV8 shows cookie write of standard Funding Choices consent string."),
    "u219": ("functional", "antibot_security", "HUMAN/PerimeterX bot-mitigation iframe (ri.px-cloud.net, app ID PXGWPp4wUS on Target); VV8 shows MessageChannel/btoa -> postMessage anti-bot telemetry."),
    "u259": ("tracking", "rtb_adtech", "1P-proxied Google Ads remarketing on USA Today (obfuscated path /uaxobl/...); VV8 proves cookie+Location -> fetch(google.com/rmkt/collect?...&en=conversion)."),
    "u276": ("tracking", "analytics_1p", "Home Depot Adobe Experience Platform Alloy analytics (assets.thdstatic.com/analytics/sync/...); VV8 shows Window.amigoData/NREUM -> localStorage Adobe clickData."),
    "u287": ("functional", "antibot_security", "HUMAN/PerimeterX 1P-proxied init script (walmart.com/px/PXu6b0qd2S/init.js); VV8 shows XHR open to collector-PXu6b0qd2S.px-cloud.net for bot mitigation."),
    "u345": ("functional", "antibot_security", "Stripe Radar payment fraud-detection telemetry (m.stripe.network/out-4.5.45.js on NPR); VV8 shows Navigator/Plugins -> btoa -> XHR send for anti-fraud verification."),
    "u363": ("tracking", "analytics_1p", "Home Depot 1P data-collection SDK (assets.thdstatic.com/data-collection/...); VV8 shows 2-year persistent tracking UUID cookie thda.u written to .homedepot.com."),
    "u367": ("functional", "survey_feedback", "Qualtrics Site Intercept feedback/survey loader on Home Depot; VV8 shows Location.hostname/digitalData -> dynamic chunk script load for survey widget."),
    "u368": ("functional", "survey_feedback", "Qualtrics Site Intercept Targeting.php check on Home Depot; VV8 shows digitalData -> XHR open to evaluate whether to show customer feedback survey."),
    "u402": ("functional", "antibot_security", "HUMAN/PerimeterX 1P init script on Walmart creating js.crcldu.com anti-bot iframe (a=PXu6b0qd2S); VV8 shows atob -> HTMLIFrameElement.src."),
    "u404": ("functional", "antibot_security", "HUMAN/PerimeterX 1P init script on Walmart sending anti-bot beacon to collector-PXu6b0qd2S.px-cloud.net/api/v2/collector/beacon."),
    "u468": ("functional", "survey_feedback", "Qualtrics Site Intercept (gov1.siteintercept.qualtrics.com) on USA.gov; VV8 shows Location.href -> XHR open to Targeting.php for government citizen feedback survey."),
    "u469": ("functional", "survey_feedback", "Qualtrics Site Intercept chunk loader on USA.gov; VV8 shows Location.href -> HTMLScriptElement.src loading Qualtrics feedback UI module."),
    "u491": ("functional", "antibot_security", "HUMAN/PerimeterX bot mitigation on TechCrunch (client.px-cloud.net); VV8 shows XHR open to ift.px-cloud.net/ns for anti-bot challenge verification."),
    "u495": ("tracking", "rtb_adtech", "Jetpack Digital ad-tech script (ads.jetpackdigital.com, unlisted in EP/DC) on TechCrunch; VV8 shows cookie+Location -> Image.src tracking pixel to tracking.jetpackdigital.com/jpt."),
    "u496": ("tracking", "rtb_adtech", "Jetpack Digital line-item ad tracker (jpdli.js) on TechCrunch; VV8 shows cookie+Location -> Image.src tracking pixel to tracking.jetpackdigital.com/jpt."),

    # --- STRATUM 2: disagree_esc_func_l2_track (63 flows) ---
    "u1": ("functional", "cmp", "Google Tag Manager on Al Jazeera explicitly DELETING _ga cookie (value=deleted, expires=1970); VV8 sink_value proves cookie removal rather than tracking."),
    "u9": ("functional", "core_asset", "PubCID script (fastclick.net) performing a benign localStorage availability probe (__localStorage_test__); no user ID or page state persisted in this specific flow."),
    "u17": ("functional", "rum_telemetry", "Cloudflare Web Analytics / Insights RUM beacon (static.cloudflareinsights.com); VV8 shows pageloadId + navigation timing (startTime, nt:navigate) for performance monitoring."),
    "u30": ("tracking", "rtb_adtech", "Snapchat Pixel (sc-static.net/scevent.min.js) on Ars Technica; even though clearing _screload cookie, it is a 3P ad-retargeting pixel SDK reading cookie/title/DOM."),
    "u34": ("functional", "cmp", "Google Tag Manager on USA.gov explicitly DELETING _ga cookie (value=deleted, expires=1970) for consent compliance; VV8 sink_value confirms deletion."),
    "u53": ("functional", "cmp", "OneTrust CMP (cdn.cookielaw.org/otSDKStub.js) on IKEA querying geolocation.onetrust.com to determine GDPR/CCPA consent jurisdiction."),
    "u72": ("tracking", "analytics_3p", "Piano/Tinypass (cdn.tinypass.com) on NBC News; VV8 shows base64-encoded userSegments (_pcus cookie with Composer audience segments) — audience segmentation/profiling."),
    "u91": ("tracking", "identity_sync", "Permutive CDP (edge.permutive.app) on Ars Technica; VV8 shows postMessage with eventSourceId, organizationId, permutiveConfig (Qwen3 misread 'consent:#T' as CMP)."),
    "u107": ("functional", "antibot_security", "AWS WAF Bot Control (sdk.awswaf.com/challenge.js) on Ars Technica; VV8 shows getRandomValues -> localStorage WAF challenge token for bot protection."),
    "u118": ("tracking", "rtb_adtech", "Freestar Prebid.js header-bidding auction script (a.pub.network/aljazeera-com/prebid.js); VV8 shows Location/URL -> fetch Request for programmatic RTB ad bidding."),
    "u119": ("functional", "paywall_media", "JWPlayer video SDK (ssl.p.jwpcdn.com/jwpsrv.js) on NBC News; VV8 shows Image.src ping to prd.jwpltx.com/v1/error/ping.gif (player error telemetry)."),
    "u123": ("tracking", "identity_sync", "Permutive CDP (edge.permutive.app) on NPR; VV8 shows cookie+Location+title -> postMessage with eventSourceId & permutiveConfig (audience tracking, not a CMP)."),
    "u130": ("functional", "antibot_security", "AWS WAF Bot Control (edge.sdk.awswaf.com/challenge.js) on Hugging Face; VV8 shows aws-waf-token cookie written strictly for WAF bot verification."),
    "u141": ("tracking", "rtb_adtech", "Freestar Pubfig ad-monetization engine (a.pub.network/aljazeera-com/pubfig.engine.js); VV8 shows POST fetch sending messageId, pageId, and url for ad-auction telemetry."),
    "u143": ("functional", "rum_telemetry", "Datadog Browser RUM (datadoghq-browser-agent.com/datadog-rum.js) on NPR; VV8 shows _dd_s RUM session cookie for real-user performance/error monitoring."),
    "u148": ("tracking", "analytics_1p", "1P-proxied Google Tag Manager (gtm.mozilla.org) setting persistent 2-year _ga_MQ7767QQQW analytics cookie on mozilla.org; VV8 proves GA4 tracking cookie creation."),
    "u149": ("functional", "rum_telemetry", "New Relic Browser RUM (bam.nr-data.net/rum/2/...) on Docker; VV8 shows XHR open sending page load timing (rst=10922) for application performance monitoring."),
    "u169": ("functional", "antibot_security", "AWS WAF Bot Control (sdk.awswaf.com/challenge.js) on Ars Technica; VV8 shows fetch posting existing_token for AWS WAF bot-challenge verification."),
    "u172": ("functional", "functional_app", "OneSignal Web Push SDK (cdn.onesignal.com) on Al Jazeera storing notification opt-out flag (os_optedOut) in localStorage; functional push-notification preference."),
    "u179": ("functional", "functional_app", "Amigo feature-flag/A-B rollout loader (tag.getamigo.io) on Home Depot; VV8 shows localStorage storing fulfilment_1_0/homepage_percentage rollout variants (no user ID)."),
    "u185": ("functional", "antibot_security", "AWS WAF Bot Control (token.awswaf.com/challenge.js) on Goodreads; VV8 shows aws-waf-token cookie written for bot challenge protection."),
    "u193": ("tracking", "analytics_1p", "Plausible 1P analytics on Hugging Face (/js/script.js); VV8 shows POST fetch sending behavioral engagement + scroll-depth (n:engagement, sd:5, loggedIn) telemetry."),
    "u214": ("tracking", "analytics_3p", "Piano/Tinypass (cdn.tinypass.com) on NBC News; VV8 shows localStorage storing __tp-exrs and __tp-gaAccount (cross-linking Tinypass with Google Analytics)."),
    "u225": ("functional", "antibot_security", "Akamai Bot Manager sensor_data payload fired via Ensighten Bootstrap.js on Best Buy; VV8 sink_value is Akamai anti-bot telemetry (sensor_data)."),
    "u226": ("functional", "cmp", "Ensighten Privacy CMP (nexus.ensighten.com/bestbuy/privacy_prod/Bootstrap.js); VV8 shows localStorage storing GDPR/geo consent jurisdiction (gdpr:0, country, subdivision)."),
    "u233": ("functional", "antibot_security", "AWS WAF Bot Control (edge.sdk.awswaf.com/challenge.js) on Hugging Face; VV8 shows fetch to /mp_verify?region=us-east-2 for bot verification."),
    "u234": ("tracking", "analytics_1p", "1P-proxied GA4 beacon (gtm.mozilla.org/g/collect?v=2&tid=G-MQ7767QQQW); VV8 proves Location/URL -> fetch to Google Analytics 4 collect endpoint."),
    "u235": ("tracking", "analytics_1p", "1P-proxied GTM service worker iframe (gtm.mozilla.org) sending clientId 888124443281052 via postMessage for GA4/GTM telemetry."),
    "u266": ("functional", "paywall_media", "JWPlayer video SDK (ssl.p.jwpcdn.com/jwpsrv.js) on NPR; VV8 shows Image.src error ping to prd.jwpltx.com/v1/error/ping.gif for video player diagnostics."),
    "u268": ("tracking", "rtb_adtech", "Google Interactive Media Ads SDK (imasdk.googleapis.com/ima3_dai_debug.js) on CBS News; VV8 shows Location+Navigator.language -> postMessage for video ad insertion."),
    "u281": ("functional", "antibot_security", "CHEQ invalid-traffic/bot-detection TLD probe cookie (__cheq_tld_*, Max-Age=0) via Ensighten on Best Buy; immediately expired domain probe for bot security."),
    "u282": ("functional", "antibot_security", "Akamai Bot Manager 1P sensor endpoint (/ces-AZ/...) called via Ensighten Bootstrap.js on Best Buy; standard Akamai anti-bot challenge URL."),
    "u293": ("tracking", "analytics_1p", "Plausible analytics (analytics.python.org) on PyPI; VV8 shows POST fetch sending user engagement + scroll-depth (sd:21, url, displayed translation) analytics."),
    "u296": ("functional", "antibot_security", "AWS WAF Bot Control (edge.sdk.awswaf.com/challenge.js) on Hugging Face; VV8 shows fetch posting existing_token for bot-challenge verification."),
    "u299": ("tracking", "analytics_1p", "Plausible analytics (analytics.python.org/api/event) on docs.python.org; VV8 shows URL.origin -> fetch to analytics event collection endpoint."),
    "u300": ("tracking", "analytics_1p", "Plausible analytics on docs.python.org; VV8 shows Location.href -> POST fetch sending engagement & scroll-depth (sd:30, e:6030) behavioral metrics."),
    "u301": ("tracking", "analytics_1p", "1P-proxied GTM/GA4 script (gtm.mozilla.org) executing credentials:include GET fetch with Location/google_tag_data taint."),
    "u302": ("tracking", "analytics_1p", "1P-proxied GTM/GA4 script (gtm.mozilla.org) posting Location/google_tag_data to gtm.mozilla.org service worker iframe."),
    "u303": ("tracking", "analytics_1p", "1P-proxied GTM/GA4 script (gtm.mozilla.org) sending persistent clientId 888124443281052 via postMessage."),
    "u304": ("tracking", "analytics_1p", "1P-proxied GTM service worker (gtm.mozilla.org/_/service_worker/sw.js) relaying clientId 888124443281052 stats via postMessage."),
    "u320": ("tracking", "analytics_1p", "Internet Archive 1P analytics (analytics-handler.js); VV8 shows sendBeacon to athena.archive.org/0.gif with visitor=new, loadtime, fontSize, devicePixelRatio."),
    "u353": ("tracking", "rtb_adtech", "CBS News video-embed bundle dynamically loading Google IMA video ad SDK (imasdk.googleapis.com/ima3_dai_debug.js) with Navigator.userAgent/Location taint."),
    "u365": ("functional", "rum_telemetry", "New Relic Browser RUM (bam.nr-data.net) on Home Depot; VV8 shows Window.NREUM -> XHR open sending transaction load time (rst=24830) for RUM monitoring."),
    "u379": ("functional", "cmp", "Ensighten Privacy CMP (nexus.ensighten.com) on Best Buy calling t.nc0.co/pc/bestbuy/privacy?ensDisableTracking=user to fetch geo/GDPR consent rules."),
    "u394": ("tracking", "analytics_3p", "Shopify 1P-proxied GTM (gtm.shopify.com) firing Image.src beacon directly to analytics.google.com/g/s/collect (GA4 tracking exfiltration)."),
    "u396": ("tracking", "rtb_adtech", "Shopify 1P-proxied GTM (gtm.shopify.com) firing Microsoft Bing Ads UET tracking pixel (c.bing.com/c.gif?vid=8610d197...&Red3=BACID_12021367)."),
    "u426": ("functional", "cmp", "Cloudflare 1P-proxied OneTrust CMP (ot.www.cloudflare.com/otBannerSdk.js) sending consent receipt to privacyportal.onetrust.com/request/v1/consentreceipts."),
    "u443": ("tracking", "analytics_3p", "Stripe marketing CDN (b.stripecdn.com/GoogleTagManager.bundle.js) dynamically loading www.googletagmanager.com/gtm.js for marketing/analytics tagging."),
    "u448": ("tracking", "analytics_1p", "1P-proxied GTM (gtm.mozilla.org) loading sw_iframe.html with Location/google_tag_data taint for GA4 tag execution."),
    "u449": ("tracking", "analytics_1p", "1P-proxied GTM loader (gtm.mozilla.org/script/?id=GTM-MW3R8V) dynamically loading tag container script with Location/google_tag_data taint."),
    "u450": ("tracking", "analytics_1p", "1P-proxied GTM service worker iframe (gtm.mozilla.org) posting message back to www.mozilla.org with google_tag_data taint."),
    "u461": ("tracking", "analytics_3p", "Segment CDP tracking (api.segment.io/v1/p) fired from Docker; VV8 proves cookie+Location+title -> fetch to Segment page-view tracking endpoint."),
    "u462": ("tracking", "analytics_3p", "Google Analytics Universal (www.google-analytics.com/j/collect?t=pageview) fired from Docker; VV8 proves cookie+Location+title -> XHR open."),
    "u463": ("tracking", "analytics_3p", "6sense B2B deanonymization/ABM tracker (ipv6.6sc.co) fired from Docker; VV8 proves cookie+Location+dataLayer -> XHR open to 6sense IP-matching endpoint."),
    "u471": ("tracking", "analytics_3p", "Siteimprove Analytics (siteimproveanalytics.com) on USA.gov; VV8 proves Location.href -> 3-year persistent tracking UUID cookie (nmstat=fc08a881...)."),
    "u472": ("tracking", "analytics_3p", "Siteimprove Analytics pixel (51567.global.siteimproveanalytics.io/image.aspx) on USA.gov; VV8 proves Location.href -> Image.src analytics beacon."),
    "u473": ("functional", "functional_app", "USA.gov 1P footer JS fetching live call-center wait time JSON (s3-us-gov-west-1.amazonaws.com/.../waittime.json); EasyPrivacy false positive on S3/protocol."),
    "u478": ("functional", "paywall_media", "GTM on NASA.gov injecting an embedded YouTube video iframe (youtube.com/embed/OcSLIfTf4uY); media embed rather than tracking beacon."),
    "u479": ("tracking", "analytics_3p", "Parse.ly audience analytics (wp-parsely) on NASA.gov; VV8 proves cookie+Location.href -> fetch(api.parsely.com/v2/profile?uuid=pid=e7add94a...)."),
    "u513": ("functional", "rum_telemetry", "Internet Archive self-hosted Sentry error/crash reporting (sink.archive.org/api/2/envelope/?sentry_version=7); VV8 shows PerformanceResourceTiming -> Sentry RUM."),
    "u526": ("tracking", "rtb_adtech", "Snapchat Pixel (sc-static.net/scevent.min.js) on Wired; VV8 shows HTMLDocument.referrer -> cross-frame postMessage for Snapchat ad conversion tracking."),
    "u531": ("functional", "antibot_security", "AWS WAF Bot Control (token.awswaf.com/challenge.js) on Goodreads; VV8 shows URL.href -> fetch to /mp_verify?region=us-east-1 for bot verification."),
    "u532": ("functional", "cmp", "LiveRamp Privacy Manager CMP (launchpad.privacymanager.io) on Weather.com storing geo/country consent jurisdiction ({country:US}) in localStorage."),

    # --- STRATUM 3: uncertain (2 flows) ---
    "u95": ("functional", "antibot_security", "The Media Trust (scripts.webcontentassessor.com) malvertising/compliance scanner on Weather.com; scans page ads for malware/unauthorized scripts (not user tracking)."),
    "u122": ("tracking", "rtb_adtech", "Blockthrough adblock-recovery/ad-tech loader (btloader.com) on Al Jazeera; VV8 shows Location/URL -> POST fetch with binary ArrayBuffer payload for ad recovery."),

    # --- STRATUM 4: agree_both_track random sample (16 flows) ---
    "u359": ("tracking", "identity_sync", "Google Publisher Tags (doubleclick.net) loading Novatiq telco-ID identity resolution (cdn.fusion-platform.com/novatiq_gam_integration.min.js) on CBS News."),
    "u43": ("tracking", "session_replay", "Microsoft Clarity session-replay/heatmap tracker (scripts.clarity.ms) on Docker; VV8 proves cookie+DOM+Location -> _clsk persistent tracking cookie."),
    "u11": ("tracking", "analytics_3p", "Google Tag Manager (googletagmanager.com) on Docker dynamically loading tracking tags via TrustedScriptURL with cookie/dataLayer taint."),
    "u432": ("tracking", "rtb_adtech", "The Trade Desk universal pixel (js.adsrvr.org/up_loader.3.0.0.js) on Cloudflare firing realtimeconversion tracker to insight.adsrvr.org."),
    "u145": ("tracking", "rtb_adtech", "TikTok Ad Pixel (analytics.tiktok.com) on Shopify writing persistent 1-year ttcsid tracking cookie to .shopify.com."),
    "u116": ("tracking", "identity_sync", "Magnite/Rubicon Project user-sync script (eus.rubiconproject.com/usync.js) on The Verge; VV8 proves cookie -> localStorage multi-DSP sync cap table."),
    "u104": ("tracking", "fingerprinting", "Taboola ad-recommendation tracker (cdn.taboola.com) on NBC News; VV8 shows character-width font/canvas measurement metrics persisted to localStorage."),
    "u56": ("tracking", "rtb_adtech", "GTM on TechCrunch firing Google Ads conversion/pageview beacon (google.com/ccm/collect?auid=505038634...) with cookie+Location+title taint."),
    "u431": ("tracking", "rtb_adtech", "The Trade Desk universal pixel (up_loader.1.1.0.js) on Cloudflare firing realtimeconversion tracker to insight.adsrvr.org."),
    "u40": ("tracking", "ad_verification", "Integral Ad Science (pixel.adsafeprotected.com) on Guardian loading ad-verification config with pubId/placementId/campId."),
    "u386": ("tracking", "rtb_adtech", "TikTok Ad Pixel (analytics.tiktok.com) on Shopify persisting UUID identifier (e1ab9586-ed56-...) into localStorage."),
    "u538": ("tracking", "rtb_adtech", "Weather.com Helios script dynamically loading Assertive Yield ad-tech script from randomized anti-adblock subdomain (hq2zc2zefnwmg3wcm.ay.delivery)."),
    "u315": ("tracking", "rtb_adtech", "Blockthrough adblock-recovery iframe (btloader.com/trustedIframe.html) on The Verge posting __bt_edge_data via postMessage."),
    "u35": ("tracking", "ad_verification", "Google ActiveView ad-viewability tracker (pagead2.googlesyndication.com/ufs_web_display.js) on USA Today using cookie+Navigator.userAgent+Location -> fetch."),
    "u331": ("tracking", "identity_sync", "Yahoo ConnectID identity federation (connectid.analytics.yahoo.com) on Guardian sending GPP+URL to ups.analytics.yahoo.com/ups/58813/fed."),
    "u221": ("tracking", "rtb_adtech", "Google IMA video ad SDK (imasdk.googleapis.com) on CBS News POSTing FreeWheel ad-targeting metadata (imafw_csid, credentials:include) via fetch."),

    # --- STRATUM 5: agree_both_func random sample (15 flows) ---
    "u41": ("functional", "paywall_media", "YouTube embedded player (youtube.com/ytembeds) on NASA.gov reading local IndexedDB player state via openCursor."),
    "u39": ("functional", "paywall_media", "YouTube embedded player on NASA.gov writing player capability flag (hasSucceededOnce:true) to localStorage."),
    "u81": ("functional", "paywall_media", "Piano checkout/subscription iframe (buy-eu.piano.io) on BBC News communicating with parent frame via postMessage."),
    "u162": ("tracking", "analytics_1p", "SHARED MISS (both L2 & Qwen3 missed!): GitHub 1P analytics (githubassets.com) sendBeacon exfiltrating client_id + page_views + Navigator.userAgent/languages."),
    "u167": ("functional", "functional_app", "Vercel marketing Next.js bundle sending WebGL hero animation init params (theme, targetFps, cameraZoom) via postMessage."),
    "u340": ("functional", "antibot_security", "DataDome anti-bot CAPTCHA (ct.captcha-delivery.com) on Reuters storing datadome_ets bot-verification token in localStorage."),
    "u400": ("functional", "core_asset", "Walmart Next.js CDN chunk (i5.walmartimages.com/_next/static/chunks/_app) loading local application script /si/snr.js."),
    "u33": ("functional", "paywall_media", "YouTube embedded player (youtube.com/ytembeds) on NASA.gov loading its own player module via TrustedScriptURL."),
    "u372": ("functional", "functional_app", "IKEA 1P OAuth login token-service loading us.accounts.ikea.com/authorize iframe for user authentication."),
    "u139": ("tracking", "identity_sync", "SHARED MISS (both L2 & Qwen3 missed!): Permutive CDP Web Worker (blob:https://www.wired.com) postMessage with cohorts, activations, eventsToPublishOnPageUnload."),
    "u445": ("functional", "antibot_security", "Stripe.js v3 fraud-detection iframe loader (js.stripe.com -> m.stripe.network/inner.html) on Hugging Face."),
    "u414": ("functional", "cmp", "OneTrust CMP (cdn.cookielaw.org/otBannerSdk.js) on StackOverflow loading its own GPP consent module (otGPP.js)."),
    "u440": ("functional", "antibot_security", "Cloudflare Turnstile bot-challenge orchestrator on Newegg loading challenges.cloudflare.com/turnstile/v0/.../api.js."),
    "u364": ("tracking", "analytics_1p", "SHARED MISS (both L2 & Qwen3 missed!): Home Depot 1P analytics sync (assets.thdstatic.com/analytics/sync/.../sync.js) sending Blob via sendBeacon."),
    "u291": ("functional", "antibot_security", "Cloudflare bot-challenge interstitial on StackOverflow (/cdn-cgi/challenge-platform/...) opening internal challenge endpoint."),
}


def main():
    data = json.loads((L3_DIR / "layer3_gold.json").read_text(encoding="utf-8"))
    items = data["items"]
    missing = [it["uid"] for it in items if it["uid"] not in ASSESSMENTS]
    assert not missing, f"Missing assessments for: {missing}"

    for it in items:
        lbl, tag, note = ASSESSMENTS[it["uid"]]
        it["gold_label"] = lbl
        it["gold_tag"] = tag
        it["notes"] = note

    out_json = L3_DIR / "layer3_assessed.json"
    out_csv = L3_DIR / "layer3_assessed.csv"
    out_json.write_text(json.dumps(data, indent=2), encoding="utf-8")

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
        for row in items:
            flat = dict(row)
            flat["root_sources"] = "; ".join(row["root_sources"])
            flat["l2_matched_lists"] = ",".join(row["l2_matched_lists"])
            w.writerow({k: flat.get(k, "") for k in cols})

    print(f"Wrote all {len(items)} assessed cases -> {out_json} and {out_csv}")


if __name__ == "__main__":
    main()
