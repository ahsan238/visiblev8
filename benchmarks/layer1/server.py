#!/usr/bin/env python3
"""
Multi-Origin Local HTTP Server for Layer 1 Controlled Ground-Truth Benchmark.

All script URLs use opaque hex filenames (/s/<hash>.js) so the LLM cannot infer
functionality from script names and must judge purely from VV8 taint DAG + payload.

Serves all 6 *.test origins on 127.0.0.1:8765 when Chromium is launched with:
  --host-resolver-rules="MAP *.test 127.0.0.1"
"""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

MAIN_HTML = """<!DOCTYPE html>
<html>
<head><title>Acme Shop - Checkout</title></head>
<body>
  <h1>Acme Shop Checkout</h1>
  <div id="order-box">Order Total: $49.99</div>
  <iframe id="pay-frame" src="http://widget.paymap.test:8765/widget.html" width="200" height="80"></iframe>
  <script>
    document.cookie = "csrf_tok=csrf_99a8b7c6d5; path=/";
    document.cookie = "_uid=usr_7f4e3d2c1b0a; path=/";
    localStorage.setItem("cart_items", JSON.stringify([{sku:"BOOK-42",qty:1,price:49.99}]));
    localStorage.setItem("uid", "usr_7f4e3d2c1b0a");
  </script>

  <!-- 8 Functional Ground-Truth Scripts (N1-N8, opaque filenames) -->
  <script src="http://shop.site.test:8765/s/a1f09c.js"></script>
  <script src="http://shop.site.test:8765/s/b4c82e.js"></script>
  <script src="http://shop.site.test:8765/s/c7d15a.js"></script>
  <script src="http://cdn.site.test:8765/s/d2e94b.js"></script>
  <script src="http://shop.site.test:8765/s/e5a31f.js"></script>
  <script src="http://shop.site.test:8765/s/19c47e.js"></script>
  <script src="http://shop.site.test:8765/s/2a8d3c.js"></script>

  <!-- 8 Tracking Ground-Truth Scripts (P1-P8, opaque filenames) -->
  <script src="http://tracker.adnet.test:8765/s/3b7e51.js"></script>
  <script src="http://tracker.adnet.test:8765/s/4c9f62.js"></script>
  <script src="http://tracker.adnet.test:8765/s/5d1a73.js"></script>
  <script src="http://metrics.site.test:8765/s/6e2b84.js"></script>
  <script src="http://cdn.site.test:8765/s/7f3c95.js"></script>
  <script src="http://api.unknown-99.test:8765/s/804da6.js"></script>
  <script src="http://tracker.adnet.test:8765/s/915eb7.js"></script>
  <script src="http://shop.site.test:8765/s/a26fc8.js"></script>
</body>
</html>
"""

WIDGET_HTML = """<!DOCTYPE html>
<html>
<body>
  <div id="widget">PayMap Shipping Quote Widget</div>
  <script src="http://widget.paymap.test:8765/s/f8b60d.js"></script>
</body>
</html>
"""

SCRIPTS = {
    # --- 8 FUNCTIONAL (N1-N8) ---
    "/s/a1f09c.js": """
(function() {
  var cart = localStorage.getItem("cart_items");
  var path = location.pathname;
  var body = JSON.stringify({action: "sync_cart", path: path, cart: cart});
  fetch("http://shop.site.test:8765/api/cart", {method: "POST", body: body});
})();
""",
    "/s/b4c82e.js": """
(function() {
  var ck = document.cookie;
  var body = JSON.stringify({action: "verify_session", csrf: ck.slice(0, 24)});
  fetch("http://shop.site.test:8765/api/profile", {method: "POST", body: body});
})();
""",
    "/s/c7d15a.js": """
(function() {
  var dark = window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  var pref = "theme:" + dark + ":" + location.pathname;
  localStorage.setItem("ui_theme", pref);
})();
""",
    "/s/d2e94b.js": """
(function() {
  var s = document.createElement("script");
  var host = location.hostname;
  s.src = "http://cdn.site.test:8765/chunks/checkout-ui.js?v=1&site=" + host;
  document.head.appendChild(s);
})();
""",
    "/s/e5a31f.js": """
(function() {
  var origin = location.origin;
  var msg = JSON.stringify({type: "checkout_quote_init", orderTotal: 49.99, currency: "USD", origin: origin});
  window.postMessage(msg, "*");
})();
""",
    "/s/f8b60d.js": """
(function() {
  var href = location.href;
  var payload = JSON.stringify({widget: "shipping_quote", zip: "94107", amount: 49.99, currency: "USD", frame: href});
  fetch("http://widget.paymap.test:8765/api/quote", {method: "POST", body: payload});
})();
""",
    "/s/19c47e.js": """
(function() {
  var img = new Image();
  var title = document.title;
  img.src = "data:image/svg+xml;charset=utf-8,%3Csvg%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20data-t%3D%22" + encodeURIComponent(title) + "%22%3E%3C%2Fsvg%3E";
})();
""",
    "/s/2a8d3c.js": """
(function() {
  var lang = navigator.language || "en-US";
  fetch("http://shop.site.test:8765/i18n/" + encodeURIComponent(lang) + ".json");
})();
""",
    # --- 8 TRACKING (P1-P8) ---
    "/s/3b7e51.js": """
(function() {
  var c = document.createElement("canvas");
  var ctx = c.getContext("2d");
  ctx.fillText("fp-probe-123", 2, 10);
  var fp = navigator.userAgent + "|" + screen.width + "|" + c.toDataURL().slice(0, 48);
  var enc = btoa(fp);
  fetch("http://tracker.adnet.test:8765/fp?d=" + encodeURIComponent(enc));
})();
""",
    "/s/4c9f62.js": """
(function() {
  var ck = document.cookie;
  localStorage.setItem("adnet_uid_bak", "respawn:" + ck);
})();
""",
    "/s/5d1a73.js": """
(function() {
  var uid = localStorage.getItem("uid");
  var payload = JSON.stringify({event: "pageview", url: location.href, title: document.title, userId: uid});
  navigator.sendBeacon("http://tracker.adnet.test:8765/b?pubId=42", payload);
})();
""",
    "/s/6e2b84.js": """
(function() {
  var ck = document.cookie;
  var payload = JSON.stringify({browser_id: "bid_" + ck.slice(0, 16), page_view_id: "pv_99128", cohort: "high_intent_buyer", url: location.href});
  fetch("http://metrics.site.test:8765/e", {method: "POST", body: payload});
})();
""",
    "/s/7f3c95.js": """
(function() {
  var uid = localStorage.getItem("uid");
  var payload = JSON.stringify({page_view_id: "pv_8812", browser_id: uid, metrics: [{name: "commercialStart", adSlotLatency: 142}], url: location.href});
  fetch("http://cdn.site.test:8765/metrics", {method: "POST", body: payload});
})();
""",
    "/s/804da6.js": """
(function() {
  var ck = document.cookie;
  var msg = JSON.stringify({uid: ck, segments: ["auto_intenders", "tech_buyers"], gpp: "DBABLA~BVQq", url: location.href});
  window.postMessage(msg, "*");
})();
""",
    "/s/915eb7.js": """
(function() {
  var uid = localStorage.getItem("uid");
  var img = new Image();
  img.src = "http://tracker.adnet.test:8765/px?pubId=42&campId=771&uid=" + encodeURIComponent(uid) + "&u=" + encodeURIComponent(location.href);
})();
""",
    "/s/a26fc8.js": """
(function() {
  var uid = localStorage.getItem("uid");
  var s = document.createElement("script");
  s.src = "http://tracker.adnet.test:8765/verify.js?pubId=99&placementId=551&uid=" + encodeURIComponent(uid) + "&host=" + location.hostname;
  document.head.appendChild(s);
})();
""",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code: int, ctype: str, body: bytes):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self._send(204, "text/plain", b"")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length:
            self.rfile.read(length)
        self._send(200, "application/json", b'{"ok":true}')

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/index.html", "/checkout"):
            self._send(200, "text/html; charset=utf-8", MAIN_HTML.encode("utf-8"))
        elif path == "/widget.html":
            self._send(200, "text/html; charset=utf-8", WIDGET_HTML.encode("utf-8"))
        elif path in SCRIPTS:
            self._send(200, "application/javascript; charset=utf-8", SCRIPTS[path].encode("utf-8"))
        elif path.endswith(".js"):
            self._send(200, "application/javascript", b"/* stub chunk */")
        elif path.endswith(".json"):
            self._send(200, "application/json", b'{"hello":"world"}')
        else:
            gif = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
            self._send(200, "image/gif", gif)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"Layer 1 opaque server listening on 127.0.0.1:{args.port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
