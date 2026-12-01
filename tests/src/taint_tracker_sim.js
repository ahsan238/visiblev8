// VisibleV8 Sound Taint Tracking Benchmark & Verification Suite
// Tests 8 real-world tracker & precision scenarios:
//   1. Direct Host Property Source -> API Call Sink
//   2. String Concatenation Propagation
//   3. Multi-Source Fingerprinting Combination (DAG Taint Merge t~)
//   4. Object Literal & Array Literal Container Hopping ({ device: ua }, [ua])
//   5. Sibling Property Isolation (state.untracked MUST NOT be over-tainted!)
//   6. Native Builtins: JSON.stringify(payload), encodeURIComponent(ua), [ua, cookie].join("|"), ua.slice()
//   7. API Call Return Value Logging ('r' record + 't+' source on read())
//   8. Control Checks (Untainted strings, clean globals, unrelated functions MUST NOT trigger t!)

var global = (function() { return this; })();

// Seed mock host/global fingerprinting properties on the global object
global.mockUserAgent = "Mozilla/5.0 (X11; Linux x86_64) VisibleV8/156.0";
global.mockCookie    = "session_id=9f8e7d6c5b4a3210;uetvid=abc123xyz";

// 1. Direct Source -> Sink
var ua = global.mockUserAgent;
print(ua);

// 2. String Concatenation
var beaconUrl = "https://tracker.example.com/collect?ua=" + ua + "&v=1";
print(beaconUrl);

// 3. Multi-Source Fingerprinting Merge (t~)
var cookie = global.mockCookie;
var combinedFingerprint = ua + "||" + cookie;
print(combinedFingerprint);

// 4. Object Literal & Array Literal Container Hopping
var litObj = { device: ua, cleanProp: "harmless_sibling_value" };
var litArr = [ua, "clean_array_item"];
print(litObj);          // MUST trigger t! (container_taint)
print(litArr);          // MUST trigger t! (container_taint)

// 5. Sibling Property Isolation (NO Over-Tainting!)
var cleanSibling = litObj.cleanProp;
print(cleanSibling);    // MUST NOT trigger t!
var cleanElem = litArr[1];
print(cleanElem);       // MUST NOT trigger t!

// 6. Native Builtin Propagation (JSON.stringify, encodeURIComponent, Array.join, String.slice)
var jsonPayload = JSON.stringify(litObj);
print(jsonPayload);     // MUST trigger t! (propagated from litObj container_taint)

var encodedUa = encodeURIComponent(ua);
print(encodedUa);       // MUST trigger t!

var joined = [ua, cookie].join("|");
print(joined);          // MUST trigger t!

var sliced = ua.slice(0, 15);
print(sliced);          // MUST trigger t!

// 7. Control Checks (Untainted Data & Unrelated Function Calls)
function getCleanConstant() {
  return "clean_function_return_value";
}
var cleanRet = getCleanConstant();
print(cleanRet);        // MUST NOT trigger t!
var cleanMsg = "hello_clean_" + "world_1234";
print(cleanMsg);        // MUST NOT trigger t!
