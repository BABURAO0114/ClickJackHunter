# !/usr/bin/env python3
# clickjack_check.py
import re, textwrap, requests
from urllib.parse import urlparse

TIMEOUT = 12

def parse_csp(csp_value: str):
    directives = {}
    for part in re.split(r';\s*', csp_value.strip()):
        if not part:
            continue
        k, *v = part.split(None, 1)
        directives[k.lower()] = v[0].strip() if v else ""
    return directives

def analyze(url):
    r = requests.get(url, timeout=TIMEOUT, allow_redirects=True, headers={
        "User-Agent": "Clickjack-Tester/1.0"
    })
    final_url = r.url
    origin = f"{urlparse(final_url).scheme}://{urlparse(final_url).netloc}"

    hdrs = {k.lower(): v for k,v in r.headers.items()}
    xfo = hdrs.get("x-frame-options", "")
    csp = hdrs.get("content-security-policy", "") + ("\n" + hdrs.get("content-security-policy-report-only","") if hdrs.get("content-security-policy-report-only") else "")

    verdict = "UNKNOWN"
    reasons = []

    if xfo:
        xv = xfo.strip().lower()
        if "deny" in xv:
            verdict = "PROTECTED"
            reasons.append(f"X-Frame-Options: {xfo!r} (blocks all framing)")
        elif "sameorigin" in xv:
            verdict = "PROTECTED (same-origin only)"
            reasons.append(f"X-Frame-Options: {xfo!r} (blocks cross-origin framing)")
        elif "allow-from" in xv:
            verdict = "PARTIAL (legacy allow-from)"
            reasons.append(f"X-Frame-Options uses legacy ALLOW-FROM: {xfo!r}")
        else:
            reasons.append(f"Unrecognized X-Frame-Options: {xfo!r}")

    fa = None
    if csp:
        all_csps = [line.strip() for line in csp.splitlines() if line.strip()]
        for line in all_csps:
            d = parse_csp(line)
            if "frame-ancestors" in d:
                fa = d["frame-ancestors"].lower()
                break

    if fa is not None:
        if "'none'" in fa:
            verdict = "PROTECTED"
            reasons.append("CSP frame-ancestors 'none'")
        elif "*" in fa:
            verdict = "VULNERABLE"
            reasons.append("CSP frame-ancestors * (any origin allowed)")
        elif "'self'" in fa and not verdict.startswith("PROTECTED"):
            verdict = "PROTECTED (same-origin only)"
            reasons.append("CSP frame-ancestors 'self'")
        elif fa.strip():
            verdict = "PARTIAL (restricted origins)"
            reasons.append(f"CSP frame-ancestors allows: {fa!r}")

    if (not xfo) and (fa is None):
        verdict = "POTENTIALLY VULNERABLE"
        reasons.append("No X-Frame-Options and no CSP frame-ancestors")

    return {
        "requested_url": url,
        "final_url": final_url,
        "origin": origin,
        "status_code": r.status_code,
        "x_frame_options": xfo or "(none)",
        "csp_sample": (csp.splitlines()[0] if csp else "(none)"),
        "frame_ancestors": (fa if fa is not None else "(none)"),
        "verdict": verdict,
        "reasons": reasons
    }

def poc_html(target_url):
    return textwrap.dedent(f"""\
    <!-- Clickjacking PoC — educational use only -->
    <html>
    <head>
      <meta charset="utf-8">
      <title>Clickjacking PoC</title>
      <style>
        html,body {{ margin:0; height:100%; }}
        .trap {{
          position:relative; width:800px; height:600px; margin:40px auto;
          border:1px dashed #999;
        }}
        iframe {{
          position:absolute; top:0; left:0; width:100%; height:100%;
          opacity:0.01;
          pointer-events:auto;
          border:0;
        }}
        .lure {{
          position:absolute; top:240px; left:260px; z-index:2;
          padding:18px 28px; border-radius:14px; box-shadow:0 8px 20px rgba(0,0,0,.15);
          font:700 18px/1 system-ui; background:#fff; cursor:pointer;
        }}
      </style>
    </head>
    <body>
      <h2 style="text-align:center">Demo: Click the button</h2>
      <div class="trap">
        <div class="lure">▶ Play Video</div>
        <iframe src="{target_url}" sandbox="allow-forms allow-scripts"></iframe>
      </div>
    </body>
    </html>
    """)

def main():
    # Interactive input
    url = input("Enter target URL: ").strip()
    if not url.startswith("http"):
        url = "https://" + url
    try:
        res = analyze(url)
        print("\n=== " + res["requested_url"] + " ===")
        print("Final URL     :", res["final_url"])
        print("Status        :", res["status_code"])
        print("X-Frame-Options:", res["x_frame_options"])
        print("CSP (line 1)  :", res["csp_sample"])
        print("frame-ancestors:", res["frame_ancestors"])
        print("Verdict       :", res["verdict"])
        if res["reasons"]:
            print("Why           : " + " | ".join(res["reasons"]))
        if "VULNERABLE" in res["verdict"] or "POTENTIALLY" in res["verdict"]:
            print("\n--- PoC HTML (save as poc.html and open in different origin) ---")
            print(poc_html(res["final_url"]))
    except requests.exceptions.RequestException as e:
        print(f"[!] Error fetching {url}: {e}")

if __name__ == "__main__":
    main()
