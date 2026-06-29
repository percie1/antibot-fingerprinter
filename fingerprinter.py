#!/usr/bin/env python3
"""
antibot-fingerprinter
Passive HTTP fingerprinting tool to identify WAF and anti-bot stacks
without sending active payloads or triggering detection.

Usage:
    python fingerprinter.py <url>
    python fingerprinter.py https://nike.com

Author: Percie (Ijilusi Precious Ayomide)
GitHub: https://github.com/percie1/antibot-fingerprinter
"""

import requests
import ssl
import socket
import sys
from urllib.parse import urlparse

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# _________ Signature Definitions___________
SIGNATURES = {
    "Cloudflare": {
        "headers":       ["cf-ray", "cf-cache-status", "cf-request-id", "cf-connecting-ip"],
        "server_values": ["cloudflare"],
        "cookies":       ["__cflb", "__cfduid", "cf_clearance", "__cf_bm"],
        "body_patterns": ["checking your browser", "cf-browser-verification", "cloudflare-static"]
    },
    "Akamai": {
        "headers":       ["x-check-cacheable", "x-akamai-transformed", "x-true-cache-key",
                          "x-akamai-request-id", "x-akamai-ssl-client-sid"],
        "server_values": ["akamaighost"],
        "cookies":       ["ak_bmsc", "bm_sz", "bm_sv", "_abck"],
        "body_patterns": ["_abck", "ak_bmsc", "akamaighost"]
    },
    "DataDome": {
        "headers":       ["x-datadome-cid", "x-datadome"],
        "server_values": [],
        "cookies":       ["datadome"],
        "body_patterns": ["datadome", "dd_referrer", "dd-cdn.com"]
    },
    "AWS CloudFront": {
        "headers":       ["x-amz-cf-id", "x-amz-cf-pop"],
        "server_values": [],
        "cookies":       [],
        "body_patterns": ["cloudfront.net", "amazon cloudfront"]
    },
    "PerimeterX": {
        "headers":       ["x-px-vid"],
        "server_values": [],
        "cookies":       ["_px", "_pxhd", "_pxvid", "_pxde"],
        "body_patterns": ["px-captcha", "perimeterx", "/_px/"]
    },
    "Imperva / Incapsula": {
        "headers":       ["x-iinfo", "x-cdn"],
        "server_values": ["incapsula"],
        "cookies":       ["incap_ses_", "visid_incap_", "nlbi_"],
        "body_patterns": ["incapsula", "imperva", "_imp_apg_r_"]
    },
    "Shape Security (F5)": {
        "headers":       ["x-shape-"],
        "server_values": [],
        "cookies":       ["shape_id", "shape_ver"],
        "body_patterns": ["f5-shape", "shapesecurity"]
    },
    "Fastly": {
        "headers":       ["x-fastly-request-id", "fastly-debug-digest"],
        "server_values": ["varnish"],
        "cookies":       [],
        "body_patterns": []
    }
}

BROWSER_HEADERS = {
    "User-Agent":                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                                 "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,"
                                 "image/webp,*/*;q=0.8",
    "Accept-Language":           "en-US,en;q=0.5",
    "Accept-Encoding":           "gzip, deflate, br",
    "Connection":                "keep-alive",
    "Upgrade-Insecure-Requests": "1"
}


# ─── Detection Logic ─────────────────

def normalize(headers: dict) -> dict:
    return {k.lower(): v.lower() for k, v in headers.items()}


def detect_headers(norm_headers: dict) -> dict:
    findings = {}
    for vendor, sigs in SIGNATURES.items():
        hits = []
        for h in sigs["headers"]:
            if h.lower() in norm_headers:
                hits.append(f"response header '{h}': {norm_headers[h.lower()]}")
        server_val = norm_headers.get("server", "")
        for s in sigs["server_values"]:
            if s.lower() in server_val:
                hits.append(f"server header value: {server_val}")
        if hits:
            findings[vendor] = hits
    return findings


def detect_cookies(cookies) -> dict:
    findings = {}
    for vendor, sigs in SIGNATURES.items():
        hits = []
        for name in cookies.keys():
            for pattern in sigs["cookies"]:
                if pattern.lower() in name.lower():
                    hits.append(f"cookie: {name}")
                    break
        if hits:
            findings[vendor] = hits
    return findings


def detect_body(body: str) -> dict:
    findings = {}
    body_lower = body.lower()
    for vendor, sigs in SIGNATURES.items():
        hits = []
        for pattern in sigs["body_patterns"]:
            if pattern.lower() in body_lower:
                hits.append(f"body pattern: '{pattern}'")
        if hits:
            findings[vendor] = hits
    return findings


def merge(*dicts) -> dict:
    merged = {}
    for d in dicts:
        for vendor, hits in d.items():
            merged.setdefault(vendor, [])
            merged[vendor] += [h for h in hits if h not in merged[vendor]]
    return merged


# ─── TLS Probe ───────

def probe_tls(hostname: str, port: int = 443) -> dict:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=8) as raw:
            with ctx.wrap_socket(raw, server_hostname=hostname) as tls:
                cert = tls.getpeercert()
                issuer  = dict(x[0] for x in cert.get("issuer", []))
                subject = dict(x[0] for x in cert.get("subject", []))
                san     = [v for _, v in cert.get("subjectAltName", [])]
                return {
                    "issuer_org":  issuer.get("organizationName", "unknown"),
                    "common_name": subject.get("commonName", "unknown"),
                    "san_count":   len(san),
                    "san_sample":  san[:5],
                    "tls_version": tls.version()
                }
    except Exception as e:
        return {"error": str(e)}


# ─── Main Fingerprint Routine ───────────────

def fingerprint(url: str):
    if not url.startswith("http"):
        url = "https://" + url

    parsed   = urlparse(url)
    hostname = parsed.hostname

    print(f"\n{'='*55}")
    print(f"  antibot-fingerprinter")
    print(f"{'='*55}")
    print(f"  Target : {url}")
    print(f"  Host   : {hostname}")
    print(f"{'='*55}\n")

    # HTTP request
    try:
        resp = requests.get(
            url, headers=BROWSER_HEADERS,
            timeout=12, verify=False, allow_redirects=True
        )
    except requests.exceptions.RequestException as e:
        print(f"[!] Request failed: {e}")
        return

    norm = normalize(resp.headers)

    # Run detections
    findings = merge(
        detect_headers(norm),
        detect_cookies(resp.cookies),
        detect_body(resp.text[:50_000])
    )

    # Basic info
    print(f"[*] Status Code : {resp.status_code}")
    print(f"[*] Final URL   : {resp.url}")

    # Notable headers
    watch = ["server", "via", "x-powered-by", "x-cache", "cf-ray",
             "x-amz-cf-id", "x-check-cacheable", "x-akamai-request-id",
             "x-datadome-cid"]
    notable = {h: resp.headers.get(h) or resp.headers.get(h.title())
               for h in watch if h in norm}
    if notable:
        print("\n[*] Notable Response Headers:")
        for k, v in notable.items():
            print(f"    {k}: {v}")

    # TLS info
    tls = probe_tls(hostname)
    if "error" not in tls:
        print(f"\n[*] TLS Certificate:")
        print(f"    Issuer  : {tls['issuer_org']}")
        print(f"    CN      : {tls['common_name']}")
        print(f"    SANs    : {tls['san_count']} entries")
        if tls["san_sample"]:
            print(f"    Sample  : {', '.join(tls['san_sample'])}")
        print(f"    Version : {tls['tls_version']}")
    else:
        print(f"\n[!] TLS probe failed: {tls['error']}")

    # Findings output
    print(f"\n{'='*55}")
    if findings:
        print("[+] Detected Anti-Bot / WAF Stack:\n")
        for vendor, reasons in findings.items():
            print(f"  => {vendor}")
            for r in reasons:
                print(f"       - {r}")
    else:
        print("[-] No known anti-bot or WAF signatures detected.")

    if len(findings) > 1:
        print(f"\n[!] Multiple vendors detected. Possible layered stack.")

    if "Akamai" in findings:
        found_cookies = {c.lower() for c in resp.cookies.keys()}
        if "_abck" not in found_cookies and "bm_sz" not in found_cookies:
            print(f"\n[*] Akamai CDN detected but no Bot Manager cookies (_abck / bm_sz).")
            print(f"    Bot Manager is likely not active on this endpoint.")

    print(f"{'='*55}\n")


# ─── Entry Point ──────────────────

def main():
    if len(sys.argv) < 2:
        print("\nUsage  : python fingerprinter.py <url>")
        print("Example: python fingerprinter.py https://nike.com\n")
        sys.exit(1)
    fingerprint(sys.argv[1])


if __name__ == "__main__":
    main()
