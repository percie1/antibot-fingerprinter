# antibot-fingerprinter

Passive HTTP fingerprinting tool that identifies WAF and anti-bot solutions from a single request,  no active payloads, no scanners, no noise.

## What It Detects

| Vendor | Detection Method |
|---|---|
| Cloudflare | `cf-ray` header, `__cf_bm` / `cf_clearance` cookies |
| Akamai | `x-akamai-*` headers, `_abck` / `bm_sz` behavioral cookies |
| DataDome | `x-datadome-cid` header, `datadome` session cookie |
| AWS CloudFront | `x-amz-cf-id` / `x-amz-cf-pop` headers |
| PerimeterX | `_px*` cookies, captcha body patterns |
| Imperva / Incapsula | `incap_ses_*` / `visid_incap_*` cookies, `x-iinfo` header |
| Shape Security (F5) | `shape_id` cookie, body pattern matching |
| Fastly | `x-fastly-request-id` header, Varnish server value |

Detection layers:
- Response header analysis
- Cookie fingerprinting
- TLS/SSL certificate inspection (issuer, CN, SANs)
- Response body pattern matching

## Why Passive?

Active scanning (fuzzing, payload injection, directory brute-force) triggers rate limiting, IP bans, and WAF block rules before you've learned anything useful. Passive fingerprinting extracts stack information from signals the server broadcasts on every normal request. One GET request is enough.

Knowing the stack before deeper engagement changes your approach entirely: Akamai means behavioral sensors (`_abck` validation), DataDome means TLS fingerprint checks, Cloudflare means JS challenge bypass considerations.

## Installation

```bash
git clone https://github.com/percie1/antibot-fingerprinter
cd antibot-fingerprinter

python -m venv .venv
source .venv/bin/activate

pip install requests
```

No other dependencies.

## Usage

```bash
python fingerprinter.py <url>
```

**Examples:**

```bash
python fingerprinter.py https://nike.com
python fingerprinter.py https://adidas.com
python fingerprinter.py supreme.com       # https:// prepended automatically
```

**Sample Output:**

```
=======================================================
  antibot-fingerprinter
=======================================================
  Target : https://nike.com
  Host   : nike.com
=======================================================

[*] Status Code : 200
[*] Final URL   : https://www.nike.com/

[*] Notable Response Headers:
    server: akamaighost
    x-check-cacheable: NO

[*] TLS Certificate:
    Issuer  : DigiCert Inc
    CN      : www.nike.com
    SANs    : 4 entries
    Sample  : www.nike.com, nike.com, origin.nike.com, api.nike.com
    Version : TLSv1.3

=======================================================
[+] Detected Anti-Bot / WAF Stack:

  => Akamai
       - server header value: akamaighost
       - response header 'x-check-cacheable': no
       - cookie: _abck
       - cookie: bm_sz

[!] Multiple vendors detected. Possible layered stack.
=======================================================
```

## Reading the Results

**Layered stacks** are common. A target running both Akamai and DataDome means Akamai handles the CDN/caching layer while DataDome sits in front for bot management. The two serve different functions and require different bypass considerations.

**TLS certificate SANs** often expose internal infrastructure: staging domains, API gateways, queue systems, and origin hostnames that may sit outside the WAF layer.

**Cookie structure tells you the protection mechanism, not just the vendor:**
- `_abck` (Akamai) = behavioral sensor active; mouse/keyboard telemetry is being collected
- `bm_sz` (Akamai) = browser manager sensor; page interaction fingerprinting
- `__cf_bm` (Cloudflare) = bot management active; distinct from basic Cloudflare CDN
- `datadome` = session-based challenge issued; TLS fingerprint likely captured on first request

## Extending the Tool

To add a new vendor signature, add an entry to the `SIGNATURES` dict in `fingerprinter.py`:

```python
"YourVendor": {
    "headers":       ["x-vendor-specific-header"],
    "server_values": ["vendor-server-string"],
    "cookies":       ["vendor_cookie_prefix"],
    "body_patterns": ["vendor js pattern"]
}
```

## Legal

This tool performs passive analysis only. It sends a single HTTP GET request identical to what any browser would send. Use only on targets you are authorized to test or that are within scope of a bug bounty program.

## License

MIT
# antibot-fingerprinter
