# Passive Anti-Bot Stack Fingerprinting

## Identifying WAF and Bot Management Solutions Without Sending a Single Payload

---

## Introduction

Before you touch a target — whether for a penetration test, a bug bounty engagement, or authorized scraping research , you need to know what you're walking into. The anti-bot stack running in front of a web application shapes every decision you'll make downstream: what tools to use, what evasion techniques apply, and where the soft spots in the infrastructure are likely to sit.

Most people skip this step or do it wrong. They run an active scanner, trigger the WAF immediately, get their IP blocked, and learn nothing. Or they just guess: "it's probably Cloudflare."

Passive fingerprinting fixes that. A single HTTP GET request  the same request your browser sends  returns enough information to identify the vendor, the protection mechanism, and often the underlying infrastructure. No payloads. No noise. No blocks.

This article breaks down the methodology layer by layer.

---

## What "Passive" Actually Means

Passive fingerprinting means you are not sending anything the target doesn't already expect to receive. You are reading what the server hands you.

That includes:
- HTTP response headers
- Cookies set on first contact
- The TLS handshake and certificate data
- Body content of the initial HTML response

What it does not include: fuzzing, payload injection, directory brute-force, active port scanning, or anything that generates anomalous traffic patterns.

This distinction matters practically, not just legally. Active techniques burn your IP before you've gathered useful intelligence. Passive techniques are invisible to most WAF detection systems because you're behaving like a normal user.

---

## Layer 1: HTTP Response Headers

Response headers are the loudest signal. Vendors inject vendor-specific headers into every response, and stripping them completely requires deliberate effort that most deployments don't bother with.

**Cloudflare**

The most reliable indicator is `cf-ray`, a unique identifier Cloudflare appends to every proxied request. Format: `cf-ray: 8abc123def456789-LOS`. If you see this header, the request passed through Cloudflare infrastructure.

Supporting indicators: `cf-cache-status`, `cf-request-id`, and a `server: cloudflare` value.

**Akamai**

Akamai headers are more varied but `x-check-cacheable` and `x-akamai-transformed` are distinctive. The server header value `AkamaiGHost` appears on unconfigured or partially configured Akamai deployments.

The more important Akamai signal is behavioral — it shows up in cookies (covered below) rather than headers, because Akamai Bot Manager specifically avoids obvious header disclosure.

**DataDome**

`x-datadome-cid` is DataDome's clearest tell. It appears in responses where DataDome has issued a session and is tracking the client. Some deployments also expose `x-datadome` directly.

DataDome is frequently layered behind another CDN (CloudFront, Fastly), so the CDN headers and DataDome headers will both be present. This is important: two vendors in the response does not mean one is a false positive.

**AWS CloudFront**

`x-amz-cf-id` and `x-amz-cf-pop` (the edge PoP identifier) are injected by CloudFront unconditionally and are rarely stripped. CloudFront by itself is not a bot management solution  it's a CDN. When you see it alongside a bot management vendor's signals, CloudFront is the delivery layer and the other vendor is the protection layer.

**The Via Header**

`via` reveals intermediate proxies and CDN hops. A value like `via: 1.1 varnish` indicates Fastly (which runs Varnish). Multiple `via` entries indicate multiple proxy layers  useful for mapping the full path a request takes.

---

## Layer 2: Cookie Fingerprinting

Cookies are the most information-dense signal for identifying bot management specifically, as opposed to CDN/caching infrastructure. Bot management vendors use cookies to issue challenges, track sessions, and collect behavioral telemetry.

**Akamai: `_abck` and `bm_sz`**

These two cookies indicate Akamai Bot Manager is active not just Akamai's CDN. They serve different functions:

- `_abck` is the behavioral sensor cookie. It is updated by JavaScript running on the page that captures mouse movement, keyboard input, scroll events, and touch data. The value is an encrypted payload containing this telemetry, sent back to Akamai for validation on subsequent requests. A missing or malformed `_abck` on a protected request is a bypass failure indicator.
- `bm_sz` is the Browser Manager sensor challenge cookie, set on first contact before any user interaction. Its presence means Akamai has fingerprinted the TLS handshake and initial HTTP request headers.

**Cloudflare: `__cf_bm` and `cf_clearance`**

`__cf_bm` indicates Cloudflare Bot Management is active  this is distinct from sites using Cloudflare only as a CDN. The cookie is set after a bot management check passes.

`cf_clearance` indicates the client has solved a Cloudflare challenge (JS challenge or CAPTCHA). Its presence in a response to your first GET request without interaction is unusual and worth noting.

**DataDome: `datadome`**

A single cookie named `datadome` is set on first contact and carries the session identifier. DataDome uses TLS fingerprinting (JA3/JA4 hash) at the connection level before HTTP even begins. A session issued to a Python `requests` client with a default TLS fingerprint will look different from a Chrome browser session, and DataDome's scoring reflects that difference immediately.

---

## Layer 3: TLS/SSL Certificate Analysis

The TLS certificate reveals infrastructure details that HTTP headers do not expose and that vendors make no effort to hide, because a certificate is a normal part of any HTTPS connection.

**Issuer Organization**

The certificate issuer tells you the CDN or proxy vendor in some cases. Akamai, Cloudflare, and Fastly all issue certificates through their own infrastructure when they terminate TLS at the edge. A cert issued by `Cloudflare, Inc.` on a domain you wouldn't expect to be Cloudflare-managed confirms Cloudflare is terminating TLS.

**Common Name and Subject Alternative Names (SANs)**

The SAN list is often where internal infrastructure leaks. SANs are the list of hostnames the certificate is valid for, and organizations frequently include:
- Staging environments (`staging.example.com`, `qa.example.com`)
- API gateways (`api.example.com`, `api-internal.example.com`)
- Origin hostnames that bypass the CDN (`origin.example.com`)
- Queue or ticketing infrastructure (`queue.example.com`, `hold.example.com`)

A subdomain appearing in a SAN that does not appear in DNS is not accessible  but a subdomain in the SAN that resolves tells you the full scope of the application's infrastructure exposure.

**Certificate Mismatches Between Domains and Subdomains**

If the apex domain's certificate is issued by Cloudflare but a subdomain's certificate is issued by Let's Encrypt or a different CA, the subdomain is not behind Cloudflare. This is not a theoretical edge case  inconsistent certificate issuers across a domain family are a reliable indicator that some subdomains sit outside the WAF layer entirely.

This creates a meaningful attack surface: the WAF-protected domain may reject your traffic, but a subdomain with direct origin exposure may not have the same controls in place.

---

## Layer 4: Response Body Pattern Matching

The HTML response on the first page load often contains references to third-party scripts, CDN hostnames, or challenge infrastructure in the JavaScript. This is especially true when a bot management vendor injects client-side sensor scripts.

Akamai Bot Manager injects a script that references `_abck` and updates it based on behavioral telemetry. DataDome injects a tag manager script served from `dd-cdn.com`. PerimeterX loads a sensor from `/_px/` paths. These patterns appear in the response body without the server having to include them in headers.

Body pattern matching is the least reliable of the four layers vendors can obfuscate script references and inject them dynamically after the initial page load. Treat body patterns as corroborating evidence rather than primary indicators.

---

## Reading the Full Picture: Layered Stacks

The most important thing to understand is that multiple vendors in the same fingerprint result is normal and intentional. Most serious targets run a layered stack:

**CDN + Bot Management (most common)**

Cloudfront or Akamai CDN handles caching and delivery. DataDome or PerimeterX sits in front for bot scoring. The CDN headers confirm the delivery infrastructure; the bot management cookies confirm the protection layer.

**Inconsistent Coverage Across Subdomains**

This is where fingerprinting becomes operationally valuable. If the main domain runs Akamai with full Bot Manager coverage, but a subdomain discovered via subfinder runs only CloudFront with no bot management cookies, the protection is uneven. The subdomain may be a staging environment, an API gateway, or a legacy service that was overlooked when the WAF was deployed.

Enumerate subdomains with `subfinder`, then run this fingerprinting tool against each result. The variance across subdomains tells you more than running against the apex domain alone.

---

## Tooling

The companion tool to this article is [antibot-fingerprinter](https://github.com/percie1/antibot-fingerprinter), a Python script that automates the first three detection layers (headers, cookies, TLS). Feed it a URL and it outputs detected vendors with the specific signals that triggered each detection.

For subdomain enumeration as a prerequisite:

```bash
subfinder -d target.com -silent | httpx -silent -status-code | grep "200"
```

Then pipe discovered subdomains into the fingerprinter:

```bash
while read url; do python fingerprinter.py $url; done < live_subdomains.txt
```

---

## Defensive Implications

From the defender's side, most of these signals are suppressed with deliberate configuration, not by default:

- Stripping `cf-ray` and other vendor headers from outbound responses reduces fingerprinting exposure at the HTTP layer
- Using wildcard certificates instead of SAN-enumerated certificates reduces infrastructure disclosure via TLS
- Ensuring consistent WAF coverage across all subdomains, not just the apex domain, closes the most common gap this methodology finds
- Rotating or proxying third-party script hostnames in the response body removes body pattern fingerprints

None of these are enabled by default in any major vendor's base configuration.

---

## Conclusion

Passive fingerprinting is the correct first step before any web engagement. It costs one HTTP request, produces vendor-level intelligence about the protection stack, and often reveals infrastructure exposure that active scanning would miss while alerting the target.

The methodology is four layers: response headers, cookies, TLS certificate analysis, and body pattern matching. The compound signal across all four layers is more reliable than any single indicator. Inconsistency between layers  or between subdomains  is where the interesting findings sit.

---

*Written by Percie (Ijilusi Precious Ayomide) | Cybersecurity Professional | Lagos, Nigeria*
*Companion tool: [antibot-fingerprinter](https://github.com/percie1/antibot-fingerprinter)*
