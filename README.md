# HTTP Header Auditor

[![tests](https://github.com/ramsirodhanmukhiya71-netizen/http-header-auditor/actions/workflows/tests.yml/badge.svg)](https://github.com/ramsirodhanmukhiya71-netizen/http-header-auditor/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)

A passive, defensive CLI that audits the HTTP **response headers** of a web endpoint
and tells you which browser security controls are missing or weak - with a score and
concrete fixes. Built while studying web application security (OWASP).

> It makes **one** GET request and reads headers only. No payloads, no exploitation.

## What it checks

| Check | What good looks like | Why it matters |
| --- | --- | --- |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` | Forces browsers to use HTTPS |
| `Content-Security-Policy` | present and without `'unsafe-inline'`, `'unsafe-eval'`, wildcard `*` | Limits script injection (XSS) impact |
| `X-Frame-Options` | `DENY` or `SAMEORIGIN` (or CSP `frame-ancestors`) | Prevents clickjacking |
| `X-Content-Type-Options` | `nosniff` | Blocks MIME-type sniffing attacks |
| `Referrer-Policy` | `strict-origin-when-cross-origin` or stricter | Stops leaking URLs to third parties |
| `Permissions-Policy` | present | Turns off browser features you don't use |
| `Set-Cookie` flags | `Secure`, `HttpOnly`, `SameSite` | Protects session cookies from theft |
| Technology banners | no version numbers in `Server` / `X-Powered-By` | Avoids advertising known-vulnerable versions |

Each finding is `PASS`, `WARN`, `FAIL` or `INFO`. The score is 0-100 with a letter
grade (A-F): every scored check is worth 2 points, a `WARN` costs 1 and a `FAIL` costs 2.

## Requirements

- Python 3.8+ (standard library only - `urllib`, `http.client`, `json`)

## Usage

```bash
python header_audit.py <url> [--timeout 10] [--json report.json]
```

If no scheme is given, `https://` is assumed. Redirects are followed and the final URL is reported.

### Example output

```text
HTTP Security Header Audit
----------------------------------------------------------------------
URL     : https://example.com
Final   : https://example.com/  (HTTP 200, https)
Checked : 2026-12-30 04:55:12
----------------------------------------------------------------------
[FAIL] Strict-Transport-Security   missing - add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'
[FAIL] Content-Security-Policy     missing - define a CSP to limit where scripts, styles and frames can load from
[FAIL] X-Frame-Options             missing - set DENY or SAMEORIGIN (or CSP frame-ancestors) to stop clickjacking
[FAIL] X-Content-Type-Options      missing or invalid - set 'X-Content-Type-Options: nosniff' to block MIME sniffing
[WARN] Referrer-Policy             missing - set 'strict-origin-when-cross-origin' or stricter
[WARN] Permissions-Policy          missing - restrict browser features you do not use (camera, microphone, geolocation, ...)
[INFO] Cookies                     no cookies set in this response
[PASS] Technology disclosure       no obvious version banners
----------------------------------------------------------------------
Score   : 38/100 (Grade F)
Summary : 1 passed, 2 warnings, 4 failed, 1 info
----------------------------------------------------------------------
```

### JSON output (`--json report.json`)

```json
{
  "url": "https://example.com",
  "final_url": "https://example.com/",
  "status": 200,
  "scheme": "https",
  "score": 38,
  "grade": "F",
  "summary": { "PASS": 1, "WARN": 2, "FAIL": 4, "INFO": 1 },
  "findings": [
    { "check": "Strict-Transport-Security", "status": "FAIL", "detail": "missing - ..." }
  ]
}
```

Exit codes: `0` audit completed, `2` target unreachable, `1` JSON write error.

## Tests

```bash
python -m unittest discover -s tests -v
```

The suite covers the header-evaluation rules and runs a local HTTP server to test
fetching, redirects and JSON export - no internet access needed.

## Roadmap

- [ ] HTML report export
- [ ] Optional TLS certificate details (issuer, expiry, protocol version)
- [ ] `--min-grade` flag for CI pipelines

## Disclaimer

Use this tool only on websites you own or have explicit permission to test.
It is intended for defensive hardening and learning; always respect a target's
terms of service and scope.

## License

Released under the [MIT License](LICENSE).
