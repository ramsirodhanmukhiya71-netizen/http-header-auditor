#!/usr/bin/env python3
"""header_audit.py - audit HTTP response headers for missing security controls.

A passive, defensive checker: it makes a single GET request, inspects the
response headers (HSTS, CSP, X-Frame-Options, cookie flags, ...) and reports
what is missing or weak. No payloads are sent and nothing is exploited.

Only audit sites that you own or are explicitly authorized to test.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Dict, List, Optional, Sequence, Tuple

__version__ = "1.0.0"
DEFAULT_TIMEOUT = 10.0
USER_AGENT = f"http-header-auditor/{__version__} (+defensive header check)"

STATUS_ORDER = ("PASS", "WARN", "FAIL", "INFO")
SCORED_STATUSES = ("PASS", "WARN", "FAIL")
PENALTY = {"FAIL": 2, "WARN": 1, "PASS": 0}
STRONG_REFERRER_POLICIES = {
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}
WEAK_REFERRER_POLICIES = {
    "origin",
    "origin-when-cross-origin",
    "no-referrer-when-downgrade",
    "unsafe-url",
}
CHECK_WIDTH = 27


@dataclass
class Finding:
    check: str
    status: str  # PASS | WARN | FAIL | INFO
    detail: str


@dataclass
class ResponseInfo:
    url: str
    final_url: str
    status: int
    scheme: str
    headers: Dict[str, str]
    set_cookie: List[str]


class FetchError(RuntimeError):
    """Raised when the target could not be reached."""


def normalize_headers(raw: Dict[str, str]) -> Dict[str, str]:
    """Lower-case header names and collapse duplicate values with ', '."""
    out: Dict[str, str] = {}
    for key, value in raw.items():
        k = key.lower()
        out[k] = f"{out[k]}, {value}" if k in out else str(value).strip()
    return out


def _parse_cookie_name(set_cookie: str) -> str:
    first = set_cookie.split(";", 1)[0]
    return first.split("=", 1)[0].strip() or "cookie"


def _cookie_flags(set_cookie: str) -> Dict[str, str]:
    """Return attribute name -> value/flag for a Set-Cookie header value."""
    parts = [p.strip() for p in set_cookie.split(";")]
    flags: Dict[str, str] = {}
    for attr in parts[1:]:
        if not attr:
            continue
        if "=" in attr:
            name, value = attr.split("=", 1)
            flags[name.strip().lower()] = value.strip()
        else:
            flags[attr.strip().lower()] = ""
    return flags


def analyze(headers: Dict[str, str], set_cookie: Sequence[str] = (), scheme: str = "https") -> List[Finding]:
    """Evaluate security headers and return an ordered list of findings."""
    h = normalize_headers(headers)
    findings: List[Finding] = []

    # 1. Strict-Transport-Security
    hsts = h.get("strict-transport-security", "")
    if scheme != "https":
        findings.append(Finding("Strict-Transport-Security", "INFO", "only applies to HTTPS responses"))
    elif not hsts:
        findings.append(Finding(
            "Strict-Transport-Security", "FAIL",
            "missing - add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'",
        ))
    else:
        match = re.search(r"max-age=(\d+)", hsts, re.IGNORECASE)
        max_age = int(match.group(1)) if match else 0
        if max_age >= 15552000:
            findings.append(Finding("Strict-Transport-Security", "PASS", hsts))
        else:
            findings.append(Finding(
                "Strict-Transport-Security", "WARN",
                f"max-age too low ({hsts}) - use at least 15552000 (180 days)",
            ))

    # 2. Content-Security-Policy
    csp = h.get("content-security-policy", "")
    if not csp:
        findings.append(Finding(
            "Content-Security-Policy", "FAIL",
            "missing - define a CSP to limit where scripts, styles and frames can load from",
        ))
    else:
        lowered = csp.lower()
        weak = [token for token in ("'unsafe-inline'", "'unsafe-eval'") if token in lowered]
        if re.search(r"(^|[\s;])\*($|[\s;])", lowered):
            weak.append("wildcard *")
        if weak:
            findings.append(Finding(
                "Content-Security-Policy", "WARN",
                "present but permissive (" + ", ".join(weak) + ") - tighten sources",
            ))
        else:
            findings.append(Finding("Content-Security-Policy", "PASS", "policy present"))

    # 3. X-Frame-Options (or CSP frame-ancestors)
    xfo = h.get("x-frame-options", "").strip()
    if xfo.upper() in ("DENY", "SAMEORIGIN"):
        findings.append(Finding("X-Frame-Options", "PASS", xfo))
    elif "frame-ancestors" in csp.lower():
        findings.append(Finding("X-Frame-Options", "PASS", "clickjacking covered by CSP frame-ancestors"))
    elif xfo:
        findings.append(Finding("X-Frame-Options", "WARN", f"unusual value '{xfo}' - use DENY or SAMEORIGIN"))
    else:
        findings.append(Finding(
            "X-Frame-Options", "FAIL",
            "missing - set DENY or SAMEORIGIN (or CSP frame-ancestors) to stop clickjacking",
        ))

    # 4. X-Content-Type-Options
    xcto = h.get("x-content-type-options", "").strip().lower()
    if xcto == "nosniff":
        findings.append(Finding("X-Content-Type-Options", "PASS", "nosniff"))
    else:
        findings.append(Finding(
            "X-Content-Type-Options", "FAIL",
            "missing or invalid - set 'X-Content-Type-Options: nosniff' to block MIME sniffing",
        ))

    # 5. Referrer-Policy
    ref = h.get("referrer-policy", "").strip().lower()
    if not ref:
        findings.append(Finding(
            "Referrer-Policy", "WARN",
            "missing - set 'strict-origin-when-cross-origin' or stricter",
        ))
    elif ref in STRONG_REFERRER_POLICIES:
        findings.append(Finding("Referrer-Policy", "PASS", ref))
    elif ref in WEAK_REFERRER_POLICIES:
        findings.append(Finding("Referrer-Policy", "WARN", f"'{ref}' leaks more referrer data than needed"))
    else:
        findings.append(Finding("Referrer-Policy", "WARN", f"unrecognized value '{ref}'"))

    # 6. Permissions-Policy
    perm = h.get("permissions-policy", "")
    if perm:
        findings.append(Finding("Permissions-Policy", "PASS", "policy present"))
    else:
        findings.append(Finding(
            "Permissions-Policy", "WARN",
            "missing - restrict browser features you do not use (camera, microphone, geolocation, ...)",
        ))

    # 7. Cookie flags
    if not set_cookie:
        findings.append(Finding("Cookies", "INFO", "no cookies set in this response"))
    else:
        issues: List[str] = []
        fail = False
        for cookie in set_cookie:
            name = _parse_cookie_name(cookie)
            flags = _cookie_flags(cookie)
            missing = []
            if scheme == "https" and "secure" not in flags:
                missing.append("Secure")
                fail = True
            if "httponly" not in flags:
                missing.append("HttpOnly")
            if "samesite" not in flags:
                missing.append("SameSite")
            if missing:
                issues.append(f"'{name}' missing " + ", ".join(missing))
        if not issues:
            findings.append(Finding("Cookies", "PASS", f"{len(set_cookie)} cookie(s) with Secure, HttpOnly and SameSite"))
        else:
            findings.append(Finding("Cookies", "FAIL" if fail else "WARN", "; ".join(issues[:4])))

    # 8. Technology / version disclosure
    banners = []
    for header_name in ("server", "x-powered-by"):
        value = h.get(header_name, "")
        if value and re.search(r"\d", value):
            banners.append(f"{header_name}: {value}")
    if banners:
        findings.append(Finding(
            "Technology disclosure", "WARN",
            "version info exposed (" + "; ".join(banners) + ") - consider hiding it",
        ))
    else:
        findings.append(Finding("Technology disclosure", "PASS", "no obvious version banners"))

    return findings


def score_findings(findings: Sequence[Finding]) -> Tuple[int, str]:
    """Return (score 0-100, letter grade) from the findings."""
    scored = [f for f in findings if f.status in SCORED_STATUSES]
    if not scored:
        return 100, "A"
    penalty = sum(PENALTY.get(f.status, 0) for f in scored)
    possible = 2 * len(scored)
    score = max(0, min(100, round(100 * (1 - penalty / possible))))
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def summarize(findings: Sequence[Finding]) -> Dict[str, int]:
    counts = {status: 0 for status in STATUS_ORDER}
    for f in findings:
        counts[f.status] = counts.get(f.status, 0) + 1
    return counts


def fetch_headers(url: str, timeout: float = DEFAULT_TIMEOUT, user_agent: str = USER_AGENT) -> ResponseInfo:
    """Make one GET request and capture status, headers and cookies."""
    request = urllib.request.Request(
        url,
        headers={"User-Agent": user_agent, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            final_url = resp.geturl()
            status = resp.status
            raw_headers = dict(resp.headers.items())
            set_cookie = resp.headers.get_all("Set-Cookie") or []
    except urllib.error.HTTPError as exc:  # 4xx/5xx still carry useful headers
        final_url = exc.geturl() or url
        status = exc.code
        raw_headers = dict(exc.headers.items()) if exc.headers else {}
        set_cookie = (exc.headers.get_all("Set-Cookie") or []) if exc.headers else []
    except (urllib.error.URLError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        raise FetchError(str(reason)) from exc
    scheme = final_url.split(":", 1)[0].lower() if ":" in final_url else "https"
    return ResponseInfo(
        url=url,
        final_url=final_url,
        status=status,
        scheme=scheme,
        headers=raw_headers,
        set_cookie=list(set_cookie),
    )


def format_report(info: ResponseInfo, findings: Sequence[Finding], score: int, grade: str) -> str:
    lines = ["HTTP Security Header Audit", "-" * 70]
    lines.append(f"URL     : {info.url}")
    lines.append(f"Final   : {info.final_url}  (HTTP {info.status}, {info.scheme})")
    lines.append(f"Checked : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("-" * 70)
    for f in findings:
        lines.append(f"[{f.status}] {f.check:<{CHECK_WIDTH}} {f.detail}")
    counts = summarize(findings)
    lines.append("-" * 70)
    lines.append(f"Score   : {score}/100 (Grade {grade})")
    lines.append(
        "Summary : {PASS} passed, {WARN} warnings, {FAIL} failed, {INFO} info".format(**counts)
    )
    lines.append("-" * 70)
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="header_audit.py",
        description="Audit HTTP security response headers (defensive, passive check).",
        epilog="Only audit sites that you own or are explicitly authorized to test.",
    )
    parser.add_argument("url", help="target URL (https:// is assumed when no scheme is given)")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="request timeout in seconds (default: 10)")
    parser.add_argument("--json", metavar="FILE", help="also write the results to FILE as JSON")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0")
    url = args.url.strip()
    if "://" not in url:
        url = "https://" + url

    try:
        info = fetch_headers(url, timeout=args.timeout)
    except FetchError as exc:
        print(f"[!] Could not fetch {url}: {exc}", file=sys.stderr)
        return 2

    findings = analyze(info.headers, info.set_cookie, scheme=info.scheme)
    score, grade = score_findings(findings)
    print(format_report(info, findings, score, grade))

    if args.json:
        payload = {
            "url": info.url,
            "final_url": info.final_url,
            "status": info.status,
            "scheme": info.scheme,
            "score": score,
            "grade": grade,
            "summary": summarize(findings),
            "findings": [asdict(f) for f in findings],
            "checked_at": datetime.now().isoformat(timespec="seconds"),
        }
        try:
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)
        except OSError as exc:
            print(f"[!] Could not write JSON file: {exc}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
