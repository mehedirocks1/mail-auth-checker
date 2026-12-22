#!/usr/bin/env python3
"""Check SPF, DKIM, DMARC and MX records for a domain via DNS-over-HTTPS.

Uses Google's public DNS-over-HTTPS JSON API (dns.google). No API key,
no third-party dependencies -- Python standard library only.

Author: Mehedi Hasan
License: MIT
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.parse
import urllib.request

__version__ = "1.0.0"
DOH_ENDPOINT = "https://dns.google/resolve"
DEFAULT_DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1")


def doh_query(name: str, record_type: str, timeout: float = 10.0) -> list[str]:
    """Return the `data` values of DNS answers for name/type via DoH."""
    query = urllib.parse.urlencode({"name": name, "type": record_type})
    request = urllib.request.Request(
        f"{DOH_ENDPOINT}?{query}",
        headers={"Accept": "application/dns-json", "User-Agent": "mail-auth-checker/1.0"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = json.loads(response.read().decode("utf-8"))
    return [answer.get("data", "") for answer in payload.get("Answer", [])]


def clean_txt(record: str) -> str:
    """Join quoted TXT character-strings into one plain string."""
    record = record.strip()
    if '"' in record:
        parts = [p for p in record.split('"') if p and not p.isspace()]
        # Only treat as quoted chunks if the record actually starts with a quote.
        if record.startswith('"'):
            return "".join(parts).strip()
    return record.strip('"')


def _finding(check: str, status: str, points: int, max_points: int, detail: str) -> dict:
    return {
        "check": check,
        "status": status,  # pass | warn | fail
        "points": points,
        "max_points": max_points,
        "detail": detail,
    }


def check_spf(txt_records: list[str]) -> dict:
    spf = [r for r in (clean_txt(r) for r in txt_records) if r.lower().startswith("v=spf1")]
    if not spf:
        return _finding("SPF", "fail", 0, 25, "No SPF record found. Anyone can spoof mail from this domain.")
    if len(spf) > 1:
        return _finding("SPF", "fail", 5, 25, f"{len(spf)} SPF records found; RFC 7208 allows exactly one.")
    record = spf[0]
    if "+all" in record:
        return _finding("SPF", "fail", 5, 25, f"SPF ends with +all (allows everyone): {record}")
    if "-all" in record:
        return _finding("SPF", "pass", 25, 25, f"SPF present with hard fail (-all): {record}")
    if "~all" in record:
        return _finding("SPF", "warn", 20, 25, f"SPF present with soft fail (~all); consider -all: {record}")
    if "?all" in record or "all" not in record:
        return _finding("SPF", "warn", 12, 25, f"SPF present but no strict 'all' mechanism: {record}")
    return _finding("SPF", "warn", 15, 25, f"SPF present: {record}")


def check_dmarc(txt_records: list[str]) -> dict:
    dmarc = [r for r in (clean_txt(r) for r in txt_records) if r.lower().startswith("v=dmarc1")]
    if not dmarc:
        return _finding("DMARC", "fail", 0, 25, "No DMARC record at _dmarc. Spoofed mail is not reported or blocked.")
    record = dmarc[0]
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            tags[key.strip().lower()] = value.strip().lower()
    policy = tags.get("p", "")
    points, status = {"reject": (25, "pass"), "quarantine": (20, "pass"), "none": (10, "warn")}.get(
        policy, (5, "warn")
    )
    detail = f"DMARC policy p={policy or 'missing'}: {record}"
    if "rua" not in tags:
        detail += " (no rua= reporting address; add one to receive aggregate reports)"
        points = max(points - 3, 0)
    return _finding("DMARC", status, points, 25, detail)


def check_dkim(selector_records: dict[str, list[str]]) -> dict:
    found = []
    revoked = []
    for selector, records in selector_records.items():
        for raw in records:
            record = clean_txt(raw)
            if "v=dkim1" in record.lower() or "k=rsa" in record.lower() or "p=" in record.lower():
                # p= with an empty value means the key has been revoked.
                p_value = ""
                for part in record.split(";"):
                    if part.strip().lower().startswith("p="):
                        p_value = part.split("=", 1)[1].strip()
                (found if p_value else revoked).append(selector)
    if found:
        return _finding("DKIM", "pass", 25, 25, f"DKIM key(s) found for selector(s): {', '.join(sorted(set(found)))}")
    if revoked:
        return _finding("DKIM", "fail", 0, 25, f"DKIM selector(s) present but key revoked (empty p=): {', '.join(revoked)}")
    tried = ", ".join(selector_records) or "none"
    return _finding("DKIM", "fail", 0, 25, f"No DKIM key found for selector(s) tried: {tried}. Pass --dkim-selector if yours differs.")


def check_mx(mx_records: list[str]) -> dict:
    hosts = [r.strip() for r in mx_records if r.strip()]
    # A single "0 ." record is a null MX (domain accepts no mail).
    if hosts and all(h.rstrip(".").endswith(" 0") or h == "0 ." for h in hosts):
        return _finding("MX", "warn", 10, 25, "Null MX record: domain declares it accepts no mail.")
    if not hosts:
        return _finding("MX", "fail", 0, 25, "No MX records found; the domain cannot receive mail.")
    return _finding("MX", "pass", 25, 25, f"{len(hosts)} MX record(s): {'; '.join(hosts)}")


def grade(score: int) -> str:
    for threshold, letter in ((90, "A"), (75, "B"), (60, "C"), (40, "D")):
        if score >= threshold:
            return letter
    return "F"


def analyze_domain(domain: str, dkim_selectors=DEFAULT_DKIM_SELECTORS, fetcher=doh_query) -> dict:
    """Run all checks. `fetcher(name, type) -> list[str]` is injectable for tests."""
    domain = domain.strip().lower().rstrip(".")
    findings = [
        check_spf(fetcher(domain, "TXT")),
        check_dmarc(fetcher(f"_dmarc.{domain}", "TXT")),
        check_dkim({s: fetcher(f"{s}._domainkey.{domain}", "TXT") for s in dkim_selectors}),
        check_mx(fetcher(domain, "MX")),
    ]
    score = sum(f["points"] for f in findings)
    return {"domain": domain, "score": score, "max_score": 100, "grade": grade(score), "findings": findings}


def format_report(result: dict) -> str:
    lines = [f"Mail authentication report for {result['domain']}", "=" * 60]
    marks = {"pass": "[PASS]", "warn": "[WARN]", "fail": "[FAIL]"}
    for f in result["findings"]:
        lines.append(f"{marks[f['status']]} {f['check']:<6} {f['points']:>2}/{f['max_points']}  {f['detail']}")
    lines.append("-" * 60)
    lines.append(f"Score: {result['score']}/100   Grade: {result['grade']}")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Check SPF, DKIM, DMARC and MX records via DNS-over-HTTPS (dns.google)."
    )
    parser.add_argument("domain", help="Domain to check, e.g. example.com")
    parser.add_argument(
        "--dkim-selector",
        action="append",
        dest="dkim_selectors",
        metavar="SELECTOR",
        help="DKIM selector to try (repeatable). Default: " + ", ".join(DEFAULT_DKIM_SELECTORS),
    )
    parser.add_argument("--json", action="store_true", help="Output JSON instead of text")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    try:
        result = analyze_domain(args.domain, args.dkim_selectors or DEFAULT_DKIM_SELECTORS)
    except Exception as exc:  # network / DNS errors should be readable, not a traceback
        print(f"Error: could not query DNS for {args.domain}: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2) if args.json else format_report(result))
    return 0 if result["grade"] in ("A", "B") else 1


if __name__ == "__main__":
    raise SystemExit(main())
