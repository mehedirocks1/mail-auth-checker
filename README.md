# mail-auth-checker

Check a domain's **SPF, DKIM, DMARC and MX** records and get a letter grade
(A–F) with plain-English findings. Queries go through Google's public
DNS-over-HTTPS API (`dns.google`) — no API key, no `dig`, and no
third-party packages: **Python 3.9+ standard library only**.

By **Mehedi Hasan** · MIT License

## Why

Missing or weak SPF/DMARC is the #1 reason legitimate mail lands in spam
and the #1 enabler of domain spoofing/phishing. This tool tells you in
one command whether your domain is protected, and exactly what to fix.

## Usage

```bash
python3 mail_auth_checker.py example.com
python3 mail_auth_checker.py example.com --json
python3 mail_auth_checker.py example.com --dkim-selector myselector
```

DKIM selectors tried by default: `default`, `google`, `selector1`,
`selector2`, `k1`. Pass `--dkim-selector` (repeatable) if your provider
uses a different one (check your mail provider's DNS instructions).

## Example output

```
Mail authentication report for example.com
============================================================
[PASS] SPF    25/25  SPF present with hard fail (-all): v=spf1 include:_spf.google.com -all
[PASS] DMARC  25/25  DMARC policy p=reject: v=DMARC1; p=reject; rua=mailto:dmarc@example.com
[PASS] DKIM   25/25  DKIM key(s) found for selector(s): google
[PASS] MX     25/25  1 MX record(s): 10 mail.example.com.
------------------------------------------------------------
Score: 100/100   Grade: A
```

## Scoring

| Check | Points | What earns full marks |
|-------|--------|-----------------------|
| SPF   | 25 | Exactly one record, ending in `-all` |
| DMARC | 25 | `p=reject` with an `rua=` reporting address |
| DKIM  | 25 | A non-revoked key for a known selector |
| MX    | 25 | At least one MX host |

Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F below. Exit code is `0` for
A/B, `1` for lower grades (handy in CI/cron monitoring), `2` on DNS errors.

## Tests

```bash
python3 -m unittest -v
```

## License

MIT — see [LICENSE](LICENSE).
