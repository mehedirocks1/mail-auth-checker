import unittest

from mail_auth_checker import (
    analyze_domain,
    check_dkim,
    check_dmarc,
    check_mx,
    check_spf,
    clean_txt,
    grade,
)


class TestCleanTxt(unittest.TestCase):
    def test_quoted_chunks_joined(self):
        self.assertEqual(clean_txt('"v=spf1 include:_spf.example.com " "-all"'), "v=spf1 include:_spf.example.com -all")

    def test_plain_record_unchanged(self):
        self.assertEqual(clean_txt("v=DMARC1; p=reject"), "v=DMARC1; p=reject")


class TestSpf(unittest.TestCase):
    def test_hard_fail_full_points(self):
        f = check_spf(['"v=spf1 include:_spf.google.com -all"'])
        self.assertEqual((f["status"], f["points"]), ("pass", 25))

    def test_soft_fail_warns(self):
        f = check_spf(["v=spf1 mx ~all"])
        self.assertEqual(f["status"], "warn")
        self.assertLess(f["points"], 25)

    def test_plus_all_is_dangerous(self):
        self.assertEqual(check_spf(["v=spf1 +all"])["status"], "fail")

    def test_missing(self):
        self.assertEqual(check_spf(["some-verification=abc"])["points"], 0)

    def test_multiple_records_invalid(self):
        f = check_spf(["v=spf1 -all", "v=spf1 ~all"])
        self.assertEqual(f["status"], "fail")


class TestDmarc(unittest.TestCase):
    def test_reject_with_rua_full_points(self):
        f = check_dmarc(["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"])
        self.assertEqual((f["status"], f["points"]), ("pass", 25))

    def test_none_policy_warns(self):
        self.assertEqual(check_dmarc(["v=DMARC1; p=none; rua=mailto:a@b.c"])["status"], "warn")

    def test_missing(self):
        self.assertEqual(check_dmarc([])["points"], 0)


class TestDkim(unittest.TestCase):
    def test_key_found(self):
        f = check_dkim({"default": ["v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3"]})
        self.assertEqual((f["status"], f["points"]), ("pass", 25))

    def test_revoked_key(self):
        self.assertEqual(check_dkim({"default": ["v=DKIM1; k=rsa; p="]})["status"], "fail")

    def test_no_key(self):
        self.assertEqual(check_dkim({"default": [], "google": []})["points"], 0)


class TestMxAndGrade(unittest.TestCase):
    def test_mx_present(self):
        self.assertEqual(check_mx(["10 mail.example.com."])["points"], 25)

    def test_mx_missing(self):
        self.assertEqual(check_mx([])["status"], "fail")

    def test_grades(self):
        self.assertEqual([grade(s) for s in (100, 80, 65, 45, 10)], ["A", "B", "C", "D", "F"])


class TestAnalyzeDomain(unittest.TestCase):
    def test_perfect_domain_scores_100(self):
        answers = {
            ("example.com", "TXT"): ["v=spf1 -all"],
            ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@example.com"],
            ("default._domainkey.example.com", "TXT"): ["v=DKIM1; k=rsa; p=ABC123"],
            ("example.com", "MX"): ["10 mail.example.com."],
        }
        result = analyze_domain("Example.COM.", ["default"], fetcher=lambda n, t: answers.get((n, t), []))
        self.assertEqual((result["domain"], result["score"], result["grade"]), ("example.com", 100, "A"))
        self.assertEqual(len(result["findings"]), 4)


if __name__ == "__main__":
    unittest.main()
