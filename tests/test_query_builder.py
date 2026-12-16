import unittest

from dorkhit.query import (
    apply_exclusions, apply_scope, build_query, operator_variants, validate_query,
)


class BuildQueryTests(unittest.TestCase):
    def test_full_build(self):
        q = build_query(
            site="https://www.Example.com/path",
            inurl=["admin login", "panel"],
            intitle=["index of"],
            intext=["password"],
            filetype=["pdf, DOCX", ".pdf"],
            terms=["backup", "secret file"],
            phrases=["confidential report"],
            or_terms=["leak", "breach data"],
            exclude=["github.com", "spam"],
            before="2026-01-01",
            after="2024-01-01",
            extra=["AROUND(3)"],
        )
        self.assertIn("site:example.com", q)
        self.assertIn('inurl:"admin login"', q)
        self.assertIn("inurl:panel", q)
        self.assertIn('intitle:"index of"', q)
        self.assertIn('intext:password', q)
        self.assertIn("(filetype:pdf | filetype:docx)", q)
        self.assertIn('"secret file"', q)
        self.assertIn('"confidential report"', q)
        self.assertIn('(leak | "breach data")', q)
        self.assertIn("-site:github.com", q)
        self.assertIn(" -spam ", q)
        self.assertIn("before:2026-01-01", q)
        self.assertIn("after:2024-01-01", q)
        self.assertIn("AROUND(3)", q)
        self.assertEqual([i for i in validate_query(q) if i.level == "error"], [])

    def test_minimal_and_empty(self):
        self.assertEqual(build_query(site="example.com"), "site:example.com")
        self.assertEqual(build_query(filetype=["pdf"]), "filetype:pdf")
        self.assertEqual(build_query(or_terms=["a", "b"]), "(a | b)")
        self.assertEqual(build_query(), "")

    def test_operator_variants(self):
        q = 'site:www.example.com ext:pdf | ext:docx "index of"'
        variants = operator_variants(q, max_variants=5)
        self.assertTrue(variants)
        self.assertNotIn(q, variants)
        self.assertIn('site:www.example.com filetype:pdf | filetype:docx "index of"', variants)
        self.assertIn('site:www.example.com ext:pdf OR ext:docx "index of"', variants)
        # Tirnakli ifadenin icindeki '|' degismemeli
        q2 = 'site:example.com "a | b"'
        for variant in operator_variants(q2, max_variants=3):
            self.assertIn('"a | b"', variant)
        # filetype -> ext
        v2 = operator_variants("site:example.com filetype:sql", max_variants=3)
        self.assertIn("site:example.com ext:sql", v2)
        self.assertEqual(operator_variants("plain words", max_variants=3), [])

    def test_exclusions(self):
        q = apply_exclusions("site:example.com admin", ["https://github.com/x", "spam.org"])
        self.assertEqual(q, "site:example.com admin -site:github.com -site:spam.org")
        self.assertEqual(apply_exclusions(q, ["github.com"]), q)  # tekrar eklenmez
        self.assertEqual(apply_exclusions("site:example.com admin", []), "site:example.com admin")

    def test_negative_site_does_not_suppress_scope(self):
        q = apply_scope('intitle:"index of" -site:github.com', "example.com", "site")
        self.assertTrue(q.startswith("site:example.com "))
        q2 = apply_scope("inurl:admin -site:evil.com", "example.com", "inurl")
        self.assertTrue(q2.startswith("inurl:example.com "))


if __name__ == "__main__":
    unittest.main()
