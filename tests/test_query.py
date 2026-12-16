import unittest

from dorkhit.query import (
    apply_scope, expand_sites, extract_query_info, generate_dorks, relax_variants,
    search_url, template_substitute, validate_query,
)


class QueryValidationTests(unittest.TestCase):
    def test_empty_query(self):
        issues = validate_query("   ")
        self.assertTrue(any(i.level == "error" for i in issues))

    def test_unbalanced_quotes(self):
        issues = validate_query('site:example.com "unclosed phrase')
        self.assertTrue(any(i.level == "error" and "quotes" in i.message for i in issues))

    def test_balanced_parens_in_quotes_are_ok(self):
        q = 'intext:"Warning: include(" | intitle:"index of"'
        self.assertFalse(any(i.level == "error" for i in validate_query(q)))

    def test_unbalanced_parens(self):
        issues = validate_query("(site:example.com OR site:example.org")
        self.assertTrue(any(i.level == "error" for i in issues))

    def test_empty_operator_value(self):
        issues = validate_query("site: example.com")
        # 'site:' with an empty value + example.com as a separate word -> error
        self.assertTrue(any(i.level == "error" and "site" in i.message for i in issues))

    def test_pipe_needs_both_sides(self):
        self.assertTrue(any(i.level == "error" for i in validate_query("foo |")))
        self.assertEqual([i for i in validate_query("foo | bar") if i.level == "error"], [])

    def test_deprecated_operator_warning(self):
        issues = validate_query("cache:example.com")
        self.assertTrue(any(i.level == "warning" and "cache" in i.message for i in issues))

    def test_unknown_operator_and_lower_or(self):
        issues = validate_query("site:example.com foo:bar or baz")
        messages = " ".join(i.message for i in issues)
        self.assertIn("unknown operator", messages)
        self.assertIn("OR", messages)

    def test_filetype_with_dot_warning(self):
        issues = validate_query("site:example.com filetype:.pdf")
        self.assertTrue(any(i.level == "warning" and "dot" in i.message for i in issues))


class QueryInfoTests(unittest.TestCase):
    def test_extract_full_query(self):
        q = 'site:Example.com -site:dev.example.com inurl:admin intitle:"index of" intext:password ext:env filetype:sql "db pass" foo'
        info = extract_query_info(q)
        self.assertEqual(info.sites, ["example.com"])
        self.assertEqual(info.excluded_sites, ["dev.example.com"])
        self.assertEqual(info.inurl_terms, ["admin"])
        self.assertEqual(info.intitle_terms, ["index of"])
        self.assertEqual(info.intext_terms, ["password"])
        self.assertEqual(sorted(info.filetypes), ["env", "sql"])
        self.assertIn("db pass", info.keywords)
        self.assertIn("admin", info.keywords)
        self.assertIn("foo", info.keywords)

    def test_negated_term(self):
        info = extract_query_info("site:example.com -github password")
        self.assertIn("github", info.negated_terms)
        self.assertNotIn("github", info.keywords)
        self.assertIn("password", info.keywords)

    def test_template_and_scope(self):
        self.assertEqual(template_substitute("site:{domain} {name} {root}", "https://www.sub.example.co.uk/path"),
                         "site:sub.example.co.uk example example.co.uk")
        self.assertEqual(apply_scope('intitle:"index of"', "example.com", "site"),
                         'site:example.com intitle:"index of"')
        self.assertEqual(apply_scope("site:other.com foo", "example.com", "site"), "site:other.com foo")
        self.assertEqual(apply_scope(".git", "example.com", "inurl"), "inurl:example.com .git")
        self.assertEqual(apply_scope('"{domain}" secret', "example.com", "global"), '"example.com" secret')


class ExpansionTests(unittest.TestCase):
    def test_expand_sites_batches(self):
        queries = expand_sites("filetype:pdf", ["a.com", "b.com", "c.com"], batch_size=2)
        self.assertEqual(queries, ["site:a.com OR site:b.com filetype:pdf", "site:c.com filetype:pdf"])

    def test_relax_variants_progressive(self):
        q = 'site:example.com filetype:env inurl:config "db_password" after:2024-01-01'
        variants = relax_variants(q, max_variants=3)
        self.assertTrue(variants)
        self.assertNotIn(q, variants)
        self.assertEqual(len(variants), len(set(variants)))
        # Ilk varyantta tarih filtresi olmamali, yumusak operator duz kelimeye donmeli
        self.assertNotIn("after:", variants[0])
        self.assertNotIn("inurl:", variants[0])
        # Son varyantta site: kalkmis olmali
        self.assertTrue(any("site:" not in v for v in variants))

    def test_relax_no_variants_for_simple_keyword(self):
        self.assertEqual(relax_variants("example.com", max_variants=2), [])

    def test_generate_dorks(self):
        items = generate_dorks(["confidential report", "password"], ["pdf", "docx"], target="example.com", limit=30)
        queries = [i.query for i in items]
        self.assertTrue(any("site:example.com" in q for q in queries))
        self.assertTrue(any("filetype:pdf" in q for q in queries))
        self.assertTrue(any("intitle:" in q for q in queries))
        self.assertEqual(len(queries), len(set(queries)))
        self.assertLessEqual(len(items), 30)

    def test_search_url(self):
        self.assertIn("google.com/search?q=site%3Aexample.com", search_url("site:example.com", "google"))
        self.assertIn("duckduckgo.com", search_url("x", "duckduckgo"))


if __name__ == "__main__":
    unittest.main()
