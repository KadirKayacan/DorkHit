import unittest

from dorkhit.matching import QueryMatcher, match_inventory, matches_query
from dorkhit.models import SearchResult


def entry(url="https://example.com/", title="", snippet="", **meta):
    return SearchResult(url=url, title=title, snippet=snippet, engine="urlscan", metadata=dict(meta))


class MatchingTests(unittest.TestCase):
    def test_site_constraint_includes_subdomains_and_excludes_other_hosts(self):
        matcher = QueryMatcher("site:example.com inurl:admin")
        self.assertTrue(matcher.matches(entry("https://example.com/admin")))
        self.assertTrue(matcher.matches(entry("https://www.example.com/admin/login")))
        self.assertTrue(matcher.matches(entry("https://api.example.com/admin")))
        evil = entry("https://evil.com/admin")
        self.assertFalse(matcher.matches(evil))
        self.assertFalse(QueryMatcher("site:example.com -site:api.example.com inurl:admin").matches(evil))
        self.assertFalse(QueryMatcher("site:example.com -site:api.example.com inurl:admin").matches(
            entry("https://api.example.com/admin")))

    def test_site_applies_to_all_or_branches(self):
        matcher = QueryMatcher("site:example.com ext:sql | ext:sql.gz | ext:dump")
        self.assertTrue(matcher.matches(entry("https://example.com/db.sql")))
        self.assertTrue(matcher.matches(entry("https://example.com/backup.sql.gz")))
        self.assertTrue(matcher.matches(entry("https://sub.example.com/x.dump")))
        self.assertFalse(matcher.matches(entry("https://other.com/db.sql")))
        self.assertFalse(matcher.matches(entry("https://example.com/index.html")))

    def test_ext_compound_and_query_string(self):
        matcher = QueryMatcher("site:example.com ext:env | ext:env.local | inurl:.env")
        self.assertTrue(matcher.matches(entry("https://example.com/.env")))
        self.assertTrue(matcher.matches(entry("https://example.com/.env.production")))
        self.assertTrue(matcher.matches(entry("https://example.com/config.env.local")))
        self.assertFalse(matcher.matches(entry("https://example.com/environment")))

    def test_inurl_and_intitle_and_parentheses(self):
        matcher = QueryMatcher("site:example.com inurl:wp-admin | inurl:wp-login.php | intitle:\"WordPress\" inurl:login")
        self.assertTrue(matcher.matches(entry("https://example.com/wp-admin/")))
        self.assertTrue(matcher.matches(entry("https://example.com/wp-login.php")))
        self.assertTrue(matcher.matches(entry("https://example.com/login", title="WordPress Login")))
        self.assertFalse(matcher.matches(entry("https://example.com/login", title="Other CMS")))

        group = QueryMatcher("site:example.com intext:\"password\" (ext:txt | ext:log)")
        self.assertTrue(group.matches(entry("https://example.com/notes.txt", snippet="password: x")))
        self.assertTrue(group.matches(entry("https://example.com/run.log", snippet="password = x")))
        self.assertFalse(group.matches(entry("https://example.com/notes.txt", snippet="nothing")))
        self.assertFalse(group.matches(entry("https://example.com/run.pdf", snippet="password")))

    def test_phrases_negation_and_plain_terms(self):
        matcher = QueryMatcher("site:example.com \"internal use only\" | \"confidential\" -site:github.com")
        self.assertTrue(matcher.matches(entry("https://example.com/a.pdf", title="Internal use only report")))
        self.assertTrue(matcher.matches(entry("https://example.com/b.pdf", snippet="Confidential")))
        self.assertFalse(matcher.matches(entry("https://example.com/c.pdf", title="Public")))
        neg = QueryMatcher("site:example.com admin -test")
        self.assertTrue(neg.matches(entry("https://example.com/admin")))
        self.assertFalse(neg.matches(entry("https://example.com/admin-test")))

    def test_intext_only_matches_title_or_snippet(self):
        self.assertTrue(QueryMatcher("site:example.com intext:api_key").matches(
            entry("https://example.com/app.js", snippet="const api_key = 'x'")) )
        self.assertFalse(QueryMatcher("site:example.com intext:api_key").matches(
            entry("https://example.com/app.js", snippet="const x = 1")))

    def test_before_after_uses_archive_timestamp(self):
        old = entry("https://example.com/old", timestamp="20180102030405")
        new = entry("https://example.com/new", timestamp="20250102030405")
        self.assertTrue(QueryMatcher("site:example.com before:2020-01-01").matches(old))
        self.assertFalse(QueryMatcher("site:example.com before:2020-01-01").matches(new))
        self.assertTrue(QueryMatcher("site:example.com after:2024-01-01").matches(new))

    def test_match_inventory_copies_entries_and_respects_limit(self):
        entries = [
            entry("https://example.com/a.env", title="A"),
            entry("https://example.com/b.env", title="B"),
            entry("https://example.com/c.txt", title="C"),
        ]
        matched = match_inventory("site:example.com ext:env", entries, limit=1)
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0].url, "https://example.com/a.env")
        self.assertEqual(matched[0].metadata.get("query"), "site:example.com ext:env")
        self.assertEqual(entries[0].metadata.get("query"), None)

    def test_empty_or_unknown_query_does_not_match_everything(self):
        self.assertFalse(matches_query("", entry("https://example.com/")))
        self.assertFalse(QueryMatcher("site:other.com ext:env").matches(entry("https://example.com/a.env")))


if __name__ == "__main__":
    unittest.main()
