import unittest

from dorkhit.models import SearchResult
from dorkhit.relevance import filter_relevant
from dorkhit.scanner import deep_domain


def R(url, title="", snippet="", **meta):
    return SearchResult(url=url, title=title, snippet=snippet, engine="fake", metadata=meta)


class RelevanceTests(unittest.TestCase):
    def test_no_constraints_keeps_all(self):
        results = [R("https://a.com/1"), R("https://b.com/2")]
        # Phrase made only of stopwords -> no keyword constraint, all results remain
        self.assertEqual(len(filter_relevant(results, 'intitle:"index of"')), 2)

    def test_plain_keyword_filter(self):
        results = [R("https://a.com/1", "Hello world", ""), R("https://b.com/2", "Unrelated", "nothing")]
        kept = filter_relevant(results, "hello")
        self.assertEqual([r.url for r in kept], ["https://a.com/1"])

    def test_site_constraint_filters_other_domains(self):
        results = [
            R("https://example.com/admin", "Admin", "login"),
            R("https://en.wikipedia.org/wiki/Example.com", "Factsheet", ""),
            R("https://sub.example.com/login", "Login", ""),
            R("https://example.com.evil.net/x", "Evil", "login"),
        ]
        kept = filter_relevant(results, "site:example.com login")
        self.assertEqual([r.url for r in kept], ["https://example.com/admin", "https://sub.example.com/login"])

    def test_excluded_site(self):
        results = [R("https://example.com/a", "admin", ""), R("https://dev.example.com/a", "admin", "")]
        kept = filter_relevant(results, "site:example.com -site:dev.example.com admin")
        self.assertEqual([r.url for r in kept], ["https://example.com/a"])

    def test_filetype_filter(self):
        results = [
            R("https://example.com/backup.sql", "Backup", ""),
            R("https://example.com/page.html", "Page", ""),
            R("https://example.com/doc.PDF", "Doc", ""),
            R("https://example.com/download?id=1", "Doc", "", mime="application/pdf"),
        ]
        kept = filter_relevant(results, "site:example.com ext:sql | ext:pdf")
        self.assertEqual(len(kept), 3)
        self.assertEqual([r.url for r in kept], [
            "https://example.com/backup.sql", "https://example.com/doc.PDF", "https://example.com/download?id=1",
        ])

    def test_keyword_filter_removes_poisoned_results(self):
        results = [
            R("https://apps.apple.com/instagram", "Instagram App", "Social app"),
            R("https://example.org/ftp/", "Index of /ftp", "Parent Directory listing"),
        ]
        kept = filter_relevant(results, 'intitle:"index of" "parent directory"')
        self.assertEqual([r.url for r in kept], ["https://example.org/ftp/"])

    def test_keyword_filter_is_lenient_on_any_token(self):
        results = [R("https://example.org/x", "Backup notes", "Nothing else")]
        kept = filter_relevant(results, 'site:example.org "confidential backup"')
        self.assertEqual(len(kept), 1)


class DeepDomainTests(unittest.TestCase):
    def test_target_and_site(self):
        self.assertEqual(deep_domain("site:example.com ext:env", "example.com"), "example.com")
        self.assertEqual(deep_domain("ext:env", "example.com"), "example.com")
        self.assertEqual(deep_domain("site:sub.example.com ext:env", "example.com"), "sub.example.com")

    def test_third_party_site_is_skipped(self):
        self.assertEqual(deep_domain('site:github.com "example.com" password', "example.com"), "")
        self.assertEqual(deep_domain("site:pastebin.com example.com", "example.com"), "")


if __name__ == "__main__":
    unittest.main()
