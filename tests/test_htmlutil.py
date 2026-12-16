import unittest

from dorkhit.htmlutil import parse_html, strip_tags


class HtmlUtilTests(unittest.TestCase):
    def test_nested_lookup_and_text(self):
        root = parse_html('<div class="a b"><h3>Hello <b>World</b></h3><a href="https://x.test">link</a></div>')
        h3 = root.find("h3")
        self.assertIsNotNone(h3)
        self.assertEqual(h3.get_text(), "Hello World")
        anchor = root.find("a", class_="missing")
        self.assertIsNone(anchor)
        self.assertEqual(root.find("a").get("href"), "https://x.test")
        div = root.find("div", class_="a")
        self.assertTrue(div.has_class("b"))

    def test_autoclose_li_and_p(self):
        root = parse_html("<ul><li>one<li>two</ul><p>first<p>second")
        items = root.find_all("li")
        self.assertEqual([i.get_text() for i in items], ["one", "two"])
        paras = root.find_all("p")
        self.assertEqual([p.get_text() for p in paras], ["first", "second"])

    def test_script_style_ignored_in_text(self):
        root = parse_html("<div>visible<script>var x = '<b>';</script><style>.a{}</style> end</div>")
        self.assertEqual(root.find("div").get_text(), "visible end")

    def test_malformed_html_survives(self):
        root = parse_html("<div><span>text</div></span><a href='x'>")
        self.assertEqual(root.find("span").get_text(), "text")
        self.assertEqual(root.find("a").get("href"), "x")

    def test_strip_tags(self):
        self.assertEqual(strip_tags("<p>Hello <b>world</b></p>"), "Hello world")


if __name__ == "__main__":
    unittest.main()
