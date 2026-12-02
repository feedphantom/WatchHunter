"""Official fixed-source feed formats, hostile links, and failure isolation."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from watchhunter.collector import collect
from watchhunter.core import Store
from watchhunter.sources import SOURCE_BY_ID, ParseError, fetch_source, parse_rss

RSS = b'''<rss version="2.0"><channel><item><title>Acme security advisory</title><link>https://example.org/advisory/1</link><guid>advisory-1</guid><pubDate>Wed, 02 Dec 2026 10:00:00 GMT</pubDate><description><![CDATA[<p>Affected product.</p><script>hidden</script>]]></description></item></channel></rss>'''
ATOM = b'''<feed xmlns="http://www.w3.org/2005/Atom"><entry><id>urn:cert:1</id><title>Acme vulnerability</title><link rel="self" href="https://cert.pl/en/atom.xml"/><link rel="alternate" href="https://cert.pl/en/posts/advisory/"/><updated>2026-12-02T10:00:00Z</updated><summary>Research advisory</summary></entry></feed>'''
RDF = b'''<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns="http://purl.org/rss/1.0/" xmlns:dc="http://purl.org/dc/elements/1.1/"><item rdf:about="https://www.jpcert.or.jp/english/at/2026/at260001.html"><title>Acme warning</title><link>https://www.jpcert.or.jp/english/at/2026/at260001.html</link><dc:date>2026-12-02T10:00:00+09:00</dc:date><description>Official warning</description></item></rdf:RDF>'''


def session_for(raw):
    response = Mock(status_code=200, headers={"Content-Type": "application/xml"})
    response.iter_content.return_value = [raw]
    context = Mock()
    context.__enter__ = Mock(return_value=response)
    context.__exit__ = Mock(return_value=False)
    session = Mock()
    session.get.return_value = context
    return session


class OfficialSourcesTests(unittest.TestCase):
    def setUp(self):
        self.suite = tempfile.TemporaryDirectory()
        self.env = patch.dict(os.environ, {"HUNTER_SUITE_DIR": self.suite.name})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.suite.cleanup()

    def test_added_sources_parse_their_published_formats_and_provenance(self):
        for source_id, raw in (("cisa_advisories", RSS), ("cert_pl", ATOM), ("ncsc_uk", RSS), ("incibe", RSS), ("jpcert", RDF)):
            with self.subTest(source=source_id):
                source = SOURCE_BY_ID[source_id]
                session = session_for(raw)
                events = fetch_source(source, session)
                self.assertEqual(len(events), 1)
                self.assertEqual(events[0]["source"], source_id)
                self.assertEqual(events[0]["evidence"]["source_feed_url"], source.url)
                self.assertEqual(events[0]["evidence"]["retrieved_from"], source.url)
                self.assertNotIn("hidden", events[0]["summary"])
                self.assertTrue(session.get.call_args.kwargs["verify"])
                self.assertFalse(session.get.call_args.kwargs["allow_redirects"])
                self.assertEqual(session.get.call_args.kwargs["timeout"], (5, 25))
        self.assertEqual(parse_rss(ATOM, "cert_pl")[0]["source_url"], "https://cert.pl/en/posts/advisory/")
        self.assertEqual(parse_rss(RDF, "jpcert")[0]["event_at"], "2026-12-02T01:00:00+00:00")

    def test_hostile_links_and_utf16_entities_are_not_accepted(self):
        for url in ("javascript:alert(1)", "file:///etc/passwd", "https://user:pass@example.org/", "https://hidden.onion/path"):
            raw = b'<rss><channel><item><title>Acme</title><link>' + url.encode() + b'</link></item></channel></rss>'
            self.assertEqual(parse_rss(raw, "incibe")[0]["source_url"], "")
        with self.assertRaises(ParseError):
            parse_rss('<!DOCTYPE rss [<!ENTITY x "boom">]><rss/>'.encode("utf-16"), "cert_pl")

    def test_new_adapter_failure_does_not_discard_other_sources(self):
        with tempfile.TemporaryDirectory() as temp:
            store = Store(Path(temp) / "test.db")
            store.add_rule("Acme", ["Acme"])
            def fetch(source):
                if source.id == "incibe":
                    raise ParseError("changed upstream format")
                return parse_rss(ATOM, source.id)
            result = collect(store, ["incibe", "cert_pl"], fetcher=fetch)
            self.assertFalse(result["ok"])
            self.assertEqual(store.stats()["alerts"], 1)
            self.assertEqual(store.runs()[0]["status"], "partial")

    def test_cooperative_cancel_skips_remaining_network_sources(self):
        with tempfile.TemporaryDirectory() as temp:
            fetch = Mock()
            result = collect(Store(Path(temp) / "test.db"), ["incibe", "cert_pl"], fetcher=fetch, cancelled=lambda: True)
            self.assertFalse(result["ok"])
            self.assertIn("Cancelled", result["results"][0]["error"])
            fetch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
