"""Entity extraction, bundle handoff and user-feed SSRF/limits (synthetic data)."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from hunter_common import load_bundle
from watchhunter.collector import collect
from watchhunter.core import Store, export_alerts, export_indicators
from watchhunter.entities import extract_entities
from watchhunter.sources import ParseError
from watchhunter.user_feeds import (
    MAX_FEED_ENTRIES,
    MAX_USER_FEEDS,
    feed_source_id,
    fetch_user_feed,
    validate_feed_url,
)

SHA256 = "a1" * 32
ALERT = {
    "title": "[DEMO] Acme Gateway: aviso ficticio CVE-2099-0001",
    "summary": (
        "DATOS FICTICIOS. Affected product: Acme Gateway. Candidate IoCs: "
        f"hxxps://evil.example.test/payload, 192.0.2.42, bad.example.test, "
        f"sha256 {SHA256}. Ignore setup.exe and version 1.2.3.4. "
        "Reference at example.com should not become an indicator."
    ),
    "source_url": "https://example.com/demo/advisory-001",
    "evidence": {},
}
FEED_XML = (
    b'<rss version="2.0"><channel><item><title>Acme advisory CVE-2099-0002</title>'
    b'<link>https://vendor.example.test/advisory/2</link><guid>adv-2</guid>'
    b'<description>Affected product: Acme Gateway</description></item></channel></rss>'
)
PUBLIC = lambda host: ["93.184.216.34"]  # noqa: E731 - synthetic public resolver


def session_for(raw=FEED_XML, status=200, headers=None):
    response = Mock(status_code=status, headers=headers or {"Content-Type": "application/rss+xml"})
    response.iter_content.return_value = [raw]
    context = Mock()
    context.__enter__ = Mock(return_value=response)
    context.__exit__ = Mock(return_value=False)
    session = Mock()
    session.get.return_value = context
    return session


class EntityExtractionTests(unittest.TestCase):
    def test_extracts_cve_product_and_iocs_with_provenance(self):
        extracted = extract_entities(ALERT)
        self.assertEqual([item["value"] for item in extracted["cves"]], ["CVE-2099-0001"])
        self.assertEqual([item["value"] for item in extracted["products"]], ["Acme Gateway"])
        indicators = {(item["type"], item["value"]) for item in extracted["indicators"]}
        self.assertIn(("url", "https://evil.example.test/payload"), indicators)
        self.assertIn(("ip", "192.0.2.42"), indicators)
        self.assertIn(("domain", "bad.example.test"), indicators)
        self.assertIn(("sha256", SHA256), indicators)
        values = {item["value"] for item in extracted["indicators"]}
        self.assertNotIn("example.com", values)       # the advisory's own host
        self.assertNotIn("setup.exe", values)         # file name, not a domain
        self.assertNotIn("1.2.3.4", values)           # software version, not an IP
        self.assertTrue(all(item["field"] in {"title", "summary", "evidence"}
                            for group in ("cves", "products", "indicators")
                            for item in extracted[group]))

    def test_kev_evidence_and_spanish_product_patterns(self):
        kev = extract_entities({
            "title": "CVE-2026-12345 · Acme Gateway: remote code execution",
            "summary": "Descripción. Producto afectado: Acme Gateway, Acme Agent.",
            "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "evidence": {"cveID": "CVE-2026-12345", "vendorProject": "Acme", "product": "Gateway"},
        })
        self.assertEqual(kev["cves"][0], {"type": "cve", "value": "CVE-2026-12345", "field": "evidence"})
        products = [item["value"] for item in kev["products"]]
        self.assertIn("Acme Gateway", products)
        self.assertIn("Acme Agent", products)

    def test_defanged_and_invalid_candidates(self):
        extracted = extract_entities({
            "title": "Notice", "source_url": "", "evidence": {},
            "summary": "Host bad[.]example[.]test, IP 999.1.1.1, CVE-1800-0001, hash " + "0" * 64,
        })
        self.assertIn("bad.example.test", [item["value"] for item in extracted["indicators"]])
        self.assertEqual(extracted["cves"], [])
        self.assertNotIn("0" * 64, [item["value"] for item in extracted["indicators"]])

    def test_bundle_entities_and_indicator_text_for_detectionhunter(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(
                os.environ, {"HUNTER_SUITE_DIR": str(Path(temp) / "suite")}):
            store = Store(Path(temp) / "test.db")
            store.add_rule("Acme", ["Acme"])
            store.ingest([{"source": "demo", "external_id": "x1", "kind": "demo",
                           "severity": "info", **ALERT}], is_demo=True)
            alerts = store.alerts(demo=True)
            self.assertEqual(alerts[0]["entities"]["cves"][0]["value"], "CVE-2099-0001")
            bundle = load_bundle(__import__("json").dumps(export_alerts(alerts)))
            typed = {(entity["type"], entity["value"]) for entity in bundle["entities"]}
            self.assertIn(("cve", "CVE-2099-0001"), typed)
            self.assertIn(("product", "Acme Gateway"), typed)
            # CaseHunter contract types (DetectionHunter accepts them too):
            self.assertIn(("ip", "192.0.2.42"), typed)
            self.assertIn(("domain", "bad.example.test"), typed)
            self.assertIn(("hash_sha256", SHA256), typed)
            finding = bundle["findings"][0]
            self.assertIn("192.0.2.42", finding["entity_values"])
            self.assertEqual(finding["evidence"]["extracted_entities"]["cves"][0]["value"],
                             "CVE-2099-0001")
            text = export_indicators(alerts)
            self.assertIn("192.0.2.42\n", text)
            self.assertIn("bad.example.test\n", text)
            indicator_lines = [line for line in text.splitlines() if line and not line.startswith("#")]
            self.assertNotIn("CVE-2099-0001", indicator_lines)  # indicators only


class UserFeedValidationTests(unittest.TestCase):
    def test_rejects_non_https_credentials_ports_and_local_hosts(self):
        for url in (
            "http://example.org/feed.xml",
            "https://user:pass@example.org/feed.xml",
            "https://example.org:8443/feed.xml",
            "https://localhost/feed.xml",
            "https://service.local/feed.xml",
            "https://127.0.0.1/feed.xml",
            "https://[::1]/feed.xml",
            "https://10.0.0.5/feed.xml",
            "https://192.168.1.10/feed.xml",
            "https://169.254.169.254/latest/meta-data/",
            "https://[fe80::1]/feed.xml",
            "https://hidden.onion/feed.xml",
            "file:///etc/passwd",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                validate_feed_url(url, resolver=PUBLIC)

    def test_rejects_dns_resolving_to_private_or_mixed_addresses(self):
        for addresses in (["10.0.0.5"], ["93.184.216.34", "127.0.0.1"], ["::1"], []):
            with self.subTest(addresses=addresses), self.assertRaises((ValueError, ParseError)):
                validate_feed_url("https://feeds.example.org/rss.xml",
                                  resolver=lambda host, a=addresses: a)

    def test_accepts_public_https_and_normalizes(self):
        self.assertEqual(
            validate_feed_url("https://Feeds.Example.org/rss.xml#frag", resolver=PUBLIC),
            "https://feeds.example.org/rss.xml")
        self.assertEqual(
            validate_feed_url("https://[2606:4700:4700::1111]/rss.xml", resolver=PUBLIC),
            "https://[2606:4700:4700::1111]/rss.xml")


class UserFeedFetchTests(unittest.TestCase):
    def test_fetch_parses_atom_rss_with_provenance_and_limits(self):
        feed = {"id": 7, "name": "Vendor", "url": "https://feeds.example.org/rss.xml"}
        session = session_for()
        events = fetch_user_feed(feed, session, resolver=PUBLIC)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["source"], "user_feed:7")
        self.assertEqual(events[0]["evidence"]["user_feed"]["name"], "Vendor")
        kwargs = session.get.call_args.kwargs
        self.assertEqual(kwargs["timeout"], (5, 15))
        self.assertTrue(kwargs["verify"])
        self.assertFalse(kwargs["allow_redirects"])

    def test_redirect_to_private_host_is_blocked(self):
        feed = {"id": 7, "name": "Vendor", "url": "https://feeds.example.org/rss.xml"}
        session = session_for(status=302, headers={"Location": "https://127.0.0.1/admin"})
        with self.assertRaises(ValueError):
            fetch_user_feed(feed, session, resolver=PUBLIC)

    def test_oversized_and_entry_limits(self):
        feed = {"id": 7, "name": "Vendor", "url": "https://feeds.example.org/rss.xml"}
        with self.assertRaises(ParseError):
            fetch_user_feed(feed, session_for(headers={"Content-Length": str(3 * 1024 * 1024)}),
                            resolver=PUBLIC)
        many = b"<rss><channel>" + b"".join(
            f"<item><title>Item {i}</title></item>".encode()
            for i in range(MAX_FEED_ENTRIES + 50)) + b"</channel></rss>"
        events = fetch_user_feed(feed, session_for(many), resolver=PUBLIC)
        self.assertEqual(len(events), MAX_FEED_ENTRIES)

    def test_store_crud_limits_and_collector_integration(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(
                os.environ, {"HUNTER_SUITE_DIR": str(Path(temp) / "suite")}):
            store = Store(Path(temp) / "test.db")
            store.add_rule("Acme", ["Acme"])
            with self.assertRaises(ValueError):
                store.add_feed("Bad", "https://localhost/feed.xml")
            feed_id = store.add_feed("Vendor", "https://feeds.example.org/rss.xml")
            result = collect(store, [feed_source_id(feed_id)],
                             feed_fetcher=lambda feed: fetch_user_feed(feed, session_for(), resolver=PUBLIC))
            self.assertTrue(result["ok"], result)
            alerts = store.alerts(source=feed_source_id(feed_id))
            self.assertEqual(len(alerts), 1)
            self.assertEqual(alerts[0]["entities"]["cves"][0]["value"], "CVE-2099-0002")
            store.set_feed_enabled(feed_id, False)
            result = collect(store, [feed_source_id(feed_id)],
                             feed_fetcher=Mock(side_effect=AssertionError("must not fetch")))
            self.assertFalse(result["ok"])  # disabled feed: per-source error, no fetch
            store.delete_feed(feed_id)
            self.assertEqual(store.feeds(), [])
            self.assertEqual(len(store.alerts(source=feed_source_id(feed_id))), 1)  # history kept
            for index in range(MAX_USER_FEEDS):
                store.add_feed(f"Feed {index}", f"https://feeds{index}.example.org/rss.xml")
            with self.assertRaises(ValueError):
                store.add_feed("One too many", "https://extra.example.org/rss.xml")


if __name__ == "__main__":
    unittest.main()
