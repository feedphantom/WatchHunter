from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from hunter_common import load_bundle
from watchhunter.collector import collect, demo_events, ensure_demo_rule, main
from watchhunter.core import Store, clean_terms, event_key, export_alerts, match_terms
from watchhunter.sources import MAX_BYTES, SOURCES, ParseError, fetch_source, parse_kev, parse_rss, parse_victims

_suite_temp = None
_suite_env = None


def setUpModule():
    global _suite_temp, _suite_env
    _suite_temp = tempfile.TemporaryDirectory()
    _suite_env = patch.dict(os.environ, {"HUNTER_SUITE_DIR": _suite_temp.name})
    _suite_env.start()


def tearDownModule():
    _suite_env.stop()
    _suite_temp.cleanup()


def event(**changes):
    return {"source": "cert_eu", "title": "Acme Gateway advisory", "summary": "Affected: gateway.example.com.",
            "source_url": "https://example.com/advisory/1", "external_id": "1", "event_at": None,
            "kind": "advisory", "severity": "info", "evidence": {"adapter": "test"}} | changes


class MatchingTests(unittest.TestCase):
    def test_literal_word_boundaries_and_case(self):
        self.assertTrue(match_terms(event(title="ACME"), ["Acme"]))
        self.assertFalse(match_terms(event(title="Acmed", summary="", source_url=""), ["Acme"]))
        self.assertTrue(match_terms(event(title="Acme (EU)", summary="", source_url=""), ["Acme (EU)"]))
        self.assertFalse(match_terms(event(title="anything", summary="", source_url=""), [".*"]))

    def test_domain_boundaries_subdomains_and_sentence_punctuation(self):
        for value in ("https://gateway.example.com/path", "example.com.", "EXAMPLE.COM:443", "www.example.com"):
            with self.subTest(value=value):
                self.assertTrue(match_terms(event(title=value, summary="", source_url=""), ["example.com"]))
        for value in ("evil-example.com", "example.com.evil", "notexample.com", "example.comx"):
            with self.subTest(value=value):
                self.assertFalse(match_terms(event(title=value, summary="", source_url=""), ["example.com"]))

    def test_match_explanation_identifies_alias_and_field(self):
        matches = match_terms(event(), ["EXAMPLE.COM"])
        self.assertTrue(any(row["field"] == "summary" and row["term"] == "EXAMPLE.COM" and "gateway.example.com" in row["excerpt"] for row in matches))

    def test_terms_validation_and_unicode_dedup(self):
        self.assertEqual(clean_terms("Acme\nＡＣＭＥ\n\nexample.com"), ["Acme", "example.com"])
        for value in ([], ["a"], ["x" * 161], [str(i) + "x" for i in range(31)]):
            with self.assertRaises(ValueError):
                clean_terms(value)

    def test_event_id_source_and_url_stability(self):
        self.assertEqual(event_key(event()), event_key(event(title="Updated headline")))
        self.assertNotEqual(event_key(event()), event_key(event(source="cert_fr")))


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "test.db"
        self.store = Store(self.path)
        self.rule_id = self.store.add_rule("Acme", ["Acme", "example.com"])

    def tearDown(self):
        self.temp.cleanup()

    def test_idempotence_and_status_persistence_across_reopen(self):
        with patch("watchhunter.core.utc_now", return_value="2026-01-01T10:00:00+00:00"):
            self.assertEqual(self.store.ingest([event()]), (1, 1))
        alert = self.store.alerts()[0]
        self.store.set_status(alert["alert_id"], "reviewed")
        with patch("watchhunter.core.utc_now", return_value="2026-01-02T10:00:00+00:00"):
            self.assertEqual(Store(self.path).ingest([event(title="Acme updated")]), (0, 0))
        updated = Store(self.path).alerts()[0]
        self.assertEqual(updated["status"], "reviewed")
        self.assertEqual(updated["first_seen"], "2026-01-01T10:00:00+00:00")
        self.assertEqual(updated["last_seen"], "2026-01-02T10:00:00+00:00")
        self.assertEqual(updated["title"], "Acme updated")

    def test_disable_and_delete_preserve_events(self):
        self.store.set_rule_enabled(self.rule_id, False)
        self.assertEqual(self.store.ingest([event()]), (1, 0))
        self.store.set_rule_enabled(self.rule_id, True)
        self.assertEqual(self.store.rematch(), (0, 1))
        self.store.delete_rule(self.rule_id)
        self.assertEqual(self.store.alerts(), [])
        self.assertEqual(self.store.stats()["events"], 1)

    def test_rematch_does_not_claim_source_observed_again(self):
        self.store.set_rule_enabled(self.rule_id, False)
        with patch("watchhunter.core.utc_now", return_value="2026-01-01T10:00:00+00:00"):
            self.store.ingest([event()])
        self.store.set_rule_enabled(self.rule_id, True)
        self.store.rematch()
        self.assertEqual(self.store.alerts()[0]["last_seen"], "2026-01-01T10:00:00+00:00")

    def test_invalid_status_rejected(self):
        with self.assertRaises(ValueError):
            self.store.set_status(123, "resolved")

    def test_export_is_accepted_by_shared_bundle_contract(self):
        self.store.ingest([event()], is_demo=True)
        bundle = load_bundle(json.dumps(export_alerts(self.store.alerts())))
        self.assertEqual(bundle["schema"], "hunter.bundle/v1")
        self.assertEqual(bundle["producer"], "WatchHunter")
        finding = bundle["findings"][0]
        self.assertEqual(finding["event_at"], "")
        self.assertTrue(finding["evidence"]["demo"])
        self.assertTrue(finding["evidence"]["matches"])
        self.assertEqual(set(finding["entity_values"]), {"Acme", "example.com"})

    def test_atomic_ingestion_rolls_back_bad_source_batch(self):
        with self.assertRaises(KeyError):
            self.store.ingest([event(), {"title": "invalid"}])
        self.assertEqual(self.store.stats()["events"], 0)
        self.assertEqual(self.store.alerts(), [])


class ParserTests(unittest.TestCase):
    def test_demo_rss_and_atom(self):
        self.assertEqual(len(demo_events()), 3)
        raw = b'<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>Acme</title><link href="https://example.com/a"/><updated>2026-01-01T00:00:00Z</updated><summary>&lt;b&gt;News&lt;/b&gt;</summary></entry></feed>'
        parsed = parse_rss(raw, "cert_eu")[0]
        self.assertEqual(parsed["source_url"], "https://example.com/a")
        self.assertEqual(parsed["summary"], "News")
        self.assertIsNotNone(parsed["event_at"])

    def test_rss_without_guid_deduplicates_by_real_link(self):
        raw = b'<rss><channel><item><title>Same headline</title><link>https://example.com/1</link></item><item><title>Same headline</title><link>https://example.com/2</link></item></channel></rss>'
        first, second = parse_rss(raw, "cert_eu")
        self.assertNotEqual(event_key(first), event_key(second))
        self.assertEqual(event_key(first), event_key(first | {"title": "Updated headline"}))

    def test_reject_malformed_nonfeed_dtd_and_utf16_dtd(self):
        for raw in (b"<rss>", b"<html/>", b'<!DOCTYPE rss [<!ENTITY x "bomb">]><rss/>', '<!DOCTYPE rss><rss/>'.encode("utf-16")):
            with self.subTest(raw=raw[:30]), self.assertRaises(ParseError):
                parse_rss(raw, "cert_eu")

    def test_kev_normalization_and_schema_failure(self):
        raw = json.dumps({"catalogVersion": "test", "vulnerabilities": [{"cveID": "CVE-2099-0001", "vendorProject": "Acme", "product": "Gateway", "dateAdded": "2026-01-01", "shortDescription": "Example"}]}).encode()
        result = parse_kev(raw)[0]
        self.assertEqual(result["severity"], "high")
        self.assertIn("CVE-2099-0001", result["title"])
        self.assertIn("known-exploited", result["source_url"])
        for value in (b"invalid", b"[]", b'{"vulnerabilities":[{}]}'):
            with self.assertRaises(ParseError):
                parse_kev(value)

    def test_victims_cap_and_unverified_label(self):
        raw = json.dumps({"victims": [{"id": i, "name": "Acme", "group": "Test", "date": "2026-01-01"} for i in range(110)]}).encode()
        results = parse_victims(raw)
        self.assertEqual(len(results), 100)
        self.assertEqual(len({event_key(row) for row in results}), 100)
        self.assertIn("unverified", results[0]["summary"])
        with self.assertRaises(ParseError):
            parse_victims(b'{"changed":true}')

    def test_victim_claims_keep_identity_with_shared_fallback_reference(self):
        raw = json.dumps([{"id": 0, "name": "Acme", "country": "ES", "sector": "Services"},
                          {"id": 1, "name": "Acme", "url": "http://example.onion/claim"}]).encode()
        first, second = parse_victims(raw)
        self.assertEqual(first["source_url"], "https://ransomwhere.org/")
        self.assertEqual(second["source_url"], first["source_url"])
        self.assertNotEqual(event_key(first), event_key(second))
        self.assertEqual(first["evidence"]["country"], "ES")
        self.assertEqual(first["evidence"]["sector"], "Services")

    def test_unsafe_feed_link_not_exported(self):
        raw = b'<rss><channel><item><title>Acme</title><link>javascript:alert(1)</link></item></channel></rss>'
        self.assertEqual(parse_rss(raw, "cert_eu")[0]["source_url"], "")

    def test_fetch_requires_verified_tls_timeouts_and_response_cap(self):
        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        response.status_code = 200
        response.headers = {"Content-Length": str(MAX_BYTES + 1)}
        session = Mock()
        session.get.return_value = response
        with self.assertRaises(ParseError):
            fetch_source(SOURCES[0], session)
        kwargs = session.get.call_args.kwargs
        self.assertTrue(kwargs["verify"])
        self.assertEqual(kwargs["timeout"], (5, 25))
        self.assertFalse(kwargs["allow_redirects"])

    def test_redirect_is_limited_to_fixed_https_source_origin(self):
        def response(status, headers, body=b""):
            result = Mock()
            result.__enter__ = Mock(return_value=result)
            result.__exit__ = Mock(return_value=False)
            result.status_code, result.headers = status, headers
            result.iter_content.return_value = [body]
            return result
        source = SOURCES[1]
        session = Mock()
        session.get.side_effect = [response(301, {"Location": "/alerte/feed"}), response(200, {}, b"<rss><channel/></rss>")]
        self.assertEqual(fetch_source(source, session), [])
        self.assertEqual(session.get.call_count, 2)
        self.assertEqual(session.get.call_args.args[0], "https://www.cert.ssi.gouv.fr/alerte/feed")
        session = Mock()
        session.get.side_effect = [response(301, {"Location": "https://cert.cyber.gouv.fr/alerte/feed/"}), response(200, {}, b"<rss><channel/></rss>")]
        self.assertEqual(fetch_source(source, session), [])
        self.assertEqual(session.get.call_count, 2)
        for target in ("http://www.cert.ssi.gouv.fr/a", "https://evil.example/a", "https://www.cert.ssi.gouv.fr:8443/a"):
            session = Mock()
            session.get.return_value = response(301, {"Location": target})
            with self.subTest(target=target), self.assertRaises(ParseError):
                fetch_source(source, session)
            self.assertEqual(session.get.call_count, 1)


class CollectionTests(unittest.TestCase):
    def test_source_failures_are_isolated_and_not_false_success(self):
        with tempfile.TemporaryDirectory() as temp:
            store = Store(Path(temp) / "db.sqlite")
            store.add_rule("Acme", ["Acme"])
            def fetch(source):
                if source.id == "cert_fr":
                    raise TimeoutError("offline test")
                return [event(source=source.id)]
            result = collect(store, ["cert_eu", "cert_fr"], fetcher=fetch)
            self.assertFalse(result["ok"])
            self.assertEqual(result["alerts_new"], 1)
            self.assertEqual(store.runs()[0]["status"], "partial")
            self.assertEqual(store.runs()[0]["results"][1]["status"], "error")

    @patch("watchhunter.sources.requests.get", side_effect=AssertionError("Network forbidden in demo"))
    def test_demo_cli_offline_idempotent_and_explicit(self, network):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "demo.db"
            self.assertEqual(main(["--once", "--demo", "--db", str(path)]), 0)
            self.assertEqual(main(["--once", "--demo", "--db", str(path)]), 0)
            store = Store(path)
            self.assertEqual(store.stats()["events"], 3)
            self.assertEqual(len(store.alerts(demo=True)), 2)
            self.assertEqual(len(store.alerts(demo=False)), 0)
            network.assert_not_called()

    def test_all_failed_run_status(self):
        with tempfile.TemporaryDirectory() as temp:
            store = Store(Path(temp) / "db.sqlite")
            result = collect(store, ["cert_eu"], fetcher=Mock(side_effect=RuntimeError("failure")))
            self.assertFalse(result["ok"])
            self.assertEqual(store.runs()[0]["status"], "failed")
            self.assertEqual(store.stats()["events"], 0)


if __name__ == "__main__":
    unittest.main()
