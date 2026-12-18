"""Alert correlation stories and the opt-in GitHub Advisories source.

All fixtures are synthetic and local: no network is used.
"""
import json
import unittest
from datetime import datetime, timezone
from unittest.mock import Mock

from watchhunter.collector import collect
from watchhunter.correlation import correlate_alerts
from watchhunter.core import Store
from watchhunter.entities import extract_entities
from watchhunter.sources import (
    DEFAULT_SOURCE_IDS,
    SOURCE_BY_ID,
    ParseError,
    fetch_source,
    parse_ghsa,
)
import tempfile
from pathlib import Path

NOW = datetime(2026, 12, 18, tzinfo=timezone.utc)


def alert(alert_id, source, title, summary="", event_at="2026-12-17T10:00:00+00:00",
          severity="info", rule_name="Acme", event_key=None, evidence=None):
    return {
        "alert_id": alert_id, "id": event_key or f"event-{alert_id}",
        "source": source, "title": title, "summary": summary,
        "source_url": f"https://{source}.example.org/{alert_id}",
        "event_at": event_at, "first_seen": event_at, "last_seen": event_at,
        "severity": severity, "status": "pending", "rule_name": rule_name,
        "rule_priority": "high", "matches": [{"term": "Acme", "field": "title", "excerpt": title}],
        "evidence": evidence or {},
    }


class CorrelationTests(unittest.TestCase):
    def test_shared_cve_links_across_sources_with_timeline_and_score(self):
        rows = [
            alert(1, "cisa_kev", "CVE-2026-12345 · Acme Gateway: flaw",
                  "Known exploited.", severity="high"),
            alert(2, "incibe", "Acme Gateway: vulnerabilidad CVE-2026-12345",
                  "Afecta a Acme Gateway.", event_at="2026-12-18T09:00:00+00:00"),
            alert(3, "cert_eu", "Unrelated advisory", "Nothing shared."),
        ]
        stories = correlate_alerts(rows, now=NOW)
        self.assertEqual(len(stories), 2)
        story = stories[0]
        self.assertTrue(story["correlated"])
        self.assertEqual(story["alert_ids"], [1, 2])
        self.assertEqual(story["sources"], ["cisa_kev", "incibe"])
        kinds = {(entity["kind"], entity["value"]) for entity in story["shared_entities"]}
        self.assertIn(("cve", "CVE-2026-12345"), kinds)
        self.assertEqual([item["alert_id"] for item in story["timeline"]], [1, 2])
        self.assertEqual(story["first_at"], "2026-12-17T10:00:00+00:00")
        parts = story["score"]
        self.assertEqual(parts["sources"], 5)
        self.assertGreaterEqual(parts["entity_types"], 5)
        self.assertEqual(parts["severity"], 5)
        self.assertEqual(parts["total"], min(100, sum(
            value for key, value in parts.items() if key != "total")))
        self.assertFalse(stories[1]["correlated"])

    def test_shared_ioc_url_and_domain_link(self):
        rows = [
            alert(1, "cert_eu", "Acme campaign", "C2 at hxxps://bad.example.test/path"),
            alert(2, "ncsc_uk", "Acme follow-up", "Indicator bad.example.test observed."),
        ]
        stories = correlate_alerts(rows, now=NOW)
        self.assertEqual(len(stories), 1)
        self.assertTrue(any(entity["kind"] == "ioc"
                            for entity in stories[0]["shared_entities"]))

    def test_product_only_link_requires_time_window(self):
        near = [
            alert(1, "cert_eu", "CVE-2026-11111 advisory one", "Affected product: Acme Gateway."),
            alert(2, "incibe", "CVE-2026-22222 advisory two", "Affected product: Acme Gateway.",
                  event_at="2027-01-20T10:00:00+00:00"),
        ]
        # Same extracted product, different CVEs: links only within 90 days.
        self.assertEqual(len(correlate_alerts(near, now=NOW)), 1)
        far = [near[0], dict(near[1], event_at="2027-09-01T10:00:00+00:00",
                             first_seen="2027-09-01T10:00:00+00:00",
                             last_seen="2027-09-01T10:00:00+00:00")]
        self.assertEqual(len(correlate_alerts(far, now=NOW)), 2)

    def test_same_event_two_targets_is_one_story_one_timeline_entry(self):
        rows = [
            alert(1, "cert_eu", "Acme notice", event_key="same-event"),
            alert(2, "cert_eu", "Acme notice", event_key="same-event", rule_name="Other"),
        ]
        stories = correlate_alerts(rows, now=NOW)
        self.assertEqual(len(stories), 1)
        self.assertEqual(len(stories[0]["timeline"]), 1)
        self.assertEqual(stories[0]["rule_names"], ["Acme", "Other"])

    def test_no_shared_entities_stays_singletons(self):
        rows = [alert(1, "cert_eu", "Alpha"), alert(2, "incibe", "Beta")]
        stories = correlate_alerts(rows, now=NOW)
        self.assertEqual(len(stories), 2)
        self.assertFalse(any(story["correlated"] for story in stories))


GHSA_FIXTURE = json.dumps([
    {
        "ghsa_id": "GHSA-abcd-1234-efgh", "cve_id": "CVE-2026-12345",
        "html_url": "https://github.com/advisories/GHSA-abcd-1234-efgh",
        "summary": "Acme Gateway request smuggling",
        "description": "Synthetic fixture description.",
        "severity": "high", "published_at": "2026-12-17T08:00:00Z",
        "updated_at": "2026-12-17T09:00:00Z", "withdrawn_at": None,
        "vulnerabilities": [{
            "package": {"ecosystem": "pip", "name": "acme-gateway"},
            "vulnerable_version_range": "< 2.0.0",
            "first_patched_version": {"identifier": "2.0.0"},
        }],
    },
    {
        "ghsa_id": "GHSA-wxyz-5678-ijkl", "cve_id": None,
        "summary": "Withdrawn synthetic advisory", "severity": "low",
        "published_at": "2026-12-16T08:00:00Z",
        "withdrawn_at": "2026-12-17T08:00:00Z", "vulnerabilities": [],
    },
    {"ghsa_id": "not-a-ghsa", "summary": "Broken record"},
]).encode()


class GhsaSourceTests(unittest.TestCase):
    def test_parse_ghsa_fixture(self):
        events = parse_ghsa(GHSA_FIXTURE)
        self.assertEqual(len(events), 1)  # withdrawn + malformed skipped
        event = events[0]
        self.assertEqual(event["source"], "github_advisories")
        self.assertEqual(event["external_id"], "GHSA-abcd-1234-efgh")
        self.assertEqual(event["severity"], "high")
        self.assertEqual(event["event_at"], "2026-12-17T08:00:00+00:00")
        self.assertIn("CVE-2026-12345", event["title"])
        self.assertIn("pip/acme-gateway", event["title"])
        self.assertIn("patched in 2.0.0", event["summary"])
        extracted = extract_entities(event)
        self.assertEqual([item["value"] for item in extracted["cves"]], ["CVE-2026-12345"])
        self.assertIn("acme-gateway", [item["value"] for item in extracted["products"]])

    def test_parse_ghsa_rejects_wrong_shape(self):
        with self.assertRaises(ParseError):
            parse_ghsa(b'{"message": "API rate limit exceeded"}')
        with self.assertRaises(ParseError):
            parse_ghsa(b"not json")

    def test_ghsa_is_opt_in_and_not_in_defaults(self):
        source = SOURCE_BY_ID["github_advisories"]
        self.assertTrue(source.opt_in)
        self.assertNotIn("github_advisories", DEFAULT_SOURCE_IDS)
        # Pre-existing keyless sources named in the improvement list stay.
        for source_id in ("cisa_kev", "ransomwhere", "cert_eu", "incibe"):
            self.assertIn(source_id, SOURCE_BY_ID)
            self.assertIn(source_id, DEFAULT_SOURCE_IDS)

    def test_fetch_ghsa_uses_bounded_fixed_endpoint(self):
        response = Mock(status_code=200, headers={})
        response.iter_content.return_value = [GHSA_FIXTURE]
        context = Mock()
        context.__enter__ = Mock(return_value=response)
        context.__exit__ = Mock(return_value=False)
        session = Mock()
        session.get.return_value = context
        events = fetch_source(SOURCE_BY_ID["github_advisories"], session)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["evidence"]["source_feed_url"],
                         SOURCE_BY_ID["github_advisories"].url)
        self.assertTrue(session.get.call_args.kwargs["verify"])
        self.assertFalse(session.get.call_args.kwargs["allow_redirects"])
        self.assertIn("github", session.get.call_args.kwargs["headers"]["Accept"])

    def test_ghsa_alert_correlates_with_kev_by_cve(self):
        with tempfile.TemporaryDirectory() as temp:
            store = Store(Path(temp) / "test.db")
            store.add_rule("Acme", ["Acme", "acme-gateway"], "high")
            kev = [{
                "source": "cisa_kev", "external_id": "CVE-2026-12345",
                "title": "CVE-2026-12345 · Acme Gateway: flaw",
                "summary": "Known exploited Acme issue.",
                "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                "event_at": "2026-12-17T07:00:00+00:00",
                "kind": "known_exploited_vulnerability", "severity": "high",
                "evidence": {"cveID": "CVE-2026-12345", "product": "Gateway",
                             "vendorProject": "Acme"},
            }]
            result = collect(store, ["cisa_kev", "github_advisories"],
                             fetcher=lambda source: kev if source.id == "cisa_kev"
                             else parse_ghsa(GHSA_FIXTURE))
            self.assertTrue(result["ok"])
            stories = correlate_alerts(store.alerts(), now=NOW)
            correlated = [story for story in stories if story["correlated"]]
            self.assertEqual(len(correlated), 1)
            self.assertEqual(correlated[0]["sources"], ["cisa_kev", "github_advisories"])


if __name__ == "__main__":
    unittest.main()
