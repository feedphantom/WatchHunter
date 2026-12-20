"""«Ya visto en la suite» panel tests: synthetic local index, no network."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter_bridge import index_bundle
from hunter_common import make_bundle
from watchhunter.prior_mentions import (
    MAX_ENTITIES,
    alert_entities,
    alert_exclude,
    collect_prior_mentions,
)

HASH = "a" * 64
ALERT = {
    "id": "event-fixture-1", "rule_id": 7,
    "entities": {
        "cves": [{"type": "cve", "value": "CVE-2026-12345", "field": "title"}],
        "products": [{"type": "product", "value": "Fixture Product",
                      "field": "title"}],
        "indicators": [
            {"type": "domain", "value": "evil.example.com", "field": "summary"},
            {"type": "ip", "value": "192.0.2.10", "field": "summary"},
            {"type": "sha256", "value": HASH, "field": "summary"},
            {"type": "url", "value": "https://cdn.example.net/payload",
             "field": "summary"},
            {"type": "domain", "value": "EVIL.example.com", "field": "title"},
        ],
    },
}


def seed(producer, finding_id, title, summary="", entity_values=(),
         case_id="", case_label=""):
    bundle = make_bundle(producer, [{
        "id": finding_id, "title": title, "summary": summary,
        "source": "Fixture", "entity_values": list(entity_values),
        "observed_at": "2026-12-01T00:00:00Z",
    }])
    index_bundle(bundle, case_id=case_id, case_label=case_label)


class PriorMentionsTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="watch-xref-")
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        env = patch.dict(os.environ, {"HUNTER_SUITE_DIR": directory.name})
        env.start()
        self.addCleanup(env.stop)

    def test_alert_entities_cve_iocs_url_host_deduped_no_products(self):
        self.assertEqual(alert_entities(ALERT), [
            "CVE-2026-12345", "evil.example.com", "192.0.2.10", HASH,
            "cdn.example.net"])

    def test_entity_match_vs_text_mention_and_own_row_excluded(self):
        seed("WatchHunter", "watchhunter:event-fixture-1:7", "Own alert",
             entity_values=["CVE-2026-12345", "evil.example.com"])
        seed("APTHunter", "kev:CVE-2026-12345", "CVE-2026-12345 · Fixture",
             entity_values=["CVE-2026-12345"])
        seed("CaseHunter", "c1", "Note",
             summary="Saw evil.example.com and CVE-2026-12345 together",
             case_id="case-1", case_label="Caso fixture")
        seed("ReverseHunter", "r1", "Sample config",
             entity_values=["192.0.2.10", HASH])
        collected = dict(collect_prior_mentions(
            alert_entities(ALERT), exclude=alert_exclude(ALERT)))
        self.assertEqual(
            {row["producer"]: row["match"]
             for row in collected["CVE-2026-12345"]},
            {"APTHunter": "entity", "CaseHunter": "mention"})
        self.assertEqual(
            [(row["producer"], row["match"], row["case_label"])
             for row in collected["evil.example.com"]],
            [("CaseHunter", "mention", "Caso fixture")])
        self.assertEqual(collected["192.0.2.10"][0]["match"], "entity")
        self.assertEqual(collected[HASH][0]["producer"], "ReverseHunter")
        self.assertEqual(collected["cdn.example.net"], [])

    def test_entities_capped(self):
        many = [f"host{i}.example.com" for i in range(MAX_ENTITIES + 5)]
        collected = collect_prior_mentions(many)
        self.assertEqual(len(collected), MAX_ENTITIES)

    def test_absent_index_is_empty_and_not_created(self):
        missing = self.directory / "not-created"
        with patch.dict(os.environ, {"HUNTER_SUITE_DIR": str(missing)}):
            collected = collect_prior_mentions(alert_entities(ALERT))
        self.assertTrue(all(mentions == [] for _e, mentions in collected))
        self.assertFalse(missing.exists())


if __name__ == "__main__":
    unittest.main()
