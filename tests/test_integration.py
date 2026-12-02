"""Saved alerts reach suite search without changing review or query state."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from hunter_bridge import index_bundle, search_index
from watchhunter.collector import collect, ensure_demo_rule
from watchhunter.core import Store, export_alerts
from watchhunter.integration import index_saved_alerts


class SuiteIndexTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.env = patch.dict(os.environ, {"HUNTER_SUITE_DIR": str(Path(self.temp.name) / "suite")})
        self.env.start()
        self.store = Store(Path(self.temp.name) / "watch.db")
        ensure_demo_rule(self.store)

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()

    def test_collection_indexes_alerts_and_preserves_review_on_repeat(self):
        collect(self.store, demo=True)
        rows = self.store.alerts(demo=True)
        self.store.set_status(rows[0]["alert_id"], "reviewed")
        before = self.store.alerts(status="reviewed", demo=True)
        index_saved_alerts(self.store)
        self.assertEqual(self.store.alerts(status="reviewed", demo=True), before)
        indexed = search_index("Acme", producers=["WatchHunter"])
        self.assertEqual(len(indexed), 2)
        self.assertTrue(all(row["finding"]["evidence"]["demo"] for row in indexed))
        self.assertIn("reviewed", [row["finding"]["evidence"]["status"] for row in indexed])
        collect(self.store, demo=True)
        self.assertEqual(len(search_index("Acme", producers=["WatchHunter"])), 2)
        self.assertEqual(len(self.store.alerts(status="reviewed")), 1)

    def test_shared_index_failure_keeps_successful_ingestion(self):
        with patch("watchhunter.integration.index_bundle", side_effect=OSError("read-only shared folder")):
            result = collect(self.store, demo=True)
        self.assertTrue(result["ok"])
        self.assertIn("read-only", result["results"][0]["index_error"])
        self.assertEqual(self.store.stats()["alerts"], 2)
        self.assertEqual(self.store.runs()[0]["status"], "success")

    def test_index_pagination_covers_more_than_one_page_without_duplicates(self):
        self.store.ingest([{"source": "cert_pl", "title": "Acme advisory " + str(i), "summary": "", "source_url": "https://cert.pl/", "external_id": str(i), "kind": "advisory", "severity": "info", "evidence": {}} for i in range(211)])
        self.assertEqual(index_saved_alerts(self.store, "cert_pl"), 211)
        self.assertEqual(index_saved_alerts(self.store, "cert_pl"), 211)
        self.assertEqual(len(search_index("Acme", producers=["WatchHunter"], limit=1000)), 211)

    def test_deleting_rule_removes_only_its_unscoped_alert_index(self):
        collect(self.store, demo=True)
        initial_rule = self.store.rules()[0]["id"]
        original_alerts = self.store.alerts(rule_id=initial_rule)
        index_bundle(export_alerts(original_alerts), case_id="case-preserved", case_label="Existing evidence")
        self.store.add_rule("Another target", ["Acme"])
        self.store.rematch()
        index_saved_alerts(self.store)
        result = self.store.delete_rule(initial_rule)
        self.assertEqual(result["index_removed"], 2)
        self.assertEqual(self.store.stats()["events"], 3)
        self.assertEqual(self.store.stats()["alerts"], 2)
        indexed = search_index("Acme", producers=["WatchHunter"])
        self.assertEqual(len(indexed), 4)
        self.assertEqual(sum(row["case_id"] == "case-preserved" for row in indexed), 2)


if __name__ == "__main__":
    unittest.main()
