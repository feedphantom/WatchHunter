import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from watchhunter.core import Store, export_alerts, group_alerts, score_alert

NOW = datetime(2026, 12, 15, tzinfo=timezone.utc)


def alert(**overrides):
    base = {"alert_id": 1, "rule_id": 1, "rule_name": "Acme", "rule_priority": "medium",
            "source": "cert_eu", "title": "Acme Gateway advisory", "summary": "",
            "source_url": "https://example.test/a", "event_at": "2026-12-15T00:00:00+00:00",
            "last_seen": "2026-12-15T00:00:00+00:00", "matches": [{"term": "Acme", "field": "title", "excerpt": "acme"}]}
    return base | overrides


class ScoringTests(unittest.TestCase):
    def test_score_components_and_cap(self):
        score = score_alert(alert(rule_priority="high"), corroborating_sources=9, now=NOW)
        self.assertEqual(score, {"priority": 40, "field": 25, "recency": 20, "corroboration": 15, "total": 100})

    def test_field_and_recency_points(self):
        old = alert(matches=[{"term": "Acme", "field": "source_url", "excerpt": ""}],
                    event_at="2026-01-01T00:00:00+00:00", rule_priority="low")
        self.assertEqual(score_alert(old, now=NOW)["total"], 10 + 10)
        summary = alert(matches=[{"term": "Acme", "field": "summary", "excerpt": ""}])
        self.assertEqual(score_alert(summary, now=NOW)["field"], 15)

    def test_grouping_across_sources(self):
        rows = [alert(), alert(alert_id=2, source="incibe", title="  acme   gateway ADVISORY "),
                alert(alert_id=3, title="Other Acme news")]
        groups = group_alerts(rows, now=NOW)
        self.assertEqual(len(groups), 2)
        self.assertEqual(groups[0]["sources"], ["cert_eu", "incibe"])
        self.assertEqual(groups[0]["score"]["corroboration"], 5)
        self.assertGreater(groups[0]["score"]["total"], groups[1]["score"]["total"])

    def test_priority_persisted_and_alerts_sorted_by_score(self):
        with tempfile.TemporaryDirectory() as temp:
            store = Store(Path(temp) / "w.db")
            low = store.add_rule("Low", ["Acme"], "low")
            high = store.add_rule("High", ["Acme"], "high")
            store.ingest([{"source": "cert_eu", "title": "Acme advisory", "summary": "",
                           "source_url": "https://example.test/1", "external_id": "1"}])
            rows = store.alerts()
            self.assertEqual([row["rule_id"] for row in rows], [high, low])
            self.assertGreater(rows[0]["score"]["total"], rows[1]["score"]["total"])
            store.set_rule_priority(low, "high")
            self.assertEqual(store.rules()[1]["priority"], "high")
            with self.assertRaises(ValueError):
                store.add_rule("Bad", ["Acme"], "urgent")
            evidence = export_alerts(rows)["findings"][0]["evidence"]
            self.assertEqual(evidence["watch_priority"], "high")
            self.assertIn("relevance_score", evidence)

    def test_migration_defaults_existing_rules_to_medium(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "old.db"
            db = sqlite3.connect(path)
            db.execute("""CREATE TABLE rules (id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL COLLATE NOCASE UNIQUE, terms_json TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL)""")
            db.execute("INSERT INTO rules(name,terms_json,created_at) VALUES('Acme','[\"Acme\"]','2026-01-01')")
            db.commit(); db.close()
            self.assertEqual(Store(path).rules()[0]["priority"], "medium")


if __name__ == "__main__":
    unittest.main()
