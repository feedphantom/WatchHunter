"""Local notifications: opt-in, thresholds, deduplication, clean degradation.

All data is synthetic and every delivery is mocked; no test shows a real
desktop notification or touches the network.
"""
import json
import os
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from watchhunter.collector import collect
from watchhunter.collector import main as collector_main
from watchhunter.core import Store
from watchhunter.notifications import (
    NotificationSettings,
    deliver_local,
    load_settings,
    notification_support,
    notify_new_alerts,
    qualifies,
    save_settings,
    send_test_notification,
)
from watchhunter.scheduler import _payload

NOW = datetime.now(UTC).isoformat()


def event(source="cert_eu", title="Acme Gateway critical advisory", external_id="1", **overrides):
    return {"source": source, "title": title, "summary": "Acme Gateway issue",
            "source_url": f"https://example.test/{external_id}", "external_id": external_id,
            "event_at": NOW} | overrides


class Recorder:
    def __init__(self, ok=True, reason="delivered"):
        self.calls = []
        self.ok, self.reason = ok, reason

    def __call__(self, title, body):
        self.calls.append((title, body))
        return self.ok, self.reason


class NotificationSettingsTests(unittest.TestCase):
    def test_defaults_disabled_and_persistence(self):
        with tempfile.TemporaryDirectory() as temp:
            store = Store(Path(temp) / "w.db")
            self.assertEqual(load_settings(store), NotificationSettings())
            self.assertFalse(load_settings(store).enabled)
            save_settings(store, NotificationSettings(True, 85, "medium", "en"))
            # A fresh Store (e.g. the separate collector process) sees them.
            self.assertEqual(load_settings(Store(Path(temp) / "w.db")),
                             NotificationSettings(True, 85, "medium", "en"))

    def test_validation(self):
        for kwargs in ({"min_score": -1}, {"min_score": 101}, {"min_score": True},
                       {"min_priority": "urgent"}, {"language": "ca"}, {"enabled": "yes"}):
            with self.assertRaises(ValueError, msg=str(kwargs)):
                NotificationSettings(**kwargs)

    def test_qualifies_thresholds_and_demo(self):
        alert = {"rule_priority": "high", "score": {"total": 70}, "is_demo": 0}
        self.assertTrue(qualifies(alert, NotificationSettings(True, 70, "high")))
        self.assertFalse(qualifies(alert, NotificationSettings(True, 71, "high")))
        self.assertFalse(qualifies(alert | {"rule_priority": "medium"},
                                   NotificationSettings(True, 0, "high")))
        self.assertTrue(qualifies(alert | {"rule_priority": "medium"},
                                  NotificationSettings(True, 0, "medium")))
        self.assertFalse(qualifies(alert, NotificationSettings(False, 0, "low")))
        self.assertFalse(qualifies(alert | {"is_demo": 1}, NotificationSettings(True, 0, "low")))


class NotifyNewAlertsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.temp.name) / "w.db")
        self.store.add_rule("Acme", ["Acme"], "high")
        save_settings(self.store, NotificationSettings(True, 70, "high", "en"))

    def tearDown(self):
        self.temp.cleanup()

    def ingest(self, events, demo=False):
        before = self.store.max_alert_id()
        self.store.ingest(events, is_demo=demo)
        return self.store.alerts(after_alert_id=before)

    def test_disabled_by_default_sends_nothing(self):
        save_settings(self.store, NotificationSettings())
        recorder = Recorder()
        summary = notify_new_alerts(self.store, self.ingest([event()]), sender=recorder)
        self.assertEqual(recorder.calls, [])
        self.assertFalse(summary["enabled"])

    def test_high_priority_high_score_notifies_once(self):
        recorder = Recorder()
        fresh = self.ingest([event()])
        summary = notify_new_alerts(self.store, fresh, sender=recorder)
        self.assertEqual(summary["sent"], 1)
        self.assertIn("high-priority", recorder.calls[0][0])
        self.assertIn("Acme", recorder.calls[0][1])
        # Same story again (e.g. a later poll re-creating the candidate set)
        # is deduplicated, not re-notified.
        again = notify_new_alerts(self.store, fresh, sender=recorder)
        self.assertEqual((again["sent"], again["duplicates"]), (0, 1))
        self.assertEqual(len(recorder.calls), 1)

    def test_cross_source_story_is_one_notification(self):
        recorder = Recorder()
        fresh = self.ingest([event(), event(source="incibe", external_id="2")])
        self.assertEqual(len(fresh), 2)
        summary = notify_new_alerts(self.store, fresh, sender=recorder)
        self.assertEqual(summary["sent"], 1)
        self.assertIn("2 sources", recorder.calls[0][1])

    def test_corroboration_from_previous_poll_counts(self):
        # First poll: one source, score below a strict threshold.
        save_settings(self.store, NotificationSettings(True, 90, "high", "en"))
        recorder = Recorder()
        first = notify_new_alerts(self.store, self.ingest([event()]), sender=recorder)
        self.assertEqual(first["sent"], 0)
        # Second source corroborates the same story and pushes it over.
        second = notify_new_alerts(
            self.store, self.ingest([event(source="incibe", external_id="2"),
                                     event(source="cisa_advisories", external_id="3"),
                                     event(source="cert_fr", external_id="4")]),
            sender=recorder)
        self.assertEqual(second["sent"], 1)

    def test_below_threshold_and_demo_are_skipped(self):
        recorder = Recorder()
        save_settings(self.store, NotificationSettings(True, 100, "high", "en"))
        summary = notify_new_alerts(self.store, self.ingest([event()]), sender=recorder)
        self.assertEqual((summary["eligible"], summary["sent"]), (0, 0))
        save_settings(self.store, NotificationSettings(True, 0, "low", "en"))
        demo = notify_new_alerts(self.store, self.ingest(
            [event(title="Acme demo advisory", external_id="demo")], demo=True), sender=recorder)
        self.assertEqual(demo["skipped_demo"], 1)
        self.assertEqual(recorder.calls, [])

    def test_delivery_failure_releases_claim_for_retry(self):
        fresh = self.ingest([event()])
        failing = Recorder(ok=False, reason="notify-send not found")
        summary = notify_new_alerts(self.store, fresh, sender=failing)
        self.assertEqual((summary["sent"], summary["failed"]), (0, 1))
        self.assertIn("notify-send", summary["errors"][0])
        recorder = Recorder()
        retry = notify_new_alerts(self.store, fresh, sender=recorder)
        self.assertEqual(retry["sent"], 1)

    def test_sender_exception_is_contained(self):
        def boom(title, body):
            raise RuntimeError("desktop gone")
        summary = notify_new_alerts(self.store, self.ingest([event()]), sender=boom)
        self.assertEqual(summary["failed"], 1)
        self.assertIn("desktop gone", summary["errors"][0])

    def test_overflow_folds_into_one_summary(self):
        recorder = Recorder()
        fresh = self.ingest([event(title=f"Acme advisory {index}", external_id=str(index))
                             for index in range(8)])
        summary = notify_new_alerts(self.store, fresh, sender=recorder, max_notifications=5)
        self.assertEqual(summary["eligible"], 8)
        self.assertEqual(summary["sent"], 5)
        self.assertEqual(summary["summarized"], 4)
        self.assertIn("more", recorder.calls[-1][0])


class DeliverLocalTests(unittest.TestCase):
    def runner(self, returncode=0, stderr=""):
        calls = []

        def run(command, **kwargs):
            calls.append((command, kwargs))
            return subprocess.CompletedProcess(command, returncode, "", stderr)
        return run, calls

    def test_linux_uses_argv_not_shell(self):
        run, calls = self.runner()
        ok, _ = deliver_local("Title; rm -rf ~", "Body $(whoami)", system="linux",
                              runner=run, which=lambda name: "/usr/bin/notify-send")
        self.assertTrue(ok)
        command = calls[0][0]
        self.assertEqual(command[-2:], ["Title; rm -rf ~", "Body $(whoami)"])
        self.assertNotIn("shell", calls[0][1])

    def test_macos_passes_text_as_argv(self):
        run, calls = self.runner()
        ok, _ = deliver_local('T" & do shell script "x', "Body", system="darwin",
                              runner=run, which=lambda name: "/usr/bin/osascript")
        self.assertTrue(ok)
        command = calls[0][0]
        self.assertNotIn("do shell script \"x", command[2])  # static script only
        self.assertEqual(command[-2], 'T" & do shell script "x')

    def test_windows_passes_text_via_environment(self):
        run, calls = self.runner()
        ok, _ = deliver_local("Title", "Body", system="windows", runner=run,
                              which=lambda name: "powershell.exe" if name == "powershell.exe" else None)
        self.assertTrue(ok)
        command, kwargs = calls[0]
        self.assertNotIn("Title", " ".join(command))
        self.assertEqual(kwargs["env"]["WATCHHUNTER_NOTIFY_TITLE"], "Title")

    def test_unsupported_and_missing_helper_degrade_cleanly(self):
        self.assertEqual(deliver_local("t", "b", system="plan9")[0], False)
        ok, reason = deliver_local("t", "b", system="linux", which=lambda name: None)
        self.assertFalse(ok)
        self.assertIn("notify-send", reason)
        self.assertFalse(notification_support("plan9")[0])
        self.assertFalse(notification_support("linux", which=lambda name: None)[0])

    def test_helper_failure_and_timeout(self):
        run, _ = self.runner(returncode=1, stderr="no display")
        ok, reason = deliver_local("t", "b", system="linux", runner=run,
                                   which=lambda name: "/usr/bin/notify-send")
        self.assertEqual((ok, reason), (False, "no display"))

        def timeout(command, **kwargs):
            raise subprocess.TimeoutExpired(command, 10)
        ok, reason = deliver_local("t", "b", system="linux", runner=timeout,
                                   which=lambda name: "/usr/bin/notify-send")
        self.assertFalse(ok)
        self.assertIn("TimeoutExpired", reason)

    def test_control_characters_are_stripped(self):
        run, calls = self.runner()
        deliver_local("A\nB\x07", "C\r\nD", system="linux", runner=run,
                      which=lambda name: "/usr/bin/notify-send")
        self.assertEqual(calls[0][0][-2:], ["A B", "C D"])

    def test_test_notification_works_while_disabled(self):
        recorder = Recorder()
        ok, _ = send_test_notification("en", sender=recorder)
        self.assertTrue(ok)
        self.assertIn("test notification", recorder.calls[0][0])


class CollectorIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.temp.name) / "w.db")
        self.store.add_rule("Acme", ["Acme"], "high")

    def tearDown(self):
        self.temp.cleanup()

    def test_collect_notifies_new_alerts_and_deduplicates_next_poll(self):
        save_settings(self.store, NotificationSettings(True, 70, "high", "en"))
        recorder = Recorder()
        result = collect(self.store, ["cert_eu"], fetcher=lambda source: [event()],
                         notification_sender=recorder)
        self.assertTrue(result["ok"])
        self.assertEqual(result["notifications"]["sent"], 1)
        # The scheduled worker persists this result; its validator must accept it.
        payload = {"state": "running", "interval": 1800, "sources": ["cert_eu"], "demo": False,
                   "attempts": 1, "pid": 0, "last_result": result}
        self.assertEqual(_payload(json.dumps(payload))["last_result"]["notifications"]["sent"], 1)
        again = collect(self.store, ["cert_eu"], fetcher=lambda source: [event()],
                        notification_sender=recorder)
        self.assertEqual(again["alerts_new"], 0)
        self.assertEqual(again["notifications"]["sent"], 0)
        self.assertEqual(len(recorder.calls), 1)

    def test_collect_default_off_and_failure_never_breaks_collection(self):
        recorder = Recorder()
        result = collect(self.store, ["cert_eu"], fetcher=lambda source: [event()],
                         notification_sender=recorder)
        self.assertEqual(recorder.calls, [])
        self.assertFalse(result["notifications"]["enabled"])
        save_settings(self.store, NotificationSettings(True, 70, "high", "en"))
        failed = collect(self.store, ["incibe"],
                         fetcher=lambda source: [event(source="incibe", title="Acme second advisory",
                                                        external_id="9")],
                         notification_sender=Recorder(ok=False, reason="unsupported platform: plan9"))
        self.assertTrue(failed["ok"])
        self.assertEqual(failed["alerts_new"], 1)
        self.assertEqual(failed["notifications"]["failed"], 1)

    def test_cli_flags_persist_and_test(self):
        db = str(Path(self.temp.name) / "cli.db")
        with patch("watchhunter.collector.send_test_notification", return_value=(True, "delivered")) as send:
            self.assertEqual(collector_main(["--db", db, "--notifications", "on",
                                             "--notify-min-score", "80", "--notify-min-priority", "medium",
                                             "--notify-language", "en", "--notify-test"]), 0)
            send.assert_called_once_with("en")
        self.assertEqual(load_settings(Store(db)), NotificationSettings(True, 80, "medium", "en"))
        with self.assertRaises(SystemExit):
            collector_main(["--db", db, "--notify-min-score", "101", "--notify-test"])


class NotificationUITests(unittest.TestCase):
    def test_save_preferences_and_test_button_es_en(self):
        from streamlit.testing.v1 import AppTest
        with tempfile.TemporaryDirectory() as temp, \
                patch.dict(os.environ, {"WATCHHUNTER_DATA_DIR": temp,
                                        "HUNTER_SUITE_DIR": str(Path(temp) / "suite")}), \
                patch("watchhunter.notifications.deliver_local", return_value=(True, "delivered")) as deliver:
            app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"),
                                    default_timeout=15).run()
            self.assertFalse(app.exception, str(app.exception))
            next(w for w in app.checkbox if w.label == "Activar notificaciones locales").check().run()
            next(w for w in app.number_input if w.label == "Puntuación mínima (0–100)").set_value(85).run()
            next(w for w in app.button if w.label == "Guardar notificaciones").click().run()
            self.assertFalse(app.exception, str(app.exception))
            saved = load_settings(Store(Path(temp) / "watchhunter.db"))
            self.assertEqual(saved, NotificationSettings(True, 85, "high", "es"))
            next(w for w in app.button if w.label == "Enviar notificación de prueba").click().run()
            self.assertFalse(app.exception, str(app.exception))
            deliver.assert_called_once()
            app.sidebar.selectbox[0].set_value("en").run()
            self.assertFalse(app.exception, str(app.exception))
            self.assertTrue(any(w.label == "Enable local notifications" for w in app.checkbox))
            self.assertTrue(any(w.label == "Send test notification" for w in app.button))


if __name__ == "__main__":
    unittest.main()
