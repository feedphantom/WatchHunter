"""Offline UI smoke test through Streamlit's supported test harness."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from hunter_bridge import pending_deliveries, upsert_cases
from watchhunter.collector import collect, ensure_demo_rule
from watchhunter.core import Store


class UISmokeTests(unittest.TestCase):
    def test_filtered_handoff_sends_only_visible_alerts(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {"WATCHHUNTER_DATA_DIR": temp, "HUNTER_SUITE_DIR": str(Path(temp) / "suite")}), patch("watchhunter.sources.requests.get", side_effect=AssertionError("Unexpected network request")):
            store = Store()
            ensure_demo_rule(store)
            collect(store, demo=True)
            before = store.alerts(demo=True)
            upsert_cases([{"id": "case-test", "title": "Test investigation", "status": "open"}])
            app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=15).run()
            app.sidebar.radio[0].set_value("news").run()
            next(widget for widget in app.selectbox if widget.label == "Datos").set_value("demo").run()
            next(widget for widget in app.text_input if widget.label == "Filtrar título o resumen").set_value("Gateway").run()
            next(widget for widget in app.button if widget.label == "Enviar a CaseHunter").click().run()
            self.assertFalse(app.exception, str(app.exception))
            queued = pending_deliveries()
            self.assertEqual(len(queued), 1)
            self.assertEqual(queued[0]["case_id"], "case-test")
            self.assertEqual(len(queued[0]["bundle"]["findings"]), 1)
            self.assertIn("Gateway", queued[0]["bundle"]["findings"][0]["title"])
            self.assertTrue(queued[0]["bundle"]["findings"][0]["evidence"]["demo"])
            self.assertEqual(store.alerts(demo=True), before)

    def test_scheduler_buttons_call_explicit_controls(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {"WATCHHUNTER_DATA_DIR": temp, "HUNTER_SUITE_DIR": str(Path(temp) / "suite")}), patch("watchhunter.scheduler.start", return_value={"state": "running"}) as start, patch("watchhunter.scheduler.stop", return_value={"state": "stopped"}) as stop:
            app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=15).run()
            start.assert_not_called()
            stop.assert_not_called()
            next(widget for widget in app.number_input if widget.label == "Intervalo (segundos)").set_value(120).run()
            next(widget for widget in app.checkbox if widget.label == "Programar solo demo ficticia sin red").check().run()
            next(widget for widget in app.button if widget.label == "Iniciar vigilancia").click().run()
            self.assertFalse(app.exception, str(app.exception))
            self.assertEqual(start.call_args.args[0], 120)
            self.assertTrue(start.call_args.args[2])
            with patch("watchhunter.scheduler.status", return_value={"state": "running", "active": True, "pid": 1234, "interval": 120, "sources": [], "demo": True, "attempts": 1}):
                app.run()
                next(widget for widget in app.button if widget.label == "Detener vigilancia").click().run()
            self.assertFalse(app.exception, str(app.exception))
            stop.assert_called_once()

    def test_initial_render_navigation_and_demo_never_fetch_network(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {"WATCHHUNTER_DATA_DIR": temp, "HUNTER_SUITE_DIR": str(Path(temp) / "suite")}), patch("watchhunter.sources.requests.get", side_effect=AssertionError("Unexpected network request")) as network:
            app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=15).run()
            self.assertFalse(app.exception, str(app.exception))
            self.assertEqual(Store(Path(temp) / "watchhunter.db").stats()["events"], 0)
            demo_button = next(button for button in app.button if button.label == "Cargar demo sin red")
            demo_button.click().run()
            self.assertFalse(app.exception, str(app.exception))
            self.assertEqual(Store(Path(temp) / "watchhunter.db").stats()["alerts"], 2)
            for page in ("targets", "news", "runs", "sources"):
                app.sidebar.radio[0].set_value(page).run()
                self.assertFalse(app.exception, f"{page}: {app.exception}")
            app.sidebar.radio[0].set_value("news").run()
            next(widget for widget in app.selectbox if widget.label == "Datos").set_value("demo").run()
            self.assertFalse(app.exception, str(app.exception))
            self.assertTrue(any(widget.label == "Abrir detalle" for widget in app.selectbox))
            next(widget for widget in app.selectbox if widget.label == "Estado de revisión").set_value("reviewed").run()
            next(widget for widget in app.button if widget.label == "Guardar revisión").click().run()
            self.assertFalse(app.exception, str(app.exception))
            self.assertEqual(len(Store(Path(temp) / "watchhunter.db").alerts(status="reviewed")), 1)
            app.sidebar.selectbox[0].set_value("en").run()
            self.assertFalse(app.exception, str(app.exception))
            network.assert_not_called()


if __name__ == "__main__":
    unittest.main()
