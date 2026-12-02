"""Offline real-process lifecycle and adversarial persisted-state checks."""
import concurrent.futures
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from watchhunter import scheduler
from watchhunter.core import Store


class SchedulerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.env = patch.dict(os.environ, {"WATCHHUNTER_DATA_DIR": self.temp.name, "HUNTER_SUITE_DIR": str(Path(self.temp.name) / "suite")})
        self.env.start()

    def tearDown(self):
        try:
            state = scheduler.stop()
            pid = state.get("pid")
            if pid and os.name == "nt":
                # Wait for our own cooperatively stopped test child; never signal a PID.
                import ctypes
                kernel = ctypes.WinDLL("kernel32", use_last_error=True)
                kernel.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
                kernel.OpenProcess.restype = ctypes.c_void_p
                kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
                kernel.CloseHandle.argtypes = [ctypes.c_void_p]
                handle = kernel.OpenProcess(0x00100000, False, pid)
                if handle:
                    try:
                        self.assertEqual(kernel.WaitForSingleObject(handle, 5000), 0, "Demo worker did not exit")
                    finally:
                        kernel.CloseHandle(handle)
        finally:
            self.env.stop()
            self.temp.cleanup()

    def test_status_is_passive_and_invalid_configuration_is_rejected(self):
        self.assertEqual(scheduler.status()["state"], "stopped")
        self.assertFalse(scheduler._path().exists())
        for value in (0, 59, True, 604801, "60"):
            with self.subTest(interval=value), self.assertRaises(ValueError):
                scheduler.start(value, ["cert_eu"])
        for sources in ([], ["unknown"], "cert_eu"):
            with self.subTest(sources=sources), self.assertRaises(ValueError):
                scheduler.start(60, sources)

    def test_demo_worker_survives_start_command_and_stops_without_network(self):
        command = [sys.executable, "-m", "watchhunter.scheduler"]
        started = subprocess.run([*command, "start", "--demo", "--interval", "60"], cwd=scheduler.ROOT, capture_output=True, text=True, timeout=15, check=True)
        state = json.loads(started.stdout)
        self.assertTrue(state["active"])
        self.assertGreater(state["pid"], 0)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not scheduler.status().get("last_result"):
            time.sleep(.1)
        state = scheduler.status()
        self.assertTrue(state["last_result"]["ok"])
        self.assertEqual(state["attempts"], 1)
        self.assertGreater(state["next_run"], time.time())
        self.assertEqual(Store().stats()["alerts"], 2)
        again = scheduler.start(120, ["cert_eu"], demo=True)
        self.assertEqual(again["pid"], state["pid"])
        self.assertEqual(again["interval"], 60)
        stopped = json.loads(subprocess.run([*command, "stop"], cwd=scheduler.ROOT, capture_output=True, text=True, timeout=15, check=True).stdout)
        self.assertEqual(stopped["state"], "stopped")
        self.assertFalse(stopped["active"])
        self.assertIsNone(stopped["next_run"])
        self.assertEqual(scheduler.stop()["state"], "stopped")

    def test_concurrent_start_has_one_lease_and_pid(self):
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            states = list(pool.map(lambda _: scheduler.start(60, [], demo=True), range(2)))
        deadline = time.monotonic() + 5
        while scheduler.status().get("pid") == 0 and time.monotonic() < deadline:
            time.sleep(.1)
        state = scheduler.status()
        self.assertTrue(state["active"])
        pids = {s["pid"] for s in states if s.get("pid")}
        self.assertEqual(pids, {state["pid"]})
        self.assertEqual(len(list(Path(self.temp.name).glob("scheduler.sqlite3"))), 1)

    def test_malformed_state_is_visible_and_old_lease_cannot_write(self):
        with scheduler._connect(create=True) as db:
            db.execute("INSERT INTO scheduler VALUES(1,?,?,?,0)", ("a" * 64, '{"state":"running"}', time.time()))
        self.assertEqual(scheduler.status()["state"], "error")
        self.assertFalse(scheduler._patch("b" * 64, state="stopped"))
        self.assertEqual(scheduler._worker("not-a-token"), 2)

    def test_cli_invalid_interval_is_json_error(self):
        result = subprocess.run([sys.executable, "-m", "watchhunter.scheduler", "start", "--interval", "1"], cwd=scheduler.ROOT, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["state"], "error")

    def test_stale_pid_is_informational_and_old_token_cannot_write(self):
        saved = {"state": "running", "pid": os.getpid(), "interval": 60, "sources": [], "demo": True, "attempts": 0, "last_result": None, "next_run": None}
        with scheduler._connect(create=True) as db:
            db.execute("INSERT INTO scheduler VALUES(1,?,?,?,0)", ("a" * 64, json.dumps(saved), time.time() - 120))
        self.assertEqual(scheduler.status()["state"], "stale")
        self.assertEqual(scheduler.stop()["state"], "stale")
        state = scheduler.start(60, [], demo=True)
        self.assertTrue(state["active"])
        self.assertNotEqual(state["pid"], os.getpid())
        self.assertFalse(scheduler._patch("a" * 64, state="stopped"))

    def test_invalid_persisted_next_run_is_reported_without_evaluation(self):
        saved = {"state": "running", "pid": 1, "interval": 60, "sources": [], "demo": True, "attempts": 0, "last_result": None, "next_run": "__import__('os').system('never')"}
        with scheduler._connect(create=True) as db:
            db.execute("INSERT INTO scheduler VALUES(1,?,?,?,0)", ("a" * 64, json.dumps(saved), time.time()))
        self.assertEqual(scheduler.status()["state"], "error")
        self.assertFalse(scheduler.stop()["active"])


if __name__ == "__main__":
    unittest.main()
