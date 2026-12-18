"""Explicit detached collector control, with a SQLite lease and cooperative stop.

No process starts on import or status(). PIDs are informational: stop never sends
signals to a PID. A random lease token prevents stale workers writing new state.
"""
from __future__ import annotations

import argparse
import json
import logging
import math
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from hunter_common import utc_now

from .collector import collect, ensure_demo_rule
from .core import Store, default_db_path
from .sources import DEFAULT_SOURCE_IDS, SOURCE_BY_ID
from .user_feeds import feed_source_id, is_user_feed_source


def _known_source(value) -> bool:
    return isinstance(value, str) and (value in SOURCE_BY_ID or is_user_feed_source(value))

LEASE_SECONDS = 30
ROOT = Path(__file__).resolve().parents[1]
INDEPENDENCE_ERROR = "No se pudo iniciar vigilancia independiente del Job de WatchHunter. Iníciala desde Vigilancia del Hub; las políticas del proceso anfitrión pueden impedir la separación."


def _inside_parent_job(name: str) -> bool:
    """Verify actual worker membership before any database ingestion or requests."""
    if re.fullmatch(r"Local\\HunterSuite-[0-9a-f]{16}-[0-9a-f]{32}", name) is None:
        raise ValueError(INDEPENDENCE_ERROR)
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenJobObjectW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    kernel.OpenJobObjectW.restype = wintypes.HANDLE
    kernel.GetCurrentProcess.argtypes = []
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.IsProcessInJob.argtypes = [wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
    kernel.IsProcessInJob.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    job = kernel.OpenJobObjectW(0x0004, False, name)
    if not job:
        if ctypes.get_last_error() == 2:
            return False  # The UI job is already gone, and this process survived it.
        raise ValueError(INDEPENDENCE_ERROR)
    try:
        inside = wintypes.BOOL()
        if not kernel.IsProcessInJob(kernel.GetCurrentProcess(), job, ctypes.byref(inside)):
            raise ValueError(INDEPENDENCE_ERROR)
        return bool(inside.value)
    finally:
        kernel.CloseHandle(job)


def _path() -> Path:
    return default_db_path().parent / "scheduler.sqlite3"


@contextmanager
def _connect(create=False):
    path = _path()
    if create:
        path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(str(path) if create else path.resolve().as_uri() + "?mode=rw", uri=not create, timeout=5)
    db.row_factory = sqlite3.Row
    try:
        if create:
            db.execute("CREATE TABLE IF NOT EXISTS scheduler (id INTEGER PRIMARY KEY CHECK(id=1), token TEXT NOT NULL, payload TEXT NOT NULL, heartbeat REAL NOT NULL, stop_requested INTEGER NOT NULL DEFAULT 0)")
            db.commit()
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def _payload(raw: str) -> dict:
    if not isinstance(raw, str) or len(raw) > 65536:
        raise ValueError("Invalid scheduler state size")
    value = json.loads(raw, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Invalid JSON number")))
    if not isinstance(value, dict) or not isinstance(value.get("state"), str) or value["state"] not in {"starting", "running", "stopped", "failed"}:
        raise ValueError("Invalid scheduler state")
    if type(value.get("interval")) is not int or not 60 <= value["interval"] <= 604800:
        raise ValueError("Invalid persisted interval")
    sources = value.get("sources")
    if not isinstance(sources, list) or len(sources) > 40 or not all(_known_source(s) for s in sources):
        raise ValueError("Invalid persisted sources")
    if type(value.get("pid")) is not int or value["pid"] < 0 or type(value.get("attempts")) is not int or value["attempts"] < 0:
        raise ValueError("Invalid persisted process counters")
    if type(value.get("demo")) is not bool:
        raise ValueError("Invalid persisted demo flag")
    for key in ("last_attempt", "last_run", "started_at", "stopped_at", "error"):
        if value.get(key) is not None and (not isinstance(value[key], str) or len(value[key]) > 500):
            raise ValueError("Invalid persisted text field")
    next_run = value.get("next_run")
    if next_run is not None and (type(next_run) not in (int, float) or not math.isfinite(next_run) or not 0 <= next_run <= 253402300799):
        raise ValueError("Invalid persisted next-run time")
    result = value.get("last_result")
    if result is not None:
        if not isinstance(result, dict) or type(result.get("ok")) is not bool or not isinstance(result.get("results"), list):
            raise ValueError("Invalid persisted result")
        if any(type(result.get(key)) is not int or result[key] < 0 for key in ("events_seen", "events_new", "alerts_new")):
            raise ValueError("Invalid persisted result counters")
        for item in result["results"]:
            if not isinstance(item, dict) or not isinstance(item.get("source"), str) or item["source"] != "demo" and not _known_source(item["source"]) or not isinstance(item.get("status"), str) or item["status"] not in {"ok", "error"} or type(item.get("records")) is not int:
                raise ValueError("Invalid persisted source result")
            if item["status"] == "error" and not isinstance(item.get("error"), str):
                raise ValueError("Invalid persisted source error")
    return value


def _public(row) -> dict:
    if row is None:
        return {"state": "stopped", "active": False, "pid": None, "interval": 1800, "sources": list(DEFAULT_SOURCE_IDS), "demo": False, "attempts": 0, "last_attempt": None, "last_run": None, "next_run": None, "last_result": None, "heartbeat": None}
    value = _payload(row["payload"])
    heartbeat = row["heartbeat"]
    if type(heartbeat) not in (int, float) or not math.isfinite(heartbeat):
        raise ValueError("Invalid persisted heartbeat")
    active = value["state"] in {"starting", "running"} and -5 <= time.time() - heartbeat < LEASE_SECONDS
    value["active"] = active
    value["heartbeat"] = row["heartbeat"]
    if value["state"] in {"starting", "running"} and not active:
        value["state"] = "stale"
        value["next_run"] = None
    elif active and row["stop_requested"]:
        value["state"] = "stopping"
    return value


def status() -> dict:
    """Return bounded persisted state without creating files or starting work."""
    if not _path().exists():
        return _public(None)
    try:
        with _connect() as db:
            row = db.execute("SELECT * FROM scheduler WHERE id=1").fetchone()
        return _public(row)
    except (sqlite3.Error, ValueError, TypeError, KeyError, RecursionError, OverflowError) as error:
        return {"state": "error", "active": False, "pid": None, "error": f"Invalid scheduler state: {error}"[:300]}


def _patch(token: str, **changes) -> bool:
    with _connect() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM scheduler WHERE id=1 AND token=?", (token,)).fetchone()
        if not row:
            return False
        value = _payload(row["payload"])
        value.update(changes)
        db.execute("UPDATE scheduler SET payload=?, heartbeat=? WHERE id=1 AND token=?", (json.dumps(value), time.time(), token))
    return True


def start(interval: int, sources: list[str], demo=False) -> dict:
    """Launch one local detached worker, or return the existing healthy lease."""
    if type(interval) is not int or not 60 <= interval <= 604800:
        raise ValueError("Interval must be 60–604800 seconds")
    if not isinstance(sources, list) or len(sources) > 40 or not all(_known_source(s) for s in sources) or (not demo and not sources):
        raise ValueError("Select one or more known sources")
    sources = list(dict.fromkeys(sources))
    token = secrets.token_hex(32)
    value = {"state": "starting", "pid": 0, "interval": interval, "sources": sources, "demo": bool(demo), "attempts": 0, "started_at": utc_now(), "last_attempt": None, "last_run": None, "next_run": None, "last_result": None, "error": None}
    with _connect(create=True) as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM scheduler WHERE id=1").fetchone()
        if row:
            existing = _public(row)
            if existing["active"]:
                return existing
        db.execute("INSERT OR REPLACE INTO scheduler(id,token,payload,heartbeat,stop_requested) VALUES(1,?,?,?,0)", (token, json.dumps(value), time.time()))
    try:
        log_path = _path().parent / "scheduler.log"
        if log_path.exists() and log_path.stat().st_size > 5 * 1024 * 1024:
            log_path.replace(log_path.with_suffix(".previous.log"))
        managed_job = os.environ.get("HUNTER_SUITE_MANAGED_JOB_NAME") if os.name == "nt" else None
        options = {"creationflags": subprocess.CREATE_NO_WINDOW | subprocess.DETACHED_PROCESS} if os.name == "nt" else {"start_new_session": True}
        if managed_job:
            if re.fullmatch(r"Local\\HunterSuite-[0-9a-f]{16}-[0-9a-f]{32}", managed_job) is None:
                raise ValueError("Invalid managed Job Object marker")
            # DETACHED_PROCESS affects the console only. Explicit breakaway is
            # necessary so stopping the UI's job cannot stop this independent worker.
            options["creationflags"] |= subprocess.CREATE_BREAKAWAY_FROM_JOB
        worker_env = {**os.environ, "WATCHHUNTER_DATA_DIR": str(default_db_path().parent.resolve())}
        worker_env.pop("HUNTER_SUITE_MANAGED_JOB_NAME", None)
        worker_env.pop("WATCHHUNTER_PARENT_JOB_NAME", None)
        if managed_job:
            worker_env["WATCHHUNTER_PARENT_JOB_NAME"] = managed_job
        with log_path.open("ab") as log:
            child = subprocess.Popen([sys.executable, "-m", "watchhunter.scheduler", "worker", "--token", token], cwd=str(ROOT), env=worker_env, stdin=subprocess.DEVNULL, stdout=log, stderr=log, close_fds=True, **options)
        threading.Thread(target=child.wait, daemon=True).start()
        # The worker owns its PID/state; waiting briefly makes startup failures visible.
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            current = status()
            if current.get("pid") == child.pid or not current.get("active"):
                return current
            if child.poll() is not None:
                _patch(token, state="failed", error=f"Worker exited at startup ({child.returncode}); inspect scheduler.log")
                return status()
            time.sleep(.05)
        return status()
    except Exception as error:
        detail = f"{type(error).__name__}: {error}"
        if os.name == "nt" and os.environ.get("HUNTER_SUITE_MANAGED_JOB_NAME"):
            detail = INDEPENDENCE_ERROR + " " + detail
        _patch(token, state="failed", error=detail[:500])
        return status()


def stop() -> dict:
    """Ask only the current token owner to stop; never kill arbitrary processes."""
    current = status()
    if not current.get("active"):
        return current
    with _connect() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM scheduler WHERE id=1").fetchone()
        current = _public(row)
        if not current.get("active"):
            return current
        db.execute("UPDATE scheduler SET stop_requested=1 WHERE id=1 AND token=?", (row["token"],))
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        current = status()
        if not current.get("active"):
            return current
        time.sleep(.1)
    return status()


def _worker(token: str) -> int:
    if len(token) != 64 or any(c not in "0123456789abcdef" for c in token):
        return 2
    stop_event = threading.Event()
    finished_event = threading.Event()

    def heartbeat():
        while not finished_event.wait(.5):
            try:
                with _connect() as db:
                    row = db.execute("SELECT stop_requested FROM scheduler WHERE id=1 AND token=?", (token,)).fetchone()
                    if row is None:
                        stop_event.set()
                        return
                    if row["stop_requested"]:
                        stop_event.set()
                    db.execute("UPDATE scheduler SET heartbeat=? WHERE id=1 AND token=?", (time.time(), token))
            except sqlite3.Error:
                stop_event.set()
                return

    try:
        parent_job = os.environ.get("WATCHHUNTER_PARENT_JOB_NAME") if os.name == "nt" else None
        if parent_job and _inside_parent_job(parent_job):
            raise ValueError(INDEPENDENCE_ERROR)
        with _connect() as db:
            row = db.execute("SELECT * FROM scheduler WHERE id=1 AND token=?", (token,)).fetchone()
        if row is None or row["stop_requested"]:
            if row:
                _patch(token, state="stopped", next_run=None)
            return 0
        config = _payload(row["payload"])
        if not _patch(token, state="running", pid=os.getpid()):
            return 0
        thread = threading.Thread(target=heartbeat, daemon=True)
        thread.start()
        try:
            import truststore
            truststore.inject_into_ssl()
        except ImportError:
            pass
        store = Store()
        if config["demo"]:
            ensure_demo_rule(store)
        attempts = 0
        while not stop_event.is_set():
            attempts += 1
            if not _patch(token, attempts=attempts, last_attempt=utc_now(), next_run=None):
                break
            result = collect(store, config["sources"], config["demo"], cancelled=stop_event.is_set)
            next_run = time.time() + config["interval"]
            if not _patch(token, last_run=utc_now(), last_result=result, next_run=next_run):
                break
            stop_event.wait(config["interval"])
        _patch(token, state="stopped", next_run=None, stopped_at=utc_now())
        return 0
    except Exception as error:
        logging.exception("Scheduler worker failed")
        try:
            _patch(token, state="failed", next_run=None, error=f"{type(error).__name__}: {error}"[:500])
        except (sqlite3.Error, ValueError):
            pass
        return 1
    finally:
        finished_event.set()
        stop_event.set()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Explicit WatchHunter detached scheduler; outputs JSON")
    parser.add_argument("action", choices=("status", "start", "stop", "worker"))
    parser.add_argument("--interval", type=int, default=1800)
    parser.add_argument("--sources", nargs="+", default=list(DEFAULT_SOURCE_IDS), help="Fixed source IDs and/or user_feed:<id>")
    parser.add_argument("--user-feeds", action="store_true", help="Also schedule enabled analyst-defined feeds")
    parser.add_argument("--demo", action="store_true", help="Fictional offline collection")
    parser.add_argument("--token", default="", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.action == "worker":
        return _worker(args.token)
    try:
        sources = list(args.sources)
        if args.action == "start" and args.user_feeds and not args.demo:
            sources += [feed_source_id(feed["id"]) for feed in Store().feeds(enabled_only=True)]
        result = start(args.interval, sources, args.demo) if args.action == "start" else stop() if args.action == "stop" else status()
        print(json.dumps(result, ensure_ascii=False))
        return 1 if result["state"] in {"error", "failed"} else 0
    except (ValueError, sqlite3.Error, OSError) as error:
        print(json.dumps({"state": "error", "active": False, "error": str(error)}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
