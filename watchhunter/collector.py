"""Explicit polling, per-source failures, and deterministic offline demo."""

from __future__ import annotations

import argparse
import json
import logging
import time
from pathlib import Path

from hunter_common import utc_now
from .core import Store
from .sources import SOURCE_BY_ID, fetch_source, parse_rss
from .user_feeds import feed_source_id, fetch_user_feed, is_user_feed_source
from .integration import index_saved_alerts

LOG = logging.getLogger("watchhunter")


def demo_events() -> list[dict]:
    fixture = Path(__file__).resolve().parents[1] / "examples" / "demo-feed.xml"
    events = parse_rss(fixture.read_bytes(), "demo")
    for event in events:
        event["kind"] = "demo"
        event["evidence"]["demo"] = True
        event["evidence"]["fixture"] = "examples/demo-feed.xml (fictional offline data)"
    return events


def ensure_demo_rule(store: Store):
    if not any(rule["name"] == "DEMO · Acme" for rule in store.rules()):
        store.add_rule("DEMO · Acme", ["Acme", "example.com"])


def collect(store: Store, source_ids: list[str] | None = None, demo=False, fetcher=fetch_source, cancelled=None, feed_fetcher=fetch_user_feed) -> dict:
    ids = list(SOURCE_BY_ID) if source_ids is None else list(dict.fromkeys(source_ids))
    if not demo and (not ids or any(item not in SOURCE_BY_ID and not is_user_feed_source(item) for item in ids)):
        raise ValueError("Select one or more known sources")
    run_id = store.start_run("demo" if demo else "live")
    results, seen, new, alerts = [], 0, 0, 0
    for source_id in (["demo"] if demo else ids):
        if cancelled is not None and cancelled():
            results.append({"source": source_id, "status": "error", "records": 0, "error": "Cancelled before fetching source", "at": utc_now(), "seconds": 0})
            break
        started = time.monotonic()
        try:
            if demo:
                events = demo_events()
            elif is_user_feed_source(source_id):
                feed = store.feed(int(source_id.split(":", 1)[1]))
                if feed is None or not feed["enabled"]:
                    raise ValueError("Custom feed no longer exists or is disabled")
                events = feed_fetcher(feed)
            else:
                events = fetcher(SOURCE_BY_ID[source_id])
            events_new, alerts_new = store.ingest(events, is_demo=demo)
            seen += len(events)
            new += events_new
            alerts += alerts_new
            results.append({"source": source_id, "status": "ok", "records": len(events),
                            "new_events": events_new, "new_alerts": alerts_new, "at": utc_now(),
                            "seconds": round(time.monotonic() - started, 2),
                            "note": "Empty source snapshot" if not events else ""})
            try:
                results[-1]["indexed_alerts"] = index_saved_alerts(store, source_id)
            except Exception as error:
                # The suite index is secondary; keep successful primary-source ingestion.
                LOG.warning("Search index unavailable for %s: %s", source_id, error)
                results[-1]["index_error"] = f"{type(error).__name__}: {error}"[:500]
        except Exception as error:
            # Failure in one adapter cannot erase successful source results.
            LOG.warning("Source %s failed: %s", source_id, error)
            results.append({"source": source_id, "status": "error", "records": 0,
                            "error": f"{type(error).__name__}: {str(error)[:800]}", "at": utc_now(),
                            "seconds": round(time.monotonic() - started, 2)})
    store.finish_run(run_id, results, seen, new, alerts)
    return {"run_id": run_id, "events_seen": seen, "events_new": new, "alerts_new": alerts, "results": results,
            "ok": bool(results) and all(result["status"] == "ok" for result in results)}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="WatchHunter public-feed collector. No network in --demo mode.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true", help="Collect one snapshot (default)")
    mode.add_argument("--loop", action="store_true", help="Poll while this process remains alive")
    parser.add_argument("--interval", type=int, default=1800, help="Seconds after each poll; minimum 60")
    parser.add_argument("--db", type=Path, help="SQLite database path")
    parser.add_argument("--demo", action="store_true", help="Load fictional fixture and demo rule offline")
    parser.add_argument("--sources", nargs="+", choices=list(SOURCE_BY_ID), help="Subset of fixed sources")
    parser.add_argument("--user-feeds", action="store_true", help="Also poll enabled analyst-defined RSS/Atom feeds")
    args = parser.parse_args(argv)
    if args.interval < 60:
        parser.error("--interval must be at least 60 seconds")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        import truststore
        truststore.inject_into_ssl()
    except ImportError:
        pass  # requests still verifies TLS with its default CA store.
    store = Store(args.db)
    if args.demo:
        ensure_demo_rule(store)
    sources = list(args.sources) if args.sources else list(SOURCE_BY_ID)
    if args.user_feeds and not args.demo:
        sources += [feed_source_id(feed["id"]) for feed in store.feeds(enabled_only=True)]
    try:
        while True:
            result = collect(store, sources, args.demo)
            print(json.dumps(result, ensure_ascii=False), flush=True)
            if not args.loop:
                return 0 if result["ok"] else 1
            time.sleep(args.interval)
    except KeyboardInterrupt:
        LOG.info("Collector stopped")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
