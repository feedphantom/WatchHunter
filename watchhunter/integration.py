"""Bounded local publication of saved alerts to the suite search index."""
from __future__ import annotations

from hunter_bridge import index_bundle

from .core import Store, export_alerts


def index_saved_alerts(store: Store, source: str | None = None) -> int:
    """Publish pages without changing the UI query, review state, or observation dates."""
    cursor, total = 0, 0
    while True:
        rows = store.alerts(source=source, limit=100, after_alert_id=cursor)
        if not rows:
            return total
        total += index_bundle(export_alerts(rows))
        cursor = rows[-1]["alert_id"]
