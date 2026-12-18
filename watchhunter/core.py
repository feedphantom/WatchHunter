"""Local watch rules, matching and transactional SQLite persistence. No network I/O."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import unicodedata
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from hunter_common import make_bundle, utc_now

from .entities import entity_values, extract_entities, indicators_text
from .user_feeds import MAX_USER_FEEDS, clean_feed_name, validate_feed_url

STATUSES = ("pending", "reviewed", "dismissed")
SEVERITIES = ("info", "low", "medium", "high", "critical")
PRIORITIES = ("low", "medium", "high")
PRIORITY_POINTS = {"high": 40, "medium": 25, "low": 10}
FIELD_POINTS = {"title": 25, "summary": 15, "source_url": 10}


def default_db_path() -> Path:
    root = Path(os.environ.get("WATCHHUNTER_DATA_DIR", Path(__file__).resolve().parents[1] / "data"))
    return root / "watchhunter.db"


def normalize(value: str) -> str:
    return unicodedata.normalize("NFKC", value).casefold()


def clean_terms(terms: list[str] | str) -> list[str]:
    if isinstance(terms, str):
        terms = terms.splitlines()
    result: list[str] = []
    for term in terms:
        term = " ".join(str(term).strip().split())
        if not term:
            continue
        if len(term) < 2 or len(term) > 160:
            raise ValueError("Cada término debe tener entre 2 y 160 caracteres / Each term must contain 2–160 characters.")
        if normalize(term) not in [normalize(item) for item in result]:
            result.append(term)
    if not result or len(result) > 30:
        raise ValueError("Introduce entre 1 y 30 términos / Enter 1–30 terms.")
    return result


def match_terms(event: dict[str, Any], terms: list[str]) -> list[dict[str, str]]:
    """Literal, case-insensitive matches; domain aliases allow genuine subdomains."""
    fields = {name: normalize(str(event.get(name, ""))) for name in ("title", "summary", "source_url")}
    matches = []
    for alias in terms:
        needle = normalize(alias)
        if re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,63}", needle):
            pattern = r"(?<![\w.-])(?:[\w-]+\.)*" + re.escape(needle) + r"(?![\w-]|\.[\w-])"
        else:
            pattern = r"(?<!\w)" + re.escape(needle) + r"(?!\w)"
        for field, value in fields.items():
            found = re.search(pattern, value)
            if found:
                start, end = max(0, found.start() - 70), min(len(value), found.end() + 100)
                matches.append({"term": alias, "field": field, "excerpt": value[start:end]})
    return matches


def event_key(event: dict[str, Any]) -> str:
    stable = event.get("external_id") or event.get("source_url")
    if not stable:
        stable = "|".join(str(event.get(key, "")) for key in ("title", "event_at"))
    return hashlib.sha256((str(event["source"]) + "\0" + str(stable)).encode("utf-8")).hexdigest()


def _parse_time(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def score_alert(alert: dict[str, Any], corroborating_sources: int = 1, now: datetime | None = None) -> dict[str, int]:
    """Transparent 0-100 relevance score; a ranking aid, not a severity verdict."""
    priority = PRIORITY_POINTS.get(str(alert.get("rule_priority") or "medium"), PRIORITY_POINTS["medium"])
    field = max((FIELD_POINTS.get(match.get("field", ""), 0) for match in alert.get("matches", [])), default=0)
    moment = _parse_time(alert.get("event_at")) or _parse_time(alert.get("last_seen"))
    recency = 0
    if moment is not None:
        age_days = ((now or datetime.now(UTC)) - moment).total_seconds() / 86400
        recency = 20 if age_days <= 1 else 15 if age_days <= 7 else 10 if age_days <= 30 else 5 if age_days <= 90 else 0
    corroboration = min(15, max(0, int(corroborating_sources) - 1) * 5)
    parts = {"priority": priority, "field": field, "recency": recency, "corroboration": corroboration}
    return parts | {"total": min(100, sum(parts.values()))}


def _group_key(alert: dict[str, Any]) -> tuple[Any, str]:
    title = " ".join(normalize(str(alert.get("title", ""))).split())
    return alert.get("rule_id"), title


def group_alerts(alerts: list[dict], now: datetime | None = None) -> list[dict]:
    """Group the same story for one target across sources; score uses corroboration."""
    groups: dict[tuple[Any, str], list[dict]] = {}
    for alert in alerts:
        groups.setdefault(_group_key(alert), []).append(alert)
    result = []
    for members in groups.values():
        sources = sorted({member["source"] for member in members})
        for member in members:
            member["score"] = score_alert(member, len(sources), now)
            member["corroborating_sources"] = sources
        representative = max(members, key=lambda m: (m["score"]["total"], str(m.get("last_seen", ""))))
        result.append({"alert": representative, "alerts": members, "sources": sources,
                       "score": representative["score"], "rule_name": representative["rule_name"],
                       "rule_priority": representative.get("rule_priority", "medium"),
                       "title": representative["title"]})
    return sorted(result, key=lambda g: (g["score"]["total"], str(g["alert"].get("last_seen", ""))), reverse=True)


class Store:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else default_db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL COLLATE NOCASE UNIQUE,
                    terms_json TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
                    priority TEXT NOT NULL DEFAULT 'medium' CHECK(priority IN ('low','medium','high')),
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY, source TEXT NOT NULL, title TEXT NOT NULL,
                    summary TEXT NOT NULL, source_url TEXT NOT NULL, event_at TEXT,
                    kind TEXT NOT NULL, severity TEXT NOT NULL, evidence_json TEXT NOT NULL,
                    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, is_demo INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id INTEGER NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
                    event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
                    matched_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending'
                    CHECK(status IN ('pending','reviewed','dismissed')),
                    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, UNIQUE(rule_id,event_id)
                );
                CREATE TABLE IF NOT EXISTS runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, started_at TEXT NOT NULL, finished_at TEXT,
                    mode TEXT NOT NULL, status TEXT NOT NULL, results_json TEXT NOT NULL DEFAULT '[]',
                    events_seen INTEGER NOT NULL DEFAULT 0, events_new INTEGER NOT NULL DEFAULT 0,
                    alerts_new INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS user_feeds (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL COLLATE NOCASE UNIQUE,
                    url TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS alerts_status_idx ON alerts(status);
                CREATE INDEX IF NOT EXISTS events_source_idx ON events(source);
                CREATE TABLE IF NOT EXISTS notification_settings (
                    id INTEGER PRIMARY KEY CHECK(id=1),
                    enabled INTEGER NOT NULL DEFAULT 0,
                    min_score INTEGER NOT NULL DEFAULT 70 CHECK(min_score BETWEEN 0 AND 100),
                    min_priority TEXT NOT NULL DEFAULT 'high' CHECK(min_priority IN ('low','medium','high')),
                    language TEXT NOT NULL DEFAULT 'es' CHECK(language IN ('es','en'))
                );
                CREATE TABLE IF NOT EXISTS notification_log (
                    dedup_key TEXT PRIMARY KEY,
                    alert_id INTEGER NOT NULL,
                    rule_id INTEGER NOT NULL,
                    score INTEGER NOT NULL,
                    notified_at TEXT NOT NULL
                );
            """)
            columns = {row[1] for row in db.execute("PRAGMA table_info(rules)")}
            if "priority" not in columns:  # databases created before watchlist priorities
                db.execute("ALTER TABLE rules ADD COLUMN priority TEXT NOT NULL DEFAULT 'medium' "
                           "CHECK(priority IN ('low','medium','high'))")

    @contextmanager
    def connect(self):
        db = sqlite3.connect(str(self.path), timeout=15)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def add_rule(self, name: str, terms: list[str] | str, priority: str = "medium") -> int:
        name = name.strip()
        if not name or len(name) > 100:
            raise ValueError("Nombre requerido, máximo 100 caracteres / Name required, maximum 100 characters.")
        if priority not in PRIORITIES:
            raise ValueError("Prioridad no válida / Invalid priority.")
        cleaned = clean_terms(terms)
        with self.connect() as db:
            return int(db.execute("INSERT INTO rules(name,terms_json,priority,created_at) VALUES(?,?,?,?)",
                                  (name, json.dumps(cleaned), priority, utc_now())).lastrowid)

    def rules(self, enabled_only=False) -> list[dict]:
        with self.connect() as db:
            rows = db.execute("SELECT * FROM rules" + (" WHERE enabled=1" if enabled_only else "") + " ORDER BY name").fetchall()
        return [dict(row) | {"terms": json.loads(row["terms_json"])} for row in rows]

    def set_rule_priority(self, rule_id: int, priority: str):
        if priority not in PRIORITIES:
            raise ValueError("Prioridad no válida / Invalid priority.")
        with self.connect() as db:
            db.execute("UPDATE rules SET priority=? WHERE id=?", (priority, rule_id))

    def set_rule_enabled(self, rule_id: int, enabled: bool):
        with self.connect() as db:
            db.execute("UPDATE rules SET enabled=? WHERE id=?", (int(enabled), rule_id))

    def delete_rule(self, rule_id: int):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            removed = ["watchhunter:" + row["event_id"] + ":" + str(rule_id) for row in db.execute("SELECT event_id FROM alerts WHERE rule_id=?", (rule_id,))]
            db.execute("DELETE FROM rules WHERE id=?", (rule_id,))
        try:
            from hunter_bridge import remove_search_items
            return {"index_removed": remove_search_items("WatchHunter", ids=removed, case_id="")}
        except (ValueError, sqlite3.Error, OSError) as error:
            return {"index_error": str(error)[:500]}

    def add_feed(self, name: str, url: str) -> int:
        """Save an analyst-defined feed; syntax/host rules now, DNS at fetch."""
        cleaned_name = clean_feed_name(name)
        cleaned_url = validate_feed_url(url)
        with self.connect() as db:
            count = db.execute("SELECT count(*) FROM user_feeds").fetchone()[0]
            if count >= MAX_USER_FEEDS:
                raise ValueError(f"Máximo {MAX_USER_FEEDS} feeds propios / Maximum {MAX_USER_FEEDS} custom feeds.")
            return int(db.execute("INSERT INTO user_feeds(name,url,created_at) VALUES(?,?,?)",
                                  (cleaned_name, cleaned_url, utc_now())).lastrowid)

    def feeds(self, enabled_only=False) -> list[dict]:
        with self.connect() as db:
            rows = db.execute("SELECT * FROM user_feeds" + (" WHERE enabled=1" if enabled_only else "") + " ORDER BY name").fetchall()
        return [dict(row) for row in rows]

    def feed(self, feed_id: int) -> dict | None:
        with self.connect() as db:
            row = db.execute("SELECT * FROM user_feeds WHERE id=?", (int(feed_id),)).fetchone()
        return dict(row) if row else None

    def set_feed_enabled(self, feed_id: int, enabled: bool):
        with self.connect() as db:
            db.execute("UPDATE user_feeds SET enabled=? WHERE id=?", (int(enabled), int(feed_id)))

    def delete_feed(self, feed_id: int):
        """Delete the feed definition; stored events and alerts remain."""
        with self.connect() as db:
            db.execute("DELETE FROM user_feeds WHERE id=?", (int(feed_id),))

    def start_run(self, mode: str) -> int:
        with self.connect() as db:
            return int(db.execute("INSERT INTO runs(started_at,mode,status) VALUES(?,?,'running')", (utc_now(), mode)).lastrowid)

    def finish_run(self, run_id: int, results: list[dict], seen: int, new: int, alerts: int):
        successful = sum(result.get("status") == "ok" for result in results)
        status = "success" if successful == len(results) and results else "partial" if successful else "failed"
        with self.connect() as db:
            db.execute("UPDATE runs SET finished_at=?,status=?,results_json=?,events_seen=?,events_new=?,alerts_new=? WHERE id=?",
                       (utc_now(), status, json.dumps(results), seen, new, alerts, run_id))

    def runs(self, limit=30) -> list[dict]:
        with self.connect() as db:
            rows = db.execute("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (min(int(limit), 200),)).fetchall()
        return [dict(row) | {"results": json.loads(row["results_json"])} for row in rows]

    def ingest(self, events: list[dict], is_demo=False) -> tuple[int, int]:
        """Each source is ingested atomically. Repeated polls retain alert status."""
        now = utc_now()
        new_events, new_alerts = 0, 0
        with self.connect() as db:
            rules = [dict(row) for row in db.execute("SELECT * FROM rules WHERE enabled=1")]
            for event in events:
                key = event_key(event)
                severity = event.get("severity", "info")
                if severity not in SEVERITIES:
                    severity = "info"
                cursor = db.execute("""INSERT OR IGNORE INTO events
                    (id,source,title,summary,source_url,event_at,kind,severity,evidence_json,first_seen,last_seen,is_demo)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""", (
                    key, event["source"], event["title"], event.get("summary", ""), event.get("source_url", ""),
                    event.get("event_at"), event.get("kind", "advisory"), severity,
                    json.dumps(event.get("evidence", {}), ensure_ascii=False), now, now, int(is_demo)))
                new_events += cursor.rowcount
                db.execute("UPDATE events SET last_seen=?,title=?,summary=?,event_at=?,severity=?,evidence_json=? WHERE id=?",
                           (now, event["title"], event.get("summary", ""), event.get("event_at"), severity, json.dumps(event.get("evidence", {}), ensure_ascii=False), key))
                for rule in rules:
                    matches = match_terms(event, json.loads(rule["terms_json"]))
                    if not matches:
                        continue
                    cursor = db.execute("""INSERT INTO alerts(rule_id,event_id,matched_json,first_seen,last_seen)
                        VALUES(?,?,?,?,?) ON CONFLICT(rule_id,event_id) DO NOTHING""", (rule["id"], key, json.dumps(matches, ensure_ascii=False), now, now))
                    new_alerts += cursor.rowcount
                    db.execute("UPDATE alerts SET last_seen=?,matched_json=? WHERE rule_id=? AND event_id=?",
                               (now, json.dumps(matches, ensure_ascii=False), rule["id"], key))
        return new_events, new_alerts

    def rematch(self) -> tuple[int, int]:
        """Match stored material after adding a rule, without claiming a fresh source observation."""
        created = 0
        with self.connect() as db:
            rules = [dict(row) for row in db.execute("SELECT * FROM rules WHERE enabled=1")]
            for event in db.execute("SELECT * FROM events").fetchall():
                for rule in rules:
                    matches = match_terms(dict(event), json.loads(rule["terms_json"]))
                    if matches:
                        created += db.execute("INSERT OR IGNORE INTO alerts(rule_id,event_id,matched_json,first_seen,last_seen) VALUES(?,?,?,?,?)",
                            (rule["id"], event["id"], json.dumps(matches, ensure_ascii=False), utc_now(), event["last_seen"])).rowcount
        return 0, created

    def alerts(self, source: str | None = None, status: str | None = None, rule_id: int | None = None, demo: bool | None = None, limit=2000, after_alert_id: int | None = None) -> list[dict]:
        where, values = [], []
        for field, value in (("e.source", source), ("a.status", status), ("a.rule_id", rule_id), ("e.is_demo", int(demo) if demo is not None else None)):
            if value is not None:
                where.append(field + "=?")
                values.append(value)
        if after_alert_id is not None:
            where.append("a.id>?")
            values.append(int(after_alert_id))
        query = """SELECT a.id AS alert_id,a.rule_id,a.status,a.matched_json,a.first_seen AS alert_first_seen,
                   a.last_seen AS alert_last_seen,r.name AS rule_name,r.priority AS rule_priority,e.* FROM alerts a
                   JOIN events e ON e.id=a.event_id JOIN rules r ON r.id=a.rule_id"""
        if where:
            query += " WHERE " + " AND ".join(where)
        query += " ORDER BY " + ("a.id ASC" if after_alert_id is not None else "e.last_seen DESC,a.id DESC") + " LIMIT ?"
        values.append(min(int(limit), 20000))
        with self.connect() as db:
            rows = db.execute(query, values).fetchall()
        result = [dict(row) | {"matches": json.loads(row["matched_json"]), "evidence": json.loads(row["evidence_json"])} for row in rows]
        for row in result:
            # Computed on read, so stored events gain extraction without a
            # migration and the stored evidence stays exactly as collected.
            row["entities"] = extract_entities(row)
        group_alerts(result)  # annotates score/corroborating_sources on each alert
        if after_alert_id is None:
            result.sort(key=lambda row: (row["score"]["total"], str(row["last_seen"])), reverse=True)
        return result

    def max_alert_id(self) -> int:
        """Highest alert id so far (0 when none); lets a collection run tell
        exactly which alerts it created, for local notifications."""
        with self.connect() as db:
            return int(db.execute("SELECT COALESCE(MAX(id),0) FROM alerts").fetchone()[0])

    def set_status(self, alert_id: int, status: str):
        if status not in STATUSES:
            raise ValueError("Invalid alert status")
        with self.connect() as db:
            db.execute("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))

    def stats(self) -> dict:
        with self.connect() as db:
            return {"rules": db.execute("SELECT count(*) FROM rules WHERE enabled=1").fetchone()[0],
                    "events": db.execute("SELECT count(*) FROM events").fetchone()[0],
                    "alerts": db.execute("SELECT count(*) FROM alerts").fetchone()[0],
                    "pending": db.execute("SELECT count(*) FROM alerts WHERE status='pending'").fetchone()[0]}


def export_alerts(alerts: list[dict]) -> dict:
    """Bundle for CaseHunter; typed entities also feed DetectionHunter.

    DetectionHunter reads bundle entities of type ip/domain/hash_sha256/hash_sha1/hash_md5
    and candidate values in entity_values, so extracted IoCs travel in both
    places while CVE/product entities remain case context.
    """
    findings, entities = [], {}
    for alert in alerts:
        terms = list(dict.fromkeys(match["term"] for match in alert["matches"]))
        for term in terms:
            entities[("keyword", normalize(term))] = {"type": "keyword", "value": term, "label": alert["rule_name"]}
        extracted = alert.get("entities") or extract_entities(alert)
        for group in ("cves", "products", "indicators"):
            for item in extracted[group]:
                # Bundle entity types are the CaseHunter contract types:
                # hashes travel as hash_sha256/hash_sha1/hash_md5, not the
                # extractor's internal sha256/sha1/md5 labels (CaseHunter
                # would reject the whole bundle otherwise).
                entity_type = {"sha256": "hash_sha256", "sha1": "hash_sha1",
                               "md5": "hash_md5"}.get(item["type"], item["type"])
                entities.setdefault((entity_type, normalize(item["value"])), {
                    "type": entity_type, "value": item["value"],
                    "label": "Extracted from WatchHunter alert (unvalidated): " + alert["title"][:160]})
        values = list(dict.fromkeys(terms + entity_values(extracted)))[:1000]
        findings.append({
            "id": "watchhunter:" + alert["id"] + ":" + str(alert["rule_id"]),
            "title": alert["title"], "summary": alert["summary"], "source": alert["source"],
            "source_url": alert["source_url"], "observed_at": alert["last_seen"], "event_at": alert["event_at"] or "",
            "entity_values": values, "severity": alert["severity"], "kind": alert["kind"],
            "evidence": alert["evidence"] | {"watch_rule": alert["rule_name"],
                "watch_priority": alert.get("rule_priority", "medium"),
                "relevance_score": alert.get("score", score_alert(alert))["total"],
                "corroborating_sources": alert.get("corroborating_sources", [alert["source"]]),
                "matches": alert["matches"], "extracted_entities": extracted,
                "status": alert["status"], "first_seen": alert["first_seen"], "last_seen": alert["last_seen"],
                "demo": bool(alert["is_demo"]), "collection_scope": "Public feed snapshot; not a complete historical archive"},
        })
    return make_bundle("WatchHunter", findings, entities=list(entities.values()))


def export_indicators(alerts: list[dict]) -> str:
    """Candidate IoCs as plain text, ready to paste into DetectionHunter."""
    return indicators_text(alerts)
