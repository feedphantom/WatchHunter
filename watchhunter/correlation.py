"""Alert correlation into stories. Pure local computation; no network I/O.

Alerts are linked when they share an extracted CVE, a candidate IoC
(domain/IP/hash/URL host) or an affected product, or when they are the
same stored event matched by different targets.  Product-only links are
the weakest signal, so they additionally require the two alerts to fall
within ``PRODUCT_WINDOW_DAYS`` of each other when both carry a usable
date; CVE/IoC links are not time-boxed.  A story is a review aid: a
shared entity does not prove the alerts describe the same incident, and
the combined score only orders review, exactly like the per-alert
relevance score in :mod:`watchhunter.core`.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from .core import normalize, score_alert
from .entities import extract_entities

PRODUCT_WINDOW_DAYS = 90
MAX_STORIES = 2000

# Combined-score bonuses, on top of the best member alert score.
SOURCE_BONUS_PER_EXTRA = 5
SOURCE_BONUS_CAP = 15
ENTITY_TYPE_BONUS = 5
ENTITY_TYPE_BONUS_CAP = 10
SEVERITY_BONUS = 5  # any member rated high/critical by its adapter


def _parse_time(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _alert_moment(alert: dict) -> datetime | None:
    return (_parse_time(alert.get("event_at")) or _parse_time(alert.get("first_seen"))
            or _parse_time(alert.get("last_seen")))


def _product_key(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", normalize(value)).strip()


def _entity_keys(alert: dict) -> list[dict[str, str]]:
    """Correlation keys for one alert: CVE, IoC and product entities."""
    extracted = alert.get("entities") or extract_entities(alert)
    keys: list[dict[str, str]] = []
    for item in extracted.get("cves", []):
        keys.append({"kind": "cve", "type": "cve", "value": item["value"],
                     "key": "cve:" + item["value"].casefold()})
    for item in extracted.get("indicators", []):
        keys.append({"kind": "ioc", "type": item["type"], "value": item["value"],
                     "key": "ioc:" + item["type"] + ":" + item["value"].casefold()})
        if item["type"] == "url":
            host = (urlsplit(item["value"]).hostname or "").lower().rstrip(".")
            if host:
                # A URL in one advisory and its bare domain in another are
                # the same candidate indicator for correlation purposes.
                keys.append({"kind": "ioc", "type": "domain", "value": host,
                             "key": "ioc:domain:" + host})
    for item in extracted.get("products", []):
        product = _product_key(item["value"])
        if len(product) >= 2:
            keys.append({"kind": "product", "type": "product", "value": item["value"],
                         "key": "product:" + product})
    seen: set[str] = set()
    unique = []
    for entry in keys:
        if entry["key"] not in seen:
            seen.add(entry["key"])
            unique.append(entry)
    return unique


class _UnionFind:
    def __init__(self, size: int):
        self.parent = list(range(size))

    def find(self, item: int) -> int:
        while self.parent[item] != item:
            self.parent[item] = self.parent[self.parent[item]]
            item = self.parent[item]
        return item

    def union(self, left: int, right: int) -> None:
        left, right = self.find(left), self.find(right)
        if left != right:
            self.parent[max(left, right)] = min(left, right)


def _link_allowed(kind: str, left: dict, right: dict) -> bool:
    if kind != "product":
        return True
    left_moment, right_moment = _alert_moment(left), _alert_moment(right)
    if left_moment is None or right_moment is None:
        return True  # no date evidence either way; the link stays visible
    return abs((left_moment - right_moment).total_seconds()) <= PRODUCT_WINDOW_DAYS * 86400


def correlate_alerts(alerts: list[dict], now: datetime | None = None) -> list[dict]:
    """Group alerts into stories linked by shared CVE/product/IoC.

    Every alert appears in exactly one story (singletons included, with
    ``correlated=False``).  Stories are sorted by combined score, then by
    most recent activity.  Input alerts are not mutated except that a
    missing ``score`` is filled in, mirroring :func:`group_alerts`.
    """
    alerts = list(alerts[:MAX_STORIES * 4])
    keys_per_alert = [_entity_keys(alert) for alert in alerts]
    union_find = _UnionFind(len(alerts))
    # key -> (kind, display entry, [alert indexes carrying it])
    carriers: dict[str, tuple[str, dict, list[int]]] = {}
    for index, keys in enumerate(keys_per_alert):
        for entry in keys:
            carriers.setdefault(entry["key"], (entry["kind"], entry, []))[2].append(index)
    links: list[dict] = []
    for key, (kind, entry, indexes) in carriers.items():
        linked: list[int] = []
        for index in indexes:
            # Link each carrier to the first earlier carrier it may join;
            # product links still have to pass the time window pairwise.
            partner = next((other for other in linked
                            if _link_allowed(kind, alerts[other], alerts[index])), None)
            if partner is not None:
                union_find.union(partner, index)
                links.append({"kind": kind, "type": entry["type"], "value": entry["value"],
                              "alerts": [partner, index]})
            linked.append(index)
    # The same stored event matched by several targets is one story even
    # when no entity was extracted from its text.
    by_event: dict[str, list[int]] = {}
    for index, alert in enumerate(alerts):
        if alert.get("id"):
            by_event.setdefault(str(alert["id"]), []).append(index)
    for indexes in by_event.values():
        for index in indexes[1:]:
            union_find.union(indexes[0], index)
            links.append({"kind": "event", "type": "event", "value": str(alerts[index].get("title", ""))[:120],
                          "alerts": [indexes[0], index]})

    groups: dict[int, list[int]] = {}
    for index in range(len(alerts)):
        groups.setdefault(union_find.find(index), []).append(index)
    links_by_root: dict[int, list[dict]] = {}
    for link in links:
        links_by_root.setdefault(union_find.find(link["alerts"][0]), []).append(link)

    stories = []
    for root, indexes in groups.items():
        members = [alerts[index] for index in indexes]
        for member in members:
            if not isinstance(member.get("score"), dict):
                member["score"] = score_alert(member, 1, now)
        sources = sorted({str(member.get("source", "")) for member in members})
        story_links = links_by_root.get(root, [])
        shared: dict[str, dict] = {}
        for link in story_links:
            entry = shared.setdefault(link["kind"] + ":" + link["value"].casefold(),
                                      {"kind": link["kind"], "type": link["type"],
                                       "value": link["value"], "alert_ids": set()})
            entry["alert_ids"].update(alerts[i].get("alert_id", i) for i in link["alerts"])
        shared_entities = sorted(
            (entry | {"alert_ids": sorted(entry["alert_ids"], key=str),
                      "count": len(entry["alert_ids"])} for entry in shared.values()),
            key=lambda entry: (entry["kind"], entry["value"].casefold()))
        entity_kinds = {entry["kind"] for entry in shared_entities if entry["kind"] != "event"}
        base = max(member["score"]["total"] for member in members)
        parts = {
            "base": base,
            "sources": min(SOURCE_BONUS_CAP, max(0, len(sources) - 1) * SOURCE_BONUS_PER_EXTRA),
            "entity_types": min(ENTITY_TYPE_BONUS_CAP, len(entity_kinds) * ENTITY_TYPE_BONUS),
            "severity": SEVERITY_BONUS if any(
                str(member.get("severity", "")).casefold() in ("high", "critical")
                for member in members) else 0,
        }
        timeline = []
        seen_events: set[str] = set()
        for member in members:
            event_id = str(member.get("id") or member.get("alert_id") or "")
            if event_id in seen_events:
                continue  # same event, another target: one timeline entry
            seen_events.add(event_id)
            moment = _alert_moment(member)
            timeline.append({
                "at": moment.isoformat() if moment else "",
                "source": member.get("source", ""),
                "title": member.get("title", ""),
                "alert_id": member.get("alert_id"),
                "status": member.get("status", ""),
                "severity": member.get("severity", ""),
                "rule_name": member.get("rule_name", ""),
            })
        timeline.sort(key=lambda item: (item["at"] or "9999", str(item["alert_id"])))
        representative = max(members, key=lambda m: (m["score"]["total"], str(m.get("last_seen", ""))))
        alert_ids = sorted((member.get("alert_id") for member in members
                            if member.get("alert_id") is not None), key=str)
        story_id = "story-" + hashlib.sha256(
            "|".join(str(alert_id) for alert_id in alert_ids).encode("utf-8")).hexdigest()[:12]
        statuses: dict[str, int] = {}
        for member in members:
            statuses[str(member.get("status", ""))] = statuses.get(str(member.get("status", "")), 0) + 1
        stories.append({
            "id": story_id,
            "title": representative.get("title", ""),
            "alert": representative,
            "alerts": members,
            "alert_ids": alert_ids,
            "correlated": len(members) > 1,
            "sources": sources,
            "rule_names": sorted({str(member.get("rule_name", "")) for member in members}),
            "statuses": statuses,
            "shared_entities": shared_entities,
            "score": parts | {"total": min(100, sum(parts.values()))},
            "timeline": timeline,
            "first_at": next((item["at"] for item in timeline if item["at"]), ""),
            "last_at": max((item["at"] for item in timeline if item["at"]), default=""),
        })
    stories.sort(key=lambda story: (story["score"]["total"], story["last_at"]), reverse=True)
    return stories[:MAX_STORIES]
