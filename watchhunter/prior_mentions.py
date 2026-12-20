"""«Ya visto en la suite» panel for the open alert (tanda 4).

Reuses hunter-shared ``find_prior_mentions`` / ``render_prior_mentions``
exactly as InfoHunter does for domains/IPs: read-only lookup in the
shared local index, no network, no automatic attribution — a prior
match is a lead to verify in its original context. When the shared
index does not exist yet the lookup returns [] and the panel says so
honestly instead of creating anything or failing.

Only the alert's extracted CVE / domain / IP / hash entities are
checked (products and rule keywords are not: they match too broadly),
capped at ``MAX_ENTITIES`` per panel with an on-screen note when the
alert carries more. The alert's own indexed row is excluded so it
never "warns about itself"; other alerts/cases mentioning the same
entity are exactly what the panel is for.
"""
from __future__ import annotations

from urllib.parse import urlsplit

MAX_ENTITIES = 8
MENTIONS_PER_ENTITY = 10
_INDICATOR_TYPES = ("domain", "ip", "sha256", "sha1", "md5", "url")


def _dedupe(values) -> list[str]:
    from hunter_bridge import normalize_entity

    seen: set[str] = set()
    entities: list[str] = []
    for value in values:
        text = str(value or "").strip()
        normalized = normalize_entity(text)
        if len(normalized) < 3 or normalized in seen:
            continue
        seen.add(normalized)
        entities.append(text)
    return entities


def alert_entities(alert: dict) -> list[str]:
    """CVE + domain/IP/hash entities of an alert, deduped (uncapped).

    URL indicators are checked by host, the form other tools index.
    """
    extracted = alert.get("entities") or {}
    values = [item.get("value") for item in extracted.get("cves", [])
              if isinstance(item, dict)]
    for item in extracted.get("indicators", []):
        if not isinstance(item, dict) or item.get("type") not in _INDICATOR_TYPES:
            continue
        value = str(item.get("value") or "")
        if item["type"] == "url":
            value = urlsplit(value).hostname or ""
        values.append(value)
    return _dedupe(values)


def alert_exclude(alert: dict) -> set[tuple[str, str]]:
    """The alert's own indexed row (see export_alerts finding ids)."""
    event_id = str(alert.get("id") or "").strip()
    rule_id = alert.get("rule_id")
    if not event_id or rule_id is None:
        return set()
    return {("WatchHunter", f"watchhunter:{event_id}:{rule_id}")}


def collect_prior_mentions(entities, exclude=None) -> list[tuple[str, list[dict]]]:
    """[(entity, mentions)] for the capped entity list; []-safe.

    ``find_prior_mentions`` already returns [] when the shared index is
    absent/corrupt and never creates it or touches the network.
    """
    from hunter_bridge import find_prior_mentions

    return [
        (entity, find_prior_mentions(entity, limit=MENTIONS_PER_ENTITY,
                                     exclude=exclude))
        for entity in _dedupe(entities)[:MAX_ENTITIES]
    ]


def render_prior_panel(alert: dict, language: str = "es") -> int:
    """Render the «ya visto en la suite» expander; returns mention count."""
    import streamlit as st

    from hunter_bridge import render_prior_mentions
    from hunter_common import t

    entities = alert_entities(alert)
    if not entities:
        return 0
    collected = collect_prior_mentions(entities, exclude=alert_exclude(alert))
    total = sum(len(mentions) for _entity, mentions in collected)
    with st.expander(t("Ya visto en la suite", "Already seen in the suite")):
        if not total:
            st.caption(t(
                "Sin menciones previas de las entidades de esta alerta ("
                + ", ".join(f"«{entity}»" for entity, _m in collected)
                + ") en el índice compartido local (consulta solo local, "
                "sin red; si el índice aún no existe, no se crea).",
                "No prior mentions of this alert's entities ("
                + ", ".join(f"“{entity}”" for entity, _m in collected)
                + ") in the local shared index (local-only lookup, no "
                "network; a missing index is not created).",
            ))
        for entity, mentions in collected:
            if mentions:
                render_prior_mentions(entity, mentions, language=language)
        if len(entities) > MAX_ENTITIES:
            st.caption(t(
                f"La alerta tiene {len(entities)} entidades consultables; "
                f"se comprueban las primeras {MAX_ENTITIES}.",
                f"The alert has {len(entities)} checkable entities; "
                f"the first {MAX_ENTITIES} are checked.",
            ))
    return total
