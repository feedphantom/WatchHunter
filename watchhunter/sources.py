"""Bounded, explicit public-source adapters. Importing this module never uses the network."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit
from xml.etree import ElementTree as ET

import requests
from hunter_common import safe_web_url

MAX_BYTES = 8 * 1024 * 1024
MAX_ITEMS = 10000


@dataclass(frozen=True)
class Source:
    id: str
    name: str
    url: str
    format: str
    scope_es: str
    scope_en: str
    redirect_hosts: tuple[str, ...] = ()


SOURCES = (
    Source("cert_eu", "CERT-EU", "https://cert.europa.eu/publications/security-advisories-rss", "rss", "Ventana RSS de avisos de seguridad", "Security advisory RSS window"),
    Source("cert_fr", "CERT-FR", "https://www.cert.ssi.gouv.fr/alerte/feed/", "rss", "Ventana RSS de alertas", "Alert RSS window", ("cert.cyber.gouv.fr",)),
    Source("cisa_kev", "CISA KEV", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "kev", "Instantánea del catálogo KEV; no implica exposición propia", "KEV catalog snapshot; does not establish your exposure"),
    Source("ransomwhere", "Ransomwhere", "https://ransomwhere.org/api/victims", "victims", "Máximo 100 registros devueltos; afirmaciones de terceros sin verificar", "At most 100 returned records; unverified third-party claims"),
    Source("cisa_advisories", "CISA · Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml", "rss", "RSS oficial de avisos de ciberseguridad e ICS; ventana publicada", "Official cybersecurity and ICS advisory RSS; published window"),
    Source("cert_pl", "CERT Polska", "https://cert.pl/en/atom.xml", "rss", "Atom oficial en inglés: investigaciones y avisos públicos de CERT Polska", "Official English Atom: CERT Polska research and public advisories"),
    Source("ncsc_uk", "NCSC UK · Reports", "https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml", "rss", "RSS oficial de informes públicos; no inventario de incidentes", "Official public reports RSS; not an incident inventory"),
    Source("incibe", "INCIBE-CERT · Avisos", "https://www.incibe.es/incibe-cert/alerta-temprana/avisos/feed", "rss", "RSS oficial de avisos técnicos en español", "Official technical advisory RSS in Spanish"),
    Source("jpcert", "JPCERT/CC", "https://www.jpcert.or.jp/english/rss/jpcert-en.rdf", "rss", "RSS RDF oficial de avisos y publicaciones en inglés", "Official English advisory and publication RDF RSS"),
)
SOURCE_BY_ID = {source.id: source for source in SOURCES}


class ParseError(ValueError):
    pass


class _Text(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.hidden = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.hidden += 1
        if tag in ("p", "br", "div", "li"):
            self.parts.append(" ")

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.hidden = max(0, self.hidden - 1)

    def handle_data(self, data):
        if not self.hidden:
            self.parts.append(data)


def plain(value: Any, limit=12000) -> str:
    parser = _Text()
    parser.feed(str(value or "")[:limit * 3])
    return " ".join(" ".join(parser.parts).split())[:limit]


def public_url(value: Any) -> str:
    url = safe_web_url(str(value or ""))
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    return "" if host == "onion" or host.endswith(".onion") else url


def date_iso(value: Any) -> str | None:
    if not value:
        return None
    text = str(value).strip()
    try:
        result = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        try:
            result = parsedate_to_datetime(text)
        except (ValueError, TypeError, OverflowError):
            return None
    if result.tzinfo is None:
        result = result.replace(tzinfo=timezone.utc)
    return result.astimezone(timezone.utc).isoformat()


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def parse_rss(raw: bytes, source: str, max_items: int = 1000, max_bytes: int = MAX_BYTES) -> list[dict]:
    if len(raw) > max_bytes:
        raise ParseError("Feed exceeds response size limit")
    if re.search(br"<!\s*(?:DOCTYPE|ENTITY)\b", raw.replace(b"\x00", b""), re.I):
        raise ParseError("DTD and entity declarations are forbidden")
    try:
        root = ET.fromstring(raw)
    except (ET.ParseError, ValueError) as error:
        raise ParseError(f"Invalid XML: {error}") from error
    if _local(root.tag) not in ("rss", "feed", "rdf"):
        raise ParseError("Expected RSS or Atom feed")
    entries = [node for node in root.iter() if _local(node.tag) in ("item", "entry")]
    if len(entries) > max_items:
        entries = entries[:max_items]
    events = []
    for node in entries:
        fields = {}
        link = ""
        for child in node:
            key = _local(child.tag)
            value = "".join(child.itertext())
            fields[key] = value
            if key == "link" and (not child.attrib.get("rel") or child.attrib.get("rel") == "alternate"):
                link = child.attrib.get("href") or value
        title = plain(fields.get("title"), 500)
        if not title:
            continue
        events.append({"source": source, "title": title,
            "summary": plain(fields.get("description") or fields.get("summary") or fields.get("content") or fields.get("encoded")),
            "source_url": public_url(link), "external_id": fields.get("guid") or fields.get("id") or "",
            "event_at": date_iso(fields.get("pubdate") or fields.get("published") or fields.get("updated") or fields.get("date")),
            "kind": "advisory", "severity": "info",
            "evidence": {"adapter": "rss", "feed_id": plain(fields.get("guid") or fields.get("id"), 1024),
                         "severity_note": "Informational unless an analyst validates impact"}})
    if entries and not events:
        raise ParseError("Feed contains entries but no usable titles")
    return events


def _json(raw: bytes) -> Any:
    if len(raw) > MAX_BYTES:
        raise ParseError("Response exceeds size limit")
    try:
        return json.loads(raw)
    except (ValueError, UnicodeDecodeError, RecursionError) as error:
        raise ParseError("Invalid JSON response") from error


def parse_kev(raw: bytes, source="cisa_kev") -> list[dict]:
    data = _json(raw)
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise ParseError("Expected CISA KEV vulnerabilities array")
    if len(data["vulnerabilities"]) > MAX_ITEMS:
        raise ParseError("KEV record limit exceeded")
    events = []
    for item in data["vulnerabilities"]:
        if not isinstance(item, dict) or not re.fullmatch(r"CVE-\d{4}-\d{4,}", str(item.get("cveID", ""))):
            continue
        cve = item["cveID"]
        events.append({"source": source, "external_id": cve, "title": plain(f"{cve} · {item.get('vendorProject', '')} {item.get('product', '')}: {item.get('vulnerabilityName', '')}", 500),
            "summary": plain(f"{item.get('shortDescription', '')} Required action: {item.get('requiredAction', '')}"),
            "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=" + cve,
            "event_at": date_iso(item.get("dateAdded")), "kind": "known_exploited_vulnerability", "severity": "high",
            "evidence": {key: plain(item.get(key), 2000) for key in ("cveID", "vendorProject", "product", "dateAdded", "dueDate", "knownRansomwareCampaignUse", "requiredAction", "notes")} | {
                "catalog_version": plain(data.get("catalogVersion"), 100), "severity_note": "Known exploited vulnerability; not confirmation of local vulnerability"}})
    if data["vulnerabilities"] and not events:
        raise ParseError("No valid CVE records in response")
    return events


def parse_victims(raw: bytes, source="ransomwhere") -> list[dict]:
    data = _json(raw)
    if isinstance(data, dict):
        data = data.get("victims", data.get("data", data.get("results")))
    if not isinstance(data, list):
        raise ParseError("Expected victims array; source format may have changed")
    events = []
    for item in data[:100]:
        if not isinstance(item, dict):
            continue
        name = plain(item.get("victim") or item.get("name") or item.get("post_title") or item.get("title") or item.get("company"), 300)
        if not name:
            continue
        group = plain(item.get("group") or item.get("group_name") or item.get("actor"), 200)
        url = public_url(item.get("website") or item.get("victim_url") or item.get("url") or item.get("post_url"))
        published = item.get("discovered") or item.get("published") or item.get("date") or item.get("created_at") or item.get("attackdate")
        # A victim website can appear in more than one claim: use the stable record
        # identifier for identity, retaining the website separately as evidence.
        record_id = item.get("id") if item.get("id") is not None else item.get("uuid")
        external_id = str(record_id if record_id is not None else "|".join((name, group, str(published or ""))))
        reference = public_url(item.get("post_url") or item.get("url"))
        if reference and (urlsplit(reference).hostname or "").lower().endswith(".onion"):
            reference = ""
        events.append({"source": source, "title": f"{name}" + (f" · {group}" if group else ""),
            "summary": plain(f"Third-party ransomware victim claim (unverified). {item.get('description', '')} Website: {url}"),
            "source_url": reference or "https://ransomwhere.org/",
            "external_id": external_id, "event_at": date_iso(published), "kind": "ransomware_claim", "severity": "medium",
            "evidence": {"victim": name, "group": group, "website": url, "record_id": external_id[:500],
                "verification": "Unverified third-party claim; independently corroborate before acting", "returned_window_limit": 100,
                "reference_is_record": bool(reference),
                **{key: plain(item.get(key), 2000) for key in ("country", "sector", "activity", "discovered", "attackdate")}}})
    if data and not events:
        raise ParseError("No usable victim records; source format may have changed")
    return events


def fetch_source(source: Source, session=None) -> list[dict]:
    client = session or requests
    requested_url = source.url
    origin = urlsplit(source.url)
    for hop in range(3):
        # requests cannot choose redirect targets; review each hop before fetching.
        with client.get(requested_url, headers={"User-Agent": "WatchHunter/1.0 (+public-feed-monitor)", "Accept": "application/json,application/rss+xml,application/xml,text/xml"},
                        timeout=(5, 25), stream=True, verify=True, allow_redirects=False) as response:
            response.raise_for_status()
            if 300 <= response.status_code < 400:
                redirected = public_url(urljoin(requested_url, response.headers.get("Location", "")))
                target = urlsplit(redirected)
                if not redirected or target.scheme != "https" or target.hostname not in (origin.hostname, *source.redirect_hosts) or target.port not in (None, 443):
                    raise ParseError("Redirect outside fixed HTTPS source allowlist rejected")
                if hop >= 2:
                    raise ParseError("Source redirect limit exceeded")
                requested_url = redirected
                continue
            try:
                length = int(response.headers.get("Content-Length", 0))
            except (ValueError, TypeError):
                length = 0
            if length > MAX_BYTES:
                raise ParseError("Response exceeds 8 MiB limit")
            parts, size = [], 0
            for chunk in response.iter_content(chunk_size=65536):
                size += len(chunk)
                if size > MAX_BYTES:
                    raise ParseError("Response exceeds 8 MiB limit")
                parts.append(chunk)
            raw = b"".join(parts)
            break
    parser = {"rss": parse_rss, "kev": parse_kev, "victims": parse_victims}[source.format]
    events = parser(raw, source.id)
    for event in events:
        event["evidence"]["source_feed_url"] = source.url
        event["evidence"]["retrieved_from"] = requested_url
    return events
