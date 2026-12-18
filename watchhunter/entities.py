"""Structured entity extraction from advisory text. No network I/O.

Extraction is deliberately conservative and transparent: every value keeps the
field it came from, and nothing here attributes activity or confirms that an
indicator is malicious. Candidates are leads for an analyst to validate
before sending them to DetectionHunter or CaseHunter.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

MAX_CVES = 50
MAX_PRODUCTS = 20
MAX_INDICATORS = 100

CVE_RE = re.compile(r"(?<![\w-])CVE-(\d{4})-(\d{4,7})(?![\w-])", re.IGNORECASE)
HASH_RE = re.compile(r"(?<![0-9a-fA-F])([0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-fA-F])")
IPV4_RE = re.compile(r"(?<![\w.-])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.-])")
IPV6_RE = re.compile(r"(?<![\w:\[])(\[?[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}\]?)")
URL_RE = re.compile(r"(?:hxxps?|https?)://[^\s<>\"'\)\]]+", re.IGNORECASE)
DOMAIN_RE = re.compile(
    r"(?<![\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})(?![\w.-])",
    re.IGNORECASE,
)
# File names and version strings look like domains; never emit them as IoCs.
NON_DOMAIN_TLDS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "jar", "msi", "zip",
    "rar", "7z", "tar", "gz", "pdf", "doc", "docx", "xls", "xlsx", "ppt",
    "pptx", "txt", "log", "json", "xml", "csv", "ini", "cfg", "tmp", "dat",
    "bin", "iso", "img", "png", "jpg", "jpeg", "gif", "svg", "py", "sh",
    "php", "asp", "aspx", "jsp", "html", "htm", "local", "internal", "lan",
    "home", "corp", "onion",
}
HASH_TYPES = {64: "sha256", 40: "sha1", 32: "md5"}

_PRODUCT_PATTERNS = (
    # Explicit labels, English and Spanish.
    re.compile(r"(?:affected products?|products? affected|productos? afectados?|software afectado)\s*[:\-]\s*([^.;\n]{2,120})", re.IGNORECASE),
    re.compile(r"(?:vulnerability|vulnerabilities|flaw|issue) in ([A-Z][^.;,\n]{1,80}?)(?: before | prior to | through | versions? | allows? | could | may |\.|;|,|$)", re.IGNORECASE),
    re.compile(r"(?:vulnerabilidad|fallo) en ([A-ZÁÉÍÓÚÑ][^.;,\n]{1,80}?)(?: antes de | en versiones? | permite | podría |\.|;|,|$)", re.IGNORECASE),
    re.compile(r"(?:affects|afecta a) ([A-ZÁÉÍÓÚÑ][^.;,\n]{1,80}?)(?: before | prior to | antes de | versions? | versiones? |\.|;|,|$)", re.IGNORECASE),
)


def _undefang(text: str) -> str:
    return (
        text.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
        .replace("[://]", "://").replace("hxxps://", "https://")
        .replace("hxxp://", "http://").replace("HXXPS://", "https://")
        .replace("HXXP://", "http://")
    )


def _clean_product(value: str) -> str:
    value = " ".join(str(value).strip(" \t\"'«»()[]").split())
    value = re.sub(r"^(?:the|el|la|los|las)\s+", "", value, flags=re.IGNORECASE)
    # Drop trailing version fragments: the product, not the version, is the entity.
    value = re.sub(r"\s+(?:versions?|versiones?|v\.?)\s*[\d][\d.\-]*.*$", "", value, flags=re.IGNORECASE)
    return value[:120].strip(" .,-")


def _products(title: str, summary: str, evidence: dict[str, Any]) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    seen: set[str] = set()

    def add(value: str, field: str) -> None:
        cleaned = _clean_product(value)
        key = cleaned.casefold()
        if len(cleaned) >= 2 and key not in seen and len(found) < MAX_PRODUCTS:
            seen.add(key)
            found.append({"type": "product", "value": cleaned, "field": field})

    vendor = str(evidence.get("vendorProject") or "").strip()
    product = str(evidence.get("product") or "").strip()
    if product:
        add(f"{vendor} {product}" if vendor and vendor.casefold() not in product.casefold() else product, "evidence")
    for field, text in (("title", title), ("summary", summary)):
        for pattern in _PRODUCT_PATTERNS:
            for match in pattern.finditer(text):
                # A label may list several products separated by commas/"and"/"y".
                for part in re.split(r",|\s+(?:and|y|e)\s+", match.group(1)):
                    add(part, field)
    if not found and ":" in title:
        # "Vendor Product: advisory ..." titles (CISA/INCIBE style). Only when
        # the title also carries a CVE, to avoid guessing from generic titles.
        head = title.split(":", 1)[0]
        head = re.sub(r"^\[[^\]]*\]\s*", "", head).strip()
        if CVE_RE.search(title) and 2 <= len(head) <= 80 and not CVE_RE.search(head):
            add(head, "title")
    return found


def extract_entities(alert: dict[str, Any]) -> dict[str, Any]:
    """Extract CVE, affected products and candidate IoCs from one alert/event.

    ``alert`` needs title/summary and may carry source_url and evidence.
    The advisory's own link host is never reported as an indicator.
    """
    title = str(alert.get("title") or "")[:2000]
    summary = str(alert.get("summary") or "")[:20000]
    evidence = alert.get("evidence") if isinstance(alert.get("evidence"), dict) else {}
    own_host = (urlsplit(str(alert.get("source_url") or "")).hostname or "").lower().rstrip(".")

    cves: list[dict[str, str]] = []
    seen_cves: set[str] = set()
    evidence_cve = str(evidence.get("cveID") or "")
    for field, text in (("evidence", evidence_cve), ("title", title), ("summary", summary)):
        for match in CVE_RE.finditer(text):
            year, number = int(match.group(1)), match.group(2)
            value = f"CVE-{year}-{number}"
            if 1999 <= year <= 2099 and value not in seen_cves and len(cves) < MAX_CVES:
                seen_cves.add(value)
                cves.append({"type": "cve", "value": value, "field": field})

    indicators: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: str, value: str, field: str) -> None:
        key = (kind, value.casefold())
        if key not in seen and len(indicators) < MAX_INDICATORS:
            seen.add(key)
            indicators.append({"type": kind, "value": value, "field": field})

    for field, raw in (("title", title), ("summary", summary)):
        text = _undefang(raw)
        url_hosts: set[str] = set()
        for match in URL_RE.finditer(text):
            url = match.group(0).rstrip(".,;")
            host = (urlsplit(url).hostname or "").lower().rstrip(".")
            if not host or host == own_host:
                continue
            url_hosts.add(host)
            add("url", url[:2048], field)
        for match in HASH_RE.finditer(text):
            value = match.group(1).lower()
            if len(set(value)) > 1:  # skip 0000.../ffff... placeholders
                add(HASH_TYPES[len(value)], value, field)
        for match in IPV4_RE.finditer(text):
            if re.search(r"(?:versions?|versión|versiones|v\.?)\s*$", text[max(0, match.start() - 12):match.start()], re.IGNORECASE):
                continue  # a software version, not an address
            try:
                address = ipaddress.ip_address(match.group(1))
            except ValueError:
                continue
            if not address.is_unspecified and not address.is_multicast:
                add("ip", str(address), field)
        for match in IPV6_RE.finditer(text):
            candidate = match.group(1).strip("[]")
            if "::" not in candidate and candidate.count(":") < 4:
                continue
            try:
                address = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if address.version == 6 and not address.is_unspecified:
                add("ip", str(address), field)
        for match in DOMAIN_RE.finditer(text):
            domain = match.group(1).lower().rstrip(".")
            tld = domain.rsplit(".", 1)[-1]
            if tld in NON_DOMAIN_TLDS or domain == own_host:
                continue
            if own_host and domain.endswith("." + own_host):
                continue
            if domain in url_hosts:
                continue  # already reported as part of its URL
            try:
                domain = domain.encode("idna").decode("ascii")
            except UnicodeError:
                continue
            add("domain", domain, field)

    products = _products(title, summary, evidence)
    return {
        "cves": cves,
        "products": products,
        "indicators": indicators,
        "note": (
            "Extracted automatically from advisory text; candidates only, "
            "not validated indicators and not an attribution."
        ),
    }


def entity_values(extracted: dict[str, Any]) -> list[str]:
    """Flat values for a bundle finding, deduplicated in extraction order."""
    values: list[str] = []
    for group in ("cves", "products", "indicators"):
        for item in extracted.get(group, []):
            if item["value"] not in values:
                values.append(item["value"])
    return values


def indicators_text(alerts: list[dict[str, Any]]) -> str:
    """Plain-text indicators for DetectionHunter, one per line.

    Only network/hash indicators are emitted (no CVE or product names);
    ``#`` provenance lines are ignored by DetectionHunter's parser.
    """
    lines = [
        "# WatchHunter candidate indicators extracted from advisory text.",
        "# Validate before use: extraction does not confirm maliciousness.",
    ]
    seen: set[str] = set()
    for alert in alerts:
        extracted = alert.get("entities") or extract_entities(alert)
        fresh = [item for item in extracted["indicators"]
                 if item["value"].casefold() not in seen]
        if not fresh:
            continue
        title = " ".join(str(alert.get("title") or "").split())[:160]
        lines.append(f"# {alert.get('source', '')} · {title}")
        for item in fresh:
            seen.add(item["value"].casefold())
            lines.append(item["value"])
    return "\n".join(lines) + "\n"
