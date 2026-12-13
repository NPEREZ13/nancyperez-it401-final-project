"""Adapted A3 Wikipedia table scraper for explicit, bounded imports."""

import hashlib
import re
import unicodedata
from datetime import date
from time import sleep

from bs4 import BeautifulSoup
from protego import Protego

from services.source_http import AcquisitionError, fetch_source


SOURCE_URL = "https://en.wikipedia.org/wiki/List_of_data_breaches"
ROBOTS_URL = "https://en.wikipedia.org/robots.txt"
PROVIDER = "Wikipedia"
BOT_NAME = "ThreatLenseBot"
REPORTED_COUNT = re.compile(
    r"(?:[0-9]{1,3}(?:,[0-9]{3})+|[0-9]+)(?:\.[0-9]+)?"
    r"(?:\s+(?:thousand|million|billion))?\+?"
    r"(?:\s+(?:accounts?|customers?|employees?|individuals?|people|records?|staff members?|users?))?",
    re.I,
)


def clean_cell(cell):
    """Remove A3 citation/sort artifacts and normalize whitespace and missing values."""
    for citation in cell.select(
        "sup.reference, .reference, span.sortkey, span[style*='display:none'], style, script"
    ):
        citation.decompose()

    value = cell.get_text(" ", strip=True)
    value = re.sub(r"\[\s*\d+(?:\s*,\s*\d+)*\s*\]", "", value)
    value = " ".join(value.split())
    value = re.sub(r"\s+([,.;:!?])", r"\1", value)
    if value.casefold() in {"", "?", "-", "–", "—", "n/a", "na", "none", "unknown", "tbc"}:
        return None
    return value


def parse_breach_tables(html, limit):
    """Reuse A3's Agency/Entity and column mapping, then validate incident rows."""
    soup = BeautifulSoup(html, "html.parser", from_encoding="utf-8")
    incidents = {}
    ambiguous = set()
    for table in soup.select("table.wikitable"):
        rows = table.find_all("tr")
        if not rows:
            continue
        headers = [(clean_cell(cell) or "").casefold() for cell in rows[0].find_all(["th", "td"])]
        entity_header = "entity" if "entity" in headers else "agency"
        required = (entity_header, "year", "records", "organization type", "method")
        if not all(header in headers for header in required):
            continue
        indexes = [headers.index(header) for header in required]

        for row in rows[1:]:
            cells = row.find_all(["th", "td"], recursive=False)
            if len(cells) != len(headers) or any(cell.has_attr("colspan") or cell.has_attr("rowspan") for cell in cells):
                continue
            entity, year, affected, sector, method = (clean_cell(cells[index]) for index in indexes)
            if (not entity or len(entity) > 105 or not entity.isprintable() or not year
                    or not re.fullmatch(r"[0-9]{4}", year) or not 1900 <= int(year) <= date.today().year):
                continue
            identity = f"{unicodedata.normalize('NFKC', entity).casefold()}|{year}"
            # Keep interpretable counts and omit prose, ranges, and storage volumes.
            count = affected if affected and len(affected) <= 64 and REPORTED_COUNT.fullmatch(affected) else None
            facts = (count,
                     sector if sector and len(sector) <= 60 and sector.isprintable() else None,
                     method if method and len(method) <= 60 and method.isprintable() else None)
            if identity in incidents and incidents[identity][2] != facts:
                ambiguous.add(identity)
            incidents.setdefault(identity, (entity, year, facts))

    ordered = sorted((identity for identity in incidents if identity not in ambiguous),
                     key=lambda identity: (-int(incidents[identity][1]), identity))
    if not ordered:
        raise AcquisitionError("Wikipedia returned no usable breach rows in the expected tables.")

    records = []
    for identity in ordered[:limit]:
        entity, year, facts = incidents[identity]
        description = [f"Wikipedia lists a data breach involving {entity} in {year}."]
        for label, value in zip(("Reported count", "Organization type", "Reported method"), facts):
            if value:
                description.append(f"{label}: {value}.")
        records.append({
            "name": f"{entity} ({year})",
            "category": "Data Breach",
            "description": " ".join(description),
            "source_provider": PROVIDER,
            "source_url": SOURCE_URL,
            "source_external_id": "entity-year:" + hashlib.sha256(identity.encode()).hexdigest(),
        })
    return records


def acquire_breaches(contact, limit):
    """Fetch current robots.txt followed by at most one canonical article."""
    if not contact or not re.fullmatch(r"(?:https://[^\s()]+|[^\s@()]+@[^\s@()]+\.[^\s@()]+)", contact):
        raise AcquisitionError("Set WIKIMEDIA_CONTACT to the operator's HTTPS contact URL or email.")
    if not contact.isascii() or not contact.isprintable() or len(contact) > 200:
        raise AcquisitionError("WIKIMEDIA_CONTACT must be printable ASCII and at most 200 characters.")
    headers = {"User-Agent": f"{BOT_NAME}/1.0 ({contact})", "Accept-Encoding": "gzip"}
    policy = fetch_source(ROBOTS_URL, headers=headers, media_type="text/plain", max_bytes=128 * 1024)
    try:
        directives = policy.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise AcquisitionError("Wikipedia robots.txt could not be read.") from None
    if not re.search(r"^\s*user-agent\s*:", directives, re.I | re.M):
        raise AcquisitionError("Wikipedia robots.txt did not contain recognizable access rules.")
    robots = Protego.parse(directives)
    if not robots.can_fetch(SOURCE_URL, BOT_NAME):
        raise AcquisitionError("Wikipedia robots.txt disallows this article.")
    rate = robots.request_rate(BOT_NAME)
    if robots.visit_time(BOT_NAME) or (rate and (rate.start_time or rate.end_time)):
        raise AcquisitionError("Wikipedia robots.txt restricts fetching to a scheduled window.")
    delay = max(1, robots.crawl_delay(BOT_NAME) or 0, rate.seconds / rate.requests if rate and rate.requests else 0)
    if delay > 10:
        raise AcquisitionError("Wikipedia robots.txt requests a crawl delay beyond this import's time budget.")
    sleep(delay)
    content = fetch_source(SOURCE_URL, headers=headers, media_type="text/html", max_bytes=6 * 1024 * 1024)
    return parse_breach_tables(content, limit)
