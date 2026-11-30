"""Explainable A6 rules over immutable A5 artifacts; no I/O or model calls.

See README's A6 section for policy, confidence rubric, and limitations.
"""

from datetime import datetime, timezone
from urllib.parse import urlsplit

from services.search_service import process_query, relevance_score
from services.summary_validation import SummaryOutputError, validate_generated_output


POLICY_VERSION = "a6-investigation-v1"
CONFIDENCE_VERSION = "a6-evidence-confidence-v1"
SEVERITY_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
FRESH_DAYS = 90


def _text(value):
    return value.strip() if isinstance(value, str) else ""


def safe_source_url(value):
    """Only expose HTTP(S) links without embedded credentials."""
    if not isinstance(value, str):
        return None
    try:
        parts = urlsplit(value)
        if parts.scheme in ("https", "http") and parts.hostname and not parts.username and not parts.password:
            return value
    except ValueError:
        pass
    return None


def _freshness(record, as_of):
    dates = []
    for field in ("source_published_at", "source_updated_at"):
        value = record.get(field)
        if value is None or value == "":
            dates.append(None)
            continue
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            dates.append(parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc))
        except (ValueError, TypeError, AttributeError):
            return "Invalid", "A recorded source date is invalid.", False
    published, updated = dates
    if any(date and date > as_of for date in dates) or (published and updated and updated < published):
        return "Inconsistent", "Source dates are future-dated or update precedes publication.", False
    latest = updated or published
    if latest is None:
        return "Unknown", "No source date is recorded; generation time is not source freshness.", True
    age = (as_of - latest).days
    if age > FRESH_DAYS:
        return "Older", f"Latest recorded source date is {age} days old (policy window: {FRESH_DAYS} days).", True
    return "Recent", f"Latest recorded source date is {age} days old (policy window: {FRESH_DAYS} days).", True


def build_decision_support(output, context, source_record_ids, *, as_of=None):
    """Return up to three distinct cited options, plus explicit exclusions.

    Known severity dominates relevance. Confidence/freshness never add ranking
    points. Unknown severity remains unranked and cannot be recommended first.
    All findings retain their full citation sets, including multi-record claims.
    """
    as_of = as_of or datetime.now(timezone.utc)
    if as_of.tzinfo is None:
        raise ValueError("as_of must be timezone-aware")
    as_of = as_of.astimezone(timezone.utc)
    result = {
        "policy_version": POLICY_VERSION, "confidence_version": CONFIDENCE_VERSION, "assessed_at": as_of.isoformat(),
        "options": [], "recommendation_id": None, "notices": [], "excluded": [],
        "source_links": {},
    }
    records = context.get("records") if isinstance(context, dict) else None
    if not isinstance(records, list) or not records:
        result["notices"].append("No recommendation: the saved evidence set is empty or invalid.")
        return result
    ids = [r.get("record_id") if isinstance(r, dict) else None for r in records]
    if (any(type(i) is not int or i <= 0 for i in ids)
            or len(set(ids)) != len(ids) or source_record_ids != ids):
        result["notices"].append("No recommendation: source IDs are invalid, duplicated, or inconsistent with the saved generation metadata.")
        return result
    try:
        validated = validate_generated_output(output, context).data
    except (SummaryOutputError, TypeError, AttributeError):
        result["notices"].append("No recommendation: the saved A5 output could not be validated against its evidence.")
        return result

    result["source_links"] = {r["record_id"]: safe_source_url(r.get("source_url")) for r in records}

    retrieval = context.get("retrieval", {})
    retrieval = retrieval if isinstance(retrieval, dict) else {}
    query = process_query(_text(retrieval.get("query")))
    # Original scores were not persisted by A5. The original relative relevance
    # order is available only for relevance-sorted snapshots with a saved query.
    original_order = retrieval.get("sort") == "relevance" and not query.is_empty
    candidates = []
    for index, record in enumerate(records):
        record_id = record["record_id"]
        findings = [f for f in validated["key_findings"] if record_id in f["supporting_record_ids"]]
        if not findings or not _text(record.get("name")) or not _text(record.get("description")):
            result["excluded"].append(f"Source #{record_id}: needs a cited A5 finding, name, and description before it can be an option.")
            continue
        severity = _text(record.get("severity")).casefold()
        severity_value = SEVERITY_ORDER.get(severity)
        freshness, freshness_reason, consistent = _freshness(record, as_of)
        url = safe_source_url(record.get("source_url"))
        missing = [field for field in ("name", "description", "category", "mitigation") if not _text(record.get(field))]
        issues = []
        if severity_value is None:
            issues.append("Severity is unknown or unsupported; no severity value was inferred.")
        if missing:
            issues.append("Missing required evidence fields: " + ", ".join(missing) + ".")
        if record.get("truncated_fields"):
            issues.append("Evidence fields were truncated in the A5 snapshot.")
        if not consistent:
            issues.append(freshness_reason)
        if not url:
            issues.append("No usable original source URL; traceability is limited to the saved record and citations.")
        if freshness != "Recent":
            issues.append(freshness_reason)
        low = (severity_value is None or bool(missing) or bool(record.get("truncated_fields"))
               or not consistent or (not url and freshness != "Recent"))
        confidence = "Low" if low else ("High" if url and freshness == "Recent" else "Medium")
        if original_order:
            relevance = len(records) - index
            relevance_label = f"Saved relevance position {index + 1} within this snapshot; original numeric score unavailable."
        elif not query.is_empty:
            projected = {**record, "id": record_id}
            relevance = relevance_score(projected, query)
            relevance_label = f"Snapshot relevance score {relevance}; recomputed with existing search rules on redacted/truncated fields."
        else:
            relevance = 0
            relevance_label = "Search relevance unavailable; saved evidence order breaks severity ties."
        candidates.append({
            "record_id": record_id, "name": record["name"],
            "severity": severity.title() if severity_value else "Unknown",
            "severity_value": severity_value, "relevance": relevance,
            "relevance_label": relevance_label, "findings": findings,
            "mitigation": _text(record.get("mitigation")), "source_url": url,
            "confidence": confidence, "confidence_reasons": issues or ["Citations and source URL are traceable; required fields are complete, dates consistent and recent. No factual entailment check was performed."],
            "freshness": freshness, "freshness_reason": freshness_reason,
            "eligible": severity_value is not None and consistent,
            "snapshot_position": index,
        })
    candidates.sort(key=lambda item: (
        not item["eligible"], -(item["severity_value"] or 0),
        -item["relevance"], item["snapshot_position"],
    ))
    options = candidates[:3]
    if options and options[0]["eligible"]:
        result["recommendation_id"] = options[0]["record_id"]
    else:
        result["notices"].append("No first-investigation recommendation: no supported option has known severity and consistent source dates. Resolve the evidence gaps first.")
    for position, option in enumerate(options):
        option["recommended"] = option["record_id"] == result["recommendation_id"]
        option["position"] = position + 1
        option["reason"] = (
            f"Source #{option['record_id']} appears because validated A5 findings cite it. "
            + (f"Documented {option['severity']} severity is the primary priority factor; search relevance breaks severity ties."
               if option["eligible"] else "This option is unranked for investigation until unknown severity or inconsistent dates are resolved.")
        )
        top = options[0]
        option["tradeoff"] = "Applicability to your systems and organizational exposure are unverified; search matching does not establish either."
        if option["eligible"] and top["eligible"] and option is not top:
            if option["severity_value"] < top["severity_value"] and option["relevance"] > top["relevance"]:
                option["tradeoff"] += " This option better matches the request, but the first option has higher documented severity. Review applicability before choosing."
            elif option["severity_value"] == top["severity_value"]:
                option["tradeoff"] += " Severity is tied with the first option; relevance then saved order determine display position."
            else:
                option["tradeoff"] += " It follows the first option because its documented severity is lower."
    result["options"] = options
    if len(options) < 3:
        result["notices"].append(f"Only {len(options)} supported threat option(s) are available; three require three distinct cited records with names and descriptions. No alternatives were fabricated.")
    result["notices"].append("This queue uses the saved A5 evidence snapshot, not current threat records or live advisories. It does not establish exploitation or affected systems.")
    if retrieval.get("covers_subset"):
        result["notices"].append("The A5 snapshot covers only a subset of retrieved matches; this is not a recommendation across all search results.")
    result["notices"].extend(validated["limitations"])
    return result
