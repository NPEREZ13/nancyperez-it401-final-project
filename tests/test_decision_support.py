"""Policy tests use saved artifacts only, with no Flask app or provider."""

from copy import deepcopy
from datetime import datetime, timezone

import pytest

from services.decision_support import build_decision_support


NOW = datetime(2026, 11, 29, tzinfo=timezone.utc)


def record(record_id, severity="High", **changes):
    return {
        "record_id": record_id, "name": f"Phishing {record_id}",
        "description": "A recorded login lure.", "severity": severity,
        "category": "Phishing", "mitigation": "Require documented MFA.",
        "source_url": f"https://example.org/threat/{record_id}",
        "source_published_at": "2026-11-01", "source_updated_at": None,
        "truncated_fields": [], **changes,
    }


def artifacts(records, **retrieval):
    context = {
        "records": records,
        "retrieval": {"query": "phishing", "sort": "relevance", **retrieval},
        "limitations": [],
    }
    output = {
        "summary": "Several recorded threats need review.",
        "key_findings": [{"finding": f"Recorded finding for threat {r['record_id']}.",
                          "supporting_record_ids": [r["record_id"]]} for r in records],
        "limitations": [],
    }
    return output, context, [r["record_id"] for r in records]


def decide(records, **retrieval):
    return build_decision_support(*artifacts(records, **retrieval), as_of=NOW)


def test_severity_dominates_relevance_and_explains_better_matching_alternative():
    result = decide([record(1, "Low"), record(2, "Critical"), record(3, "High"), record(4)])
    assert result["recommendation_id"] == 2
    assert [o["record_id"] for o in result["options"]] == [2, 3, 4]
    result = decide([record(1, "Low"), record(2, "Critical"), record(3, "Info")])
    assert "better matches the request" in result["options"][1]["tradeoff"]
    assert "exposure are unverified" in result["options"][0]["tradeoff"]


def test_same_severity_reuses_saved_relevance_order_even_if_names_would_sort_differently():
    result = decide([record(8, name="Z phishing"), record(2, name="phishing")])
    assert result["recommendation_id"] == 8
    assert "Saved relevance position 1" in result["options"][0]["relevance_label"]
    assert "Severity is tied" in result["options"][1]["tradeoff"]


def test_alphabetical_snapshot_recomputes_existing_relevance_with_correct_id_field():
    result = decide([record(1, name="A phishing"), record(2, name="phishing")], sort="alphabetical")
    assert result["recommendation_id"] == 2
    assert "recomputed" in result["options"][0]["relevance_label"]


def test_no_query_uses_saved_order_for_ties():
    result = decide([record(3), record(1)], query="")
    assert result["recommendation_id"] == 3
    assert "unavailable" in result["options"][0]["relevance_label"]


@pytest.mark.parametrize("severity", [None, "", "urgent", 7])
def test_unknown_severity_never_inferred_or_recommended(severity):
    result = decide([record(1, severity)])
    assert result["recommendation_id"] is None
    option = result["options"][0]
    assert option["severity"] == "Unknown"
    assert option["severity_value"] is None
    assert option["confidence"] == "Low"


def test_known_severity_precedes_unknown_without_hiding_unknown_alternative():
    result = decide([record(1, None), record(2, "Info")])
    assert result["recommendation_id"] == 2
    assert result["options"][1]["record_id"] == 1
    assert not result["options"][1]["eligible"]


@pytest.mark.parametrize("count", [1, 2, 3, 5])
def test_distinct_supported_alternatives_and_honest_shortfall(count):
    result = decide([record(i + 1) for i in range(count)])
    assert len(result["options"]) == min(count, 3)
    assert len({o["record_id"] for o in result["options"]}) == min(count, 3)
    assert any("No alternatives were fabricated" in n for n in result["notices"]) == (count < 3)


def test_uncited_record_excluded_and_multisource_finding_keeps_all_citations():
    output, context, ids = artifacts([record(1), record(2), record(3)])
    output["key_findings"] = [{"finding": "A joint observation.", "supporting_record_ids": [1, 2]}]
    result = build_decision_support(output, context, ids, as_of=NOW)
    assert [o["record_id"] for o in result["options"]] == [1, 2]
    assert result["options"][0]["findings"][0]["supporting_record_ids"] == [1, 2]
    assert "#3" in result["excluded"][0]


@pytest.mark.parametrize("changes,expected", [
    ({}, "High"),
    ({"source_url": None}, "Medium"),
    ({"source_published_at": None}, "Medium"),
    ({"source_published_at": "2020-01-01"}, "Medium"),
    ({"source_url": None, "source_published_at": None}, "Low"),
    ({"category": ""}, "Low"),
    ({"mitigation": None}, "Low"),
    ({"truncated_fields": ["description"]}, "Low"),
])
def test_confidence_rubric_does_not_change_severity_priority(changes, expected):
    result = decide([record(1, "Critical", **changes), record(2, "Low")])
    assert result["options"][0]["confidence"] == expected
    assert result["recommendation_id"] == 1


@pytest.mark.parametrize("changes,status", [
    ({"source_published_at": None}, "Unknown"),
    ({"source_published_at": "2020-01-01"}, "Older"),
    ({"source_published_at": "2026-08-31"}, "Recent"),
    ({"source_published_at": "2026-08-30"}, "Older"),
    ({"source_published_at": "not-a-date"}, "Invalid"),
    ({"source_published_at": "2026-12-01"}, "Inconsistent"),
    ({"source_updated_at": "2026-10-01"}, "Inconsistent"),
    ({"source_published_at": "2020-01-01", "source_updated_at": "2026-11-20T00:00:00Z"}, "Recent"),
])
def test_freshness_uses_source_dates_and_never_generation_time(changes, status):
    result = decide([record(1, **changes)])
    assert result["options"][0]["freshness"] == status
    assert (result["recommendation_id"] is None) == (status in ("Invalid", "Inconsistent"))


@pytest.mark.parametrize("url", ["javascript:alert(1)", "data:text/html,test", "https://user:password@example.org", "https://[", None])
def test_unsafe_or_missing_urls_are_not_links(url):
    result = decide([record(1, source_url=url)])
    assert result["options"][0]["source_url"] is None
    assert result["source_links"][1] is None
    assert result["options"][0]["confidence"] == "Medium"


def test_inputs_metadata_and_mitigation_are_unchanged_and_subset_is_disclosed():
    args = artifacts([record(1, mitigation="Only the stored guidance.")], covers_subset=True)
    original = deepcopy(args)
    result = build_decision_support(*args, as_of=NOW)
    assert args == original
    assert result["options"][0]["mitigation"] == "Only the stored guidance."
    assert result["source_links"][1] == "https://example.org/threat/1"
    assert any("subset" in n for n in result["notices"])


@pytest.mark.parametrize("change", ["duplicate", "metadata", "invalid_id", "citation", "output", "empty"])
def test_invalid_artifacts_fail_closed(change):
    output, context, ids = artifacts([record(1), record(2)])
    if change == "duplicate":
        context["records"][1]["record_id"] = 1
    elif change == "metadata":
        ids = [999]
    elif change == "invalid_id":
        context["records"][0]["record_id"] = True
    elif change == "citation":
        output["key_findings"][0]["supporting_record_ids"] = [999]
    elif change == "output":
        output = {"summary": "Incomplete"}
    else:
        context["records"] = []
    result = build_decision_support(output, context, ids, as_of=NOW)
    assert result["recommendation_id"] is None
    assert result["options"] == []
    assert "No recommendation" in result["notices"][0]


def test_missing_name_or_description_prevents_option():
    result = decide([record(1, name=None), record(2, description=" ")])
    assert result["options"] == []
    assert len(result["excluded"]) == 2
