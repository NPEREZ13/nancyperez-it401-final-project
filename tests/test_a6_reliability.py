"""Outage/recovery checks on isolated SQLite, with external AI calls blocked."""

from copy import deepcopy
from unittest.mock import patch

import pytest
import requests
from sqlalchemy.exc import SQLAlchemyError

from models import DecisionOption, DecisionSession, DecisionTelemetry, StoredIntelligence, UserDecision, db
from services.ai_service import AiService
from tests.test_database import app, client
from tests.test_decision_storage import count, events, open_session, seed
from tests.test_summary_ui import _payload, _seed, _tokens


@pytest.fixture(autouse=True)
def isolated_and_no_external_ai(app, monkeypatch):
    assert app.config["TESTING"]
    with app.app_context():
        assert db.engine.url.get_backend_name() == "sqlite"
    def forbidden(*args, **kwargs):
        raise AssertionError("An automated reliability test attempted an external AI call")
    monkeypatch.setattr(requests, "post", forbidden)


def test_provider_outage_preserves_search_browse_cached_summaries_and_sessions(app, client):
    session_id, options, token, summary_id = open_session(app, client)
    _seed(app)
    with app.app_context():
        before = deepcopy(db.session.get(StoredIntelligence, summary_id).to_dict())
        before_count = count(StoredIntelligence)
    app.extensions["summary_generator"] = AiService(api_key="fixture-key", model="fixture-model")
    _, csrf, submission = _tokens(client)
    with patch("requests.post", side_effect=requests.ConnectionError("private provider details")) as provider:
        failure = client.post("/summaries/generate", data=_payload(csrf, submission), follow_redirects=True)
        assert failure.status_code == 200
        assert b"could not complete" in failure.data
        assert b"New summary generated and saved" not in failure.data
        assert b"private provider details" not in failure.data
        assert b"Cloud phishing alert" in failure.data
        assert b"View saved summaries" in failure.data
        assert b"View saved decision sessions" in failure.data
        for path in ("/explore", "/explore?tab=search&q=phishing", "/summaries", "/decisions"):
            assert client.get(path).status_code == 200
        summary = client.get(f"/summaries/{summary_id}")
        assert b"cached generation" in summary.data
        review = client.get(f"/decisions/{session_id}")
        assert b"cached presentation" in review.data
        assert b"not newly generated or refreshed" in review.data
        assert client.get(f"/decisions/{session_id}/evidence/1").status_code == 200
        assert client.post(f"/decisions/{session_id}/decision", data={
            "csrf_token": token, "choice": f"accept:{options[0]}",
        }).status_code == 303
        assert provider.call_count == 1  # Only the explicit new-generation POST.
    with app.app_context():
        assert count(StoredIntelligence) == before_count
        assert db.session.get(StoredIntelligence, summary_id).to_dict() == before
        assert count(UserDecision) == 1


def test_entire_decision_workflow_reuses_a5_without_external_http_or_generation(app, client):
    with app.app_context():
        summary_id = seed().id
    with patch("requests.sessions.Session.request", side_effect=AssertionError("No external threat-data or AI HTTP calls")), patch.object(
        app.extensions["summary_generator"], "generate_summary", side_effect=AssertionError("Reuse A5; do not generate again"),
    ):
        assert client.get(f"/summaries/{summary_id}").status_code == 200
        with app.app_context():
            session_id = db.session.scalar(db.select(DecisionSession.id))
            alternative = db.session.scalar(db.select(DecisionOption).where(
                DecisionOption.session_id == session_id, DecisionOption.role == "alternative",
            ).order_by(DecisionOption.display_rank))
            option_id, source_id = alternative.id, alternative.source_record_id
        base = f"/decisions/{session_id}"
        assert client.get(base).status_code == 200
        with client.session_transaction() as browser:
            token = browser["decision_csrf"]
        assert client.get(base + f"/evidence/{source_id}").status_code == 200
        assert client.post(base + "/display", json={"option_id": option_id}, headers={"X-CSRF-Token": token}).status_code == 204
        response = client.post(base + "/decision", data={
            "csrf_token": token, "choice": f"select-alternative:{option_id}",
            "rating": "4", "comment": "Compare saved evidence only.",
        }, follow_redirects=True)
        assert response.status_code == 200
        assert b"Your investigation choice has been saved" in response.data
        assert client.get("/decisions").status_code == 200
        assert client.get("/summaries").status_code == 200
    with app.app_context():
        assert count(StoredIntelligence) == 1
        saved = db.session.scalar(db.select(UserDecision))
        assert saved.action == "select-alternative" and saved.selected_option_id == option_id
        assert saved.rating == 4 and saved.comment == "Compare saved evidence only."


@pytest.mark.parametrize("operation", ["decision", "feedback"])
def test_failed_save_has_no_success_or_submission_events_and_can_be_retried(app, client, operation):
    session_id, _, token, _ = open_session(app, client)
    base = f"/decisions/{session_id}"
    if operation == "feedback":
        assert client.post(base + "/decision", data={"csrf_token": token, "choice": "reject"}).status_code == 303
        client.get(base)  # Consume the previous decision-success flash.
    payload = {"csrf_token": token, "rating": "4", "comment": "<script>keep this comment</script>"}
    if operation == "decision":
        payload["choice"] = "reject"
    with app.app_context():
        before_counts = (count(UserDecision), count(DecisionTelemetry))
    with patch("services.decision_storage.db.session.commit", side_effect=SQLAlchemyError("private database details")):
        response = client.post(base + "/" + operation, data=payload)
    assert response.status_code == 503
    assert f"{operation.title()} save failed".encode() in response.data
    assert b"could not confirm" in response.data
    assert b"Feedback saved" not in response.data
    assert b"Decision saved" not in response.data
    assert b"private database details" not in response.data
    assert b"&lt;script&gt;keep this comment&lt;/script&gt;" in response.data
    assert b"Return to search" in response.data and b"Check saved session status" in response.data
    with app.app_context():
        assert (count(UserDecision), count(DecisionTelemetry)) == before_counts
        if operation == "feedback":
            saved = db.session.scalar(db.select(UserDecision))
            assert saved.rating is None and saved.feedback_at_utc is None
    assert client.get(base).status_code == 200
    assert client.post(base + "/" + operation, data=payload).status_code == 303
    with app.app_context():
        saved = db.session.scalar(db.select(UserDecision))
        assert saved.rating == 4
        assert saved.comment == "<script>keep this comment</script>"
        assert [e.event_type for e in events(session_id)].count("rating_submitted") == 1


def test_failed_display_does_not_block_decision_or_fabricate_display_events(app, client):
    session_id, option_ids, token, _ = open_session(app, client)
    base = f"/decisions/{session_id}"
    with patch("services.decision_storage.db.session.commit", side_effect=SQLAlchemyError("private details")):
        response = client.post(base + "/display", json={"option_id": option_ids[0]}, headers={"X-CSRF-Token": token})
    assert response.status_code == 503
    assert "could not be saved" in response.json["error"]
    assert client.post(base + "/decision", data={"csrf_token": token, "choice": f"select-alternative:{option_ids[1]}"}).status_code == 303
    with app.app_context():
        kinds = [e.event_type for e in events(session_id)]
        assert sorted(kinds) == ["alternative_selected", "decision_submitted"]
        assert all(e.option_id == option_ids[1] for e in events(session_id))
    for _ in range(2):
        assert client.post(base + "/display", json={"option_id": option_ids[0]}, headers={"X-CSRF-Token": token}).status_code == 204
    with app.app_context():
        assert count(DecisionTelemetry) == 4
        assert next(e for e in events(session_id) if e.event_type == "recommendation_displayed").option_id == option_ids[0]


def test_decision_read_failure_and_a6_save_failure_leave_search_and_a5_usable(app, client):
    session_id, _, _, summary_id = open_session(app, client)
    _seed(app)
    with patch("routes.decisions.find_session", side_effect=SQLAlchemyError("private data")):
        response = client.get(f"/decisions/{session_id}")
        assert response.status_code == 503 and b"Return to search" in response.data
        assert b"private data" not in response.data
        assert client.get("/explore?tab=search&q=phishing").status_code == 200
        assert client.get("/explore").status_code == 200
    with patch("routes.summaries.get_or_create_session", side_effect=SQLAlchemyError("A6 tables unavailable")):
        response = client.get(f"/summaries/{summary_id}")
        assert response.status_code == 200
        assert b"Your A5 summary is preserved" in response.data
        assert b"cached generation" in response.data
        assert b"Review investigation priorities" not in response.data
        assert client.get("/explore?tab=search&q=phishing").status_code == 200


@pytest.mark.parametrize("supported_count", [0, 1, 2])
def test_missing_evidence_empty_comparison_and_shortfall_are_visible(app, client, supported_count):
    with app.app_context():
        summary = seed()
        context = deepcopy(summary.context_snapshot)
        for index, record in enumerate(context["records"]):
            if index >= supported_count:
                record["description"] = ""  # Cannot support an investigation option.
        summary.context_snapshot = context
        db.session.commit()
        summary_id = summary.id
    assert client.get(f"/summaries/{summary_id}").status_code == 200
    with app.app_context():
        session_id = db.session.scalar(db.select(DecisionSession.id))
        assert count(DecisionOption) == supported_count
    response = client.get(f"/decisions/{session_id}")
    assert response.status_code == 200
    assert f"Only {supported_count} supported threat".encode() in response.data
    assert b"needs a cited A5 finding, name, and description" in response.data
    if supported_count == 0:
        assert b"No supported threats are available for comparison" in response.data
        assert b"No first-investigation recommendation" in response.data
        assert b"Accept primary recommendation" not in response.data
        assert b"Select alternative:" not in response.data
    else:
        assert response.data.count(b'<th scope="row">') == supported_count
    assert b"Reject without selecting" in response.data
    assert b"Return to search results" in response.data


def test_low_confidence_and_skipped_feedback_remain_explicit(app, client):
    with app.app_context():
        summary = seed()
        context = deepcopy(summary.context_snapshot)
        for record in context["records"]:
            record["source_url"] = record["source_published_at"] = None
        summary.context_snapshot = context
        db.session.commit()
        summary_id = summary.id
    client.get(f"/summaries/{summary_id}")
    with app.app_context():
        session_id = db.session.scalar(db.select(DecisionSession.id))
    review = client.get(f"/decisions/{session_id}")
    assert b"Low-confidence recommendation" in review.data
    assert b"No usable original source URL" in review.data
    assert b"No source date is recorded" in review.data
    with client.session_transaction() as browser:
        token = browser["decision_csrf"]
    client.post(f"/decisions/{session_id}/decision", data={"csrf_token": token, "choice": "reject"})
    response = client.post(f"/decisions/{session_id}/feedback", data={"csrf_token": token}, follow_redirects=True)
    assert b"Feedback skipped" in response.data
    assert b"Feedback saved" not in response.data
    assert b"Not rated" in response.data
    with app.app_context():
        saved = db.session.scalar(db.select(UserDecision))
        assert saved.rating is None and saved.comment is None and saved.feedback_at_utc is None
        assert [e.event_type for e in events(session_id)] == ["decision_submitted"]


@pytest.mark.parametrize("context", [None, {"records": None, "retrieval": None}])
def test_missing_stored_context_is_reported_without_breaking_a5_fallback(app, client, context):
    with app.app_context():
        summary = seed()
        summary.context_snapshot = context
        # JSON SQL NULL is prohibited; emulate damaged structure with empty dict.
        if context is None:
            summary.context_snapshot = {}
        db.session.commit()
        summary_id = summary.id
    response = client.get(f"/summaries/{summary_id}")
    assert response.status_code == 200
    assert b"failed validation" in response.data
    assert b"Review investigation priorities" not in response.data
    assert b"Back to original results" in response.data
