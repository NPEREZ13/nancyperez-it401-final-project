"""Persistence, enforced FK integrity, ownership, rollback and HTTP workflow."""

from copy import deepcopy
from unittest.mock import patch

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from models import DecisionOption, DecisionSession, DecisionTelemetry, StoredIntelligence, UserDecision, db
from services.decision_storage import (
    DecisionInputError, DecisionNotFound, get_or_create_session, presented_assessment,
    record_display, submit_decision, submit_feedback,
)
from tests.test_database import app, client
from tests.test_decision_support import artifacts, record


@pytest.fixture(autouse=True)
def enforce_foreign_keys(app):
    with app.app_context():
        db.session.execute(text("PRAGMA foreign_keys=ON"))
        db.session.commit()
        assert db.session.scalar(text("PRAGMA foreign_keys")) == 1


def seed(owner="Owner-A", *, unknown=False):
    output, context, ids = artifacts([record(1, None if unknown else "High"), record(2, None if unknown else "Low"), record(3, None if unknown else "Info")])
    row = StoredIntelligence(
        owner_sub=owner, user_request="Review recorded threats",
        generated_output=output, context_snapshot=context, source_record_ids=ids,
        prompt_version="a5-threat-summary-v1", model_identifier="fixture-model",
    )
    db.session.add(row)
    db.session.commit()
    return row


def options(row):
    return db.session.scalars(db.select(DecisionOption).where(DecisionOption.session_id == row.id).order_by(DecisionOption.display_rank)).all()


def events(session_id):
    return db.session.scalars(db.select(DecisionTelemetry).where(DecisionTelemetry.session_id == session_id)).all()


def count(model):
    return db.session.scalar(db.select(db.func.count()).select_from(model))


def test_session_reuses_a5_reference_and_freezes_versioned_options_on_refresh(app):
    with app.app_context():
        summary = seed()
        original_a5 = deepcopy(summary.to_dict())
        row = get_or_create_session(summary.id, "Owner-A")
        original = presented_assessment(row)
        assert row.summary_id == summary.id
        assert row.user_request == summary.user_request
        assert row.strategy_version == "a6-investigation-v1"
        assert row.confidence_version == "a6-evidence-confidence-v1"
        assert row.created_at_utc is not None
        assert "records" not in row.assessment_snapshot
        assert "options" not in row.assessment_snapshot
        with patch("services.decision_storage.build_decision_support", side_effect=AssertionError("Must use frozen presentation")):
            repeated = get_or_create_session(summary.id, "Owner-A")
            assert repeated.id == row.id
            assert presented_assessment(repeated) == original
        assert count(DecisionSession) == 1
        assert count(DecisionOption) == 3
        assert summary.to_dict() == original_a5
        for option in options(row):
            assert option.explanation == option.displayed_snapshot["reason"]
            assert option.confidence == option.displayed_snapshot["confidence"]
            assert option.ranking_factors["severity"] == option.displayed_snapshot["severity"]
            assert option.evidence_references[0]["supporting_record_ids"] == [option.source_record_id]
        # Session creation is not evidence that a recommendation was displayed.
        assert events(row.id) == []


def test_display_is_explicit_and_deduplicates_primary_and_each_confidence(app):
    with app.app_context():
        row = get_or_create_session(seed().id, "Owner-A")
        primary, alternative, _ = options(row)
        for _ in range(2):
            record_display(row.id, "Owner-A", primary.id)
            record_display(row.id, "Owner-A", alternative.id)
        recorded = events(row.id)
        assert len(recorded) == 3
        assert [e.event_type for e in recorded].count("recommendation_displayed") == 1
        assert [e.event_type for e in recorded].count("confidence_displayed") == 2
        for event in recorded:
            assert event.created_at_utc is not None
            assert event.payload["signal"] == "browser_visibility_acknowledgement"
            assert event.payload["confidence"] in ("High", "Medium", "Low")


@pytest.mark.parametrize("action,position", [("accept", 0), ("select-alternative", 1), ("reject", None)])
def test_actions_are_distinct_and_duplicate_posts_are_noops(app, action, position):
    with app.app_context():
        row = get_or_create_session(seed().id, "Owner-A")
        selected = options(row)[position].id if position is not None else None
        first = submit_decision(row.id, "Owner-A", action=action, option_id=selected)
        repeated = submit_decision(row.id, "Owner-A", action=action, option_id=selected)
        assert first.id == repeated.id
        assert first.action == action
        assert first.selected_option_id == selected
        assert first.rating is None and first.comment is None and first.feedback_at_utc is None
        kinds = [e.event_type for e in events(row.id)]
        assert kinds.count("decision_submitted") == 1
        assert ("alternative_selected" in kinds) == (action == "select-alternative")
        assert "rating_submitted" not in kinds
        assert "recommendation_displayed" not in kinds
        assert count(UserDecision) == 1


@pytest.mark.parametrize("action,position", [("accept", 1), ("select-alternative", 0), ("reject", 0), ("invented", None), ("accept", None)])
def test_invalid_action_selection_combinations_are_rejected(app, action, position):
    with app.app_context():
        row = get_or_create_session(seed().id, "Owner-A")
        selected = options(row)[position].id if position is not None else None
        with pytest.raises(DecisionInputError):
            submit_decision(row.id, "Owner-A", action=action, option_id=selected)
        assert count(UserDecision) == 0
        assert events(row.id) == []


@pytest.mark.parametrize("option_id", [True, -1, 0, 2**64, "1"])
def test_invalid_option_ids_fail_validation_before_database_binding(app, option_id):
    with app.app_context():
        row = get_or_create_session(seed().id, "Owner-A")
        with pytest.raises(DecisionInputError):
            submit_decision(row.id, "Owner-A", action="accept", option_id=option_id)
        assert count(UserDecision) == 0


def test_feedback_is_optional_and_can_be_submitted_later_once(app):
    with app.app_context():
        row = get_or_create_session(seed().id, "Owner-A")
        decision = submit_decision(row.id, "Owner-A", action="reject")
        submit_feedback(row.id, "Owner-A", rating="", comment=" ")
        assert decision.rating is None and decision.feedback_at_utc is None
        submit_feedback(row.id, "Owner-A", rating="4", comment="Helpful comparison")
        submit_feedback(row.id, "Owner-A", rating="4", comment="Helpful comparison")
        assert decision.rating == 4
        assert decision.comment == "Helpful comparison"
        assert decision.feedback_at_utc is not None
        kinds = [e.event_type for e in events(row.id)]
        assert kinds.count("feedback_submitted") == 1
        assert kinds.count("rating_submitted") == 1
        with pytest.raises(DecisionInputError):
            submit_feedback(row.id, "Owner-A", rating="1")
        assert decision.rating == 4
        with pytest.raises(DecisionInputError):
            submit_decision(row.id, "Owner-A", action="accept", option_id=options(row)[0].id)


def test_comment_only_feedback_keeps_rating_null_and_does_not_log_comment_text(app):
    with app.app_context():
        row = get_or_create_session(seed().id, "Owner-A")
        decision = submit_decision(row.id, "Owner-A", action="reject", comment="Private analyst comment")
        assert decision.rating is None
        assert decision.feedback_at_utc is not None
        assert "rating_submitted" not in [e.event_type for e in events(row.id)]
        assert all("Private analyst comment" not in str(e.payload) for e in events(row.id))


@pytest.mark.parametrize("rating,comment", [(0, None), (6, None), (True, None), ("4.0", None), (None, "x" * 2001), (None, [])])
def test_invalid_feedback_does_not_partially_save_decision(app, rating, comment):
    with app.app_context():
        row = get_or_create_session(seed().id, "Owner-A")
        with pytest.raises(DecisionInputError):
            submit_decision(row.id, "Owner-A", action="reject", rating=rating, comment=comment)
        assert count(UserDecision) == 0
        assert events(row.id) == []


def test_selected_option_is_session_scoped_in_service_and_database(app):
    with app.app_context():
        first = get_or_create_session(seed().id, "Owner-A")
        second = get_or_create_session(seed().id, "Owner-A")
        foreign_option = options(second)[0]
        first_id, foreign_id = first.id, foreign_option.id
        with pytest.raises(DecisionInputError):
            submit_decision(first_id, "Owner-A", action="accept", option_id=foreign_id)
        with pytest.raises(DecisionInputError):
            record_display(first_id, "Owner-A", foreign_id)
        db.session.add(UserDecision(session_id=first_id, selected_option_id=foreign_id, action="accept"))
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()
        assert count(UserDecision) == 0
        db.session.add(DecisionTelemetry(session_id=first_id, option_id=foreign_id, event_type="confidence_displayed", event_key="invalid", payload={}))
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()
        assert count(DecisionTelemetry) == 0


def test_a5_foreign_key_preserves_history_and_database_checks_rating(app):
    with app.app_context():
        summary = seed()
        row = get_or_create_session(summary.id, "Owner-A")
        db.session.delete(summary)
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()
        db.session.add(UserDecision(session_id=row.id, action="reject", rating=9))
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()


def test_unknown_severity_session_has_no_primary_but_can_be_rejected(app):
    with app.app_context():
        row = get_or_create_session(seed(unknown=True).id, "Owner-A")
        assert all(o.role == "alternative" for o in options(row))
        assert presented_assessment(row)["recommendation_id"] is None
        decision = submit_decision(row.id, "Owner-A", action="reject")
        assert decision.selected_option_id is None


@pytest.mark.parametrize("operation", ["create", "decision", "display", "feedback"])
def test_database_failure_rolls_back_all_rows_and_events_and_allows_retry(app, operation):
    with app.app_context():
        summary = seed()
        if operation == "create":
            call = lambda: get_or_create_session(summary.id, "Owner-A")
        else:
            row = get_or_create_session(summary.id, "Owner-A")
            primary = options(row)[0]
            if operation == "decision":
                call = lambda: submit_decision(row.id, "Owner-A", action="accept", option_id=primary.id, rating=5)
            elif operation == "display":
                call = lambda: record_display(row.id, "Owner-A", primary.id)
            else:
                submit_decision(row.id, "Owner-A", action="reject")
                call = lambda: submit_feedback(row.id, "Owner-A", rating=5)
        before = {model: count(model) for model in (DecisionSession, DecisionOption, UserDecision, DecisionTelemetry)}
        with patch.object(db.session, "commit", side_effect=SQLAlchemyError("private connection details")):
            with pytest.raises(SQLAlchemyError):
                call()
        assert {model: count(model) for model in before} == before
        if operation == "feedback":
            decision = db.session.scalar(db.select(UserDecision))
            assert decision.rating is None and decision.feedback_at_utc is None
        call()  # Rolled-back failures do not consume a decision or display slot.


def open_session(app, client):
    with app.app_context():
        summary_id = seed().id
    response = client.get(f"/summaries/{summary_id}")
    assert response.status_code == 200
    with app.app_context():
        row = db.session.scalar(db.select(DecisionSession).where(DecisionSession.summary_id == summary_id))
        session_id, option_ids = row.id, [o.id for o in options(row)]
    assert client.get(f"/decisions/{session_id}").status_code == 200
    with client.session_transaction() as browser:
        token = browser["decision_csrf"]
    return session_id, option_ids, token, summary_id


def test_http_workflow_csrf_refresh_and_optional_feedback(app, client):
    session_id, option_ids, token, summary_id = open_session(app, client)
    base = f"/decisions/{session_id}"
    assert client.post(base + "/decision", data={"choice": "reject"}).status_code == 400
    assert client.post(base + "/display", json={"option_id": option_ids[0]}).status_code == 400
    for _ in range(2):
        assert client.post(base + "/display", json={"option_id": option_ids[0]}, headers={"X-CSRF-Token": token}).status_code == 204
        assert client.get(f"/summaries/{summary_id}").status_code == 200
    payload = {"csrf_token": token, "choice": f"select-alternative:{option_ids[1]}", "rating": ""}
    for _ in range(2):
        assert client.post(base + "/decision", data=payload).status_code == 303
    response = client.get(base)
    assert b"Saved action: select-alternative" in response.data
    assert b"Save optional feedback" in response.data
    feedback = {"csrf_token": token, "rating": "", "comment": "<script>feedback</script>"}
    assert client.post(base + "/feedback", data=feedback).status_code == 303
    response = client.get(base)
    assert b"Not rated" in response.data
    assert b"&lt;script&gt;feedback&lt;/script&gt;" in response.data
    with app.app_context():
        assert count(DecisionSession) == 1
        assert count(UserDecision) == 1
        kinds = [e.event_type for e in events(session_id)]
        assert len(kinds) == 5
        assert "rating_submitted" not in kinds


def test_other_owners_anonymous_and_request_supplied_owner_cannot_access(app, client):
    session_id, ids, token, summary_id = open_session(app, client)
    base = f"/decisions/{session_id}"
    other = app.test_client()
    with other.session_transaction() as browser:
        browser["owner_sub"] = "owner-a"  # Case sensitive identity.
        browser["decision_csrf"] = "other-token"
    assert other.get(base).status_code == 404
    assert other.get(f"/summaries/{summary_id}").status_code == 404
    assert other.post(base + "/decision", data={"csrf_token": "other-token", "choice": "reject"}).status_code == 404
    assert other.post(base + "/feedback", data={"csrf_token": "other-token", "rating": "5"}).status_code == 404
    assert other.post(base + "/display", json={"option_id": ids[0]}, headers={"X-CSRF-Token": "other-token"}).status_code == 404
    assert app.test_client().get(base).status_code == 401
    assert client.post(base + "/decision", data={"csrf_token": token, "choice": "reject", "owner_sub": "someone"}).status_code == 400


def test_a5_page_survives_a6_save_failure_and_http_failures_are_safe(app, client):
    with app.app_context():
        summary_id = seed().id
    with patch("routes.summaries.get_or_create_session", side_effect=SQLAlchemyError("private credentials")):
        response = client.get(f"/summaries/{summary_id}")
    assert response.status_code == 200
    assert b"Your A5 summary is preserved" in response.data
    assert b"private credentials" not in response.data
    assert b"Several recorded threats need review" in response.data
    session_id, ids, token, _ = open_session(app, client)
    with patch("services.decision_storage.db.session.commit", side_effect=SQLAlchemyError("private credentials")):
        response = client.post(f"/decisions/{session_id}/decision", data={"csrf_token": token, "choice": "reject"})
    assert response.status_code == 503
    assert b"private credentials" not in response.data
    with app.app_context():
        assert count(UserDecision) == 0


def test_workspace_import_moves_access_with_a5_owner_without_copying_decisions(app, client):
    workspace = "browser:" + "a" * 32
    with app.app_context():
        summary = seed(owner=workspace)
        summary_id = summary.id
        row = get_or_create_session(summary.id, workspace)
        session_id = row.id
        submit_decision(session_id, workspace, action="reject")
    with client.session_transaction() as browser:
        browser["workspace_owner_sub"] = workspace
        browser["user"] = {"sub": "Owner-A", "email": "test@example.com"}
        browser["profile_csrf"] = "profile-token"
    assert client.post("/profile/import-workspace", data={"csrf_token": "profile-token"}).status_code == 302
    assert client.get(f"/decisions/{session_id}").status_code == 200
    with app.app_context():
        with pytest.raises(DecisionNotFound):
            get_or_create_session(summary_id, workspace)
        assert count(UserDecision) == 1
