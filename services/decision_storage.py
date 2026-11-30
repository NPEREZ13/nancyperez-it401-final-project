"""Owner-scoped A6 persistence and transactional decisions/telemetry.

Every write locks the session on MySQL. Unique constraints also protect against
retries and concurrent creation. No A5 row or original threat is modified.
"""

from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone

from sqlalchemy.exc import IntegrityError

from models import (
    DecisionOption, DecisionSession, DecisionTelemetry, StoredIntelligence,
    UserDecision, db, utc_now,
)
from services.decision_support import CONFIDENCE_VERSION, POLICY_VERSION, build_decision_support
from services.records import owned_query


class DecisionNotFound(LookupError):
    pass


class DecisionInputError(ValueError):
    pass


@contextmanager
def _transaction():
    try:
        yield
        db.session.commit()
    except Exception:
        db.session.rollback()
        raise


def find_session(session_id, owner, *, lock=False):
    statement = db.select(DecisionSession).join(
        StoredIntelligence, DecisionSession.summary_id == StoredIntelligence.id,
    ).where(DecisionSession.id == session_id, StoredIntelligence.owner_sub == owner)
    if lock:
        statement = statement.with_for_update()
    row = db.session.scalar(statement) if owner else None
    if row is None:
        raise DecisionNotFound()
    return row


def _options(session_id):
    return db.session.scalars(db.select(DecisionOption).where(
        DecisionOption.session_id == session_id,
    ).order_by(DecisionOption.display_rank)).all()


def get_or_create_session(summary_id, owner):
    """One frozen assessment per summary/strategy/rubric, reused on refresh."""
    stored = db.session.scalar(owned_query(StoredIntelligence, owner).where(
        StoredIntelligence.id == summary_id,
    )) if owner else None
    if stored is None:
        raise DecisionNotFound()
    key_query = db.select(DecisionSession).where(
        DecisionSession.summary_id == summary_id,
        DecisionSession.strategy_version == POLICY_VERSION,
        DecisionSession.confidence_version == CONFIDENCE_VERSION,
    )
    existing = db.session.scalar(key_query)
    if existing:
        return existing
    assessment = build_decision_support(
        stored.generated_output, stored.context_snapshot, stored.source_record_ids,
    )
    envelope = {key: deepcopy(value) for key, value in assessment.items() if key != "options"}
    row = DecisionSession(
        summary_id=stored.id, user_request=stored.user_request,
        strategy_version=POLICY_VERSION, confidence_version=CONFIDENCE_VERSION,
        assessment_snapshot=envelope,
        created_at_utc=datetime.fromisoformat(assessment["assessed_at"]).astimezone(timezone.utc).replace(tzinfo=None),
    )
    try:
        with _transaction():
            db.session.add(row)
            db.session.flush()
            for option in assessment["options"]:
                db.session.add(DecisionOption(
                    session_id=row.id, source_record_id=option["record_id"],
                    role="primary" if option["recommended"] else "alternative",
                    display_rank=option["position"], explanation=option["reason"],
                    ranking_factors={field: option[field] for field in (
                        "severity", "severity_value", "relevance", "relevance_label", "eligible", "snapshot_position",
                    )},
                    evidence_references=deepcopy(option["findings"]),
                    confidence=option["confidence"], confidence_reasons=deepcopy(option["confidence_reasons"]),
                    displayed_snapshot=deepcopy(option),
                ))
    except IntegrityError:
        # A competing request may have committed the same generation/policy.
        existing = db.session.scalar(key_query)
        if existing is None:
            raise
        return existing
    return row


def presented_assessment(row):
    """Render the stored assessment, never recompute its factors or confidence."""
    assessment = deepcopy(row.assessment_snapshot)
    assessment["source_links"] = {int(key): value for key, value in assessment.get("source_links", {}).items()}
    assessment["options"] = []
    for option in _options(row.id):
        snapshot = deepcopy(option.displayed_snapshot)
        snapshot["option_id"] = option.id
        assessment["options"].append(snapshot)
    return assessment


def saved_decision(session_id):
    return db.session.scalar(db.select(UserDecision).where(UserDecision.session_id == session_id))


def _event(session_id, kind, *, option=None, payload=None):
    key = f"{kind}:{option.id if option is not None else 'session'}"
    if not db.session.scalar(db.select(DecisionTelemetry.id).where(
        DecisionTelemetry.session_id == session_id, DecisionTelemetry.event_key == key,
    )):
        db.session.add(DecisionTelemetry(
            session_id=session_id, option_id=option.id if option is not None else None,
            event_type=kind, event_key=key, payload=payload or {},
        ))


def _option(session_id, option_id):
    if type(option_id) is not int or not 1 <= option_id <= 2**64 - 1:
        raise DecisionInputError("Choose a presented option.")
    option = db.session.scalar(db.select(DecisionOption).where(
        DecisionOption.session_id == session_id, DecisionOption.id == option_id,
    ))
    if option is None:
        raise DecisionInputError("The selected option does not belong to this decision session.")
    return option


def record_display(session_id, owner, option_id):
    """Browser visibility acknowledgement, not a server-render/page-load proxy."""
    with _transaction():
        find_session(session_id, owner, lock=True)
        option = _option(session_id, option_id)
        _event(session_id, "confidence_displayed", option=option, payload={
            "confidence": option.confidence, "source_record_id": option.source_record_id,
            "signal": "browser_visibility_acknowledgement",
        })
        if option.role == "primary":
            _event(session_id, "recommendation_displayed", option=option, payload={
                "source_record_id": option.source_record_id, "confidence": option.confidence,
                "signal": "browser_visibility_acknowledgement",
            })


def _feedback(rating, comment):
    if rating in (None, ""):
        rating = None
    elif type(rating) is int and 1 <= rating <= 5:
        pass
    elif isinstance(rating, str) and rating in ("1", "2", "3", "4", "5"):
        rating = int(rating)
    else:
        raise DecisionInputError("Usefulness must be 1–5 or left blank.")
    if comment is None:
        comment = ""
    if not isinstance(comment, str) or len(comment.strip()) > 2000:
        raise DecisionInputError("Comment must be text of at most 2,000 characters.")
    return rating, comment.strip() or None


def _apply_feedback(row, rating, comment):
    if rating is None and comment is None:
        return
    if row.feedback_at_utc is not None:
        if row.rating == rating and row.comment == comment:
            return
        raise DecisionInputError("Feedback was already saved for this decision.")
    row.rating, row.comment, row.feedback_at_utc = rating, comment, utc_now()
    _event(row.session_id, "feedback_submitted", payload={"has_rating": rating is not None, "has_comment": comment is not None})
    if rating is not None:
        _event(row.session_id, "rating_submitted", payload={"rating": rating, "scale": "usefulness-1-to-5-v1"})


def submit_decision(session_id, owner, *, action, option_id=None, rating=None, comment=None):
    rating, comment = _feedback(rating, comment)
    with _transaction():
        find_session(session_id, owner, lock=True)
        if action not in ("accept", "reject", "select-alternative"):
            raise DecisionInputError("Choose accept, reject, or select an alternative.")
        if action == "reject":
            if option_id is not None:
                raise DecisionInputError("Reject does not select an option.")
            option = None
        else:
            option = _option(session_id, option_id)
            expected = "primary" if action == "accept" else "alternative"
            if option.role != expected:
                raise DecisionInputError("Accept selects the primary recommendation; select-alternative selects an alternative.")
        row = saved_decision(session_id)
        if row is not None:
            if row.action != action or row.selected_option_id != option_id:
                raise DecisionInputError("A decision was already recorded for this session.")
            # A repeated decision POST is a no-op; late feedback has its own endpoint.
            if rating is not None or comment is not None:
                if row.rating != rating or row.comment != comment:
                    raise DecisionInputError("Decision already saved. Use the optional feedback form.")
            return row
        row = UserDecision(session_id=session_id, action=action, selected_option_id=option_id)
        db.session.add(row)
        _event(session_id, "decision_submitted", option=option, payload={"action": action})
        if action == "select-alternative":
            _event(session_id, "alternative_selected", option=option, payload={"source_record_id": option.source_record_id})
        _apply_feedback(row, rating, comment)
    return row


def submit_feedback(session_id, owner, *, rating=None, comment=None):
    rating, comment = _feedback(rating, comment)
    with _transaction():
        find_session(session_id, owner, lock=True)
        row = saved_decision(session_id)
        if row is None:
            raise DecisionInputError("Record a decision before submitting feedback.")
        _apply_feedback(row, rating, comment)
    return row
