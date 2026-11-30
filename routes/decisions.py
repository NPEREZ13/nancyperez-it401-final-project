"""Authenticated A6 session views, decisions, optional feedback and display acks."""

import secrets

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, session, url_for
from sqlalchemy.exc import SQLAlchemyError

from models import DecisionOption, DecisionSession, StoredIntelligence, UserDecision, db
from services.decision_storage import (
    DecisionInputError, DecisionNotFound, find_session, record_display,
    presented_assessment, saved_decision, submit_decision, submit_feedback,
)
from services.records import current_owner


decisions = Blueprint("decisions", __name__, url_prefix="/decisions")


def ensure_decision_csrf():
    session.setdefault("decision_csrf", secrets.token_urlsafe(32))


@decisions.before_request
def protect():
    if not current_owner():
        abort(401)
    if request.method == "POST":
        supplied = request.headers.get("X-CSRF-Token", "") if request.is_json else request.form.get("csrf_token", "")
        expected = session.get("decision_csrf")
        if (request.headers.get("Sec-Fetch-Site") == "cross-site" or not expected
                or not supplied.isascii() or not secrets.compare_digest(supplied, expected)):
            abort(400)


@decisions.errorhandler(DecisionNotFound)
def not_found(error):
    return "Decision session not found.", 404


@decisions.errorhandler(SQLAlchemyError)
def database_unavailable(error):
    db.session.rollback()
    current_app.logger.error("Decision database operation failed (%s)", type(error).__name__)
    if request.endpoint == "decisions.display":
        return {"error": "Display acknowledgement could not be saved."}, 503
    session_id = (request.view_args or {}).get("session_id")
    operation = {"decisions.decide": "Decision", "decisions.feedback": "Feedback"}.get(request.endpoint)
    return render_template(
        "decision_unavailable.html", operation=operation,
        retry_url=url_for("decisions.detail", session_id=session_id) if session_id else url_for("decisions.history"),
        unsaved_comment=request.form.get("comment", "")[:2000] if operation else "",
    ), 503


@decisions.errorhandler(DecisionInputError)
def invalid_input(error):
    session_id = (request.view_args or {}).get("session_id")
    if session_id and not request.is_json:
        row = find_session(session_id, current_owner())
        return render_decision(row, error=str(error)), 400
    return str(error), 400


@decisions.get("")
def history():
    records = db.session.execute(
        db.select(DecisionSession, UserDecision, DecisionOption)
        .join(StoredIntelligence, DecisionSession.summary_id == StoredIntelligence.id)
        .outerjoin(UserDecision, UserDecision.session_id == DecisionSession.id)
        .outerjoin(DecisionOption, DecisionOption.id == UserDecision.selected_option_id)
        .where(StoredIntelligence.owner_sub == current_owner())
        .order_by(DecisionSession.created_at_utc.desc(), DecisionSession.id.desc())
    ).all()
    return render_template("decision_history.html", records=records)


@decisions.get("/<int:session_id>")
def detail(session_id):
    row = find_session(session_id, current_owner())
    return render_decision(row)


def render_decision(row, error=None):
    ensure_decision_csrf()
    stored = db.session.get(StoredIntelligence, row.summary_id)
    context = dict(stored.context_snapshot) if isinstance(stored.context_snapshot, dict) else {}
    records = context.get("records")
    context["records"] = [r for r in records if isinstance(r, dict) and type(r.get("record_id")) is int] if isinstance(records, list) else []
    retrieval = context.get("retrieval")
    retrieval = retrieval if isinstance(retrieval, dict) else {}
    context["retrieval"] = retrieval
    decision = presented_assessment(row)
    return render_template(
        "decision_detail.html", stored=stored, decision_session=row,
        decision=decision, context=context, retrieval=retrieval,
        safe_source_links=decision["source_links"],
        evidence_by_id={r["record_id"]: r for r in context.get("records", [])},
        output=stored.generated_output, user_decision=saved_decision(row.id),
        results_url=url_for("explore", tab="search", **{
            key: retrieval.get(key, default) for key, default in (
                ("q", retrieval.get("query", "")), ("severity", ""), ("category", ""),
                ("sort", "relevance"), ("page", 1),
            )
        }),
        error=error, form_values=request.form if error else {},
    )


@decisions.get("/<int:session_id>/evidence/<int:record_id>")
def evidence(session_id, record_id):
    row = find_session(session_id, current_owner())
    stored = db.session.get(StoredIntelligence, row.summary_id)
    record = next((r for r in stored.context_snapshot.get("records", []) if r["record_id"] == record_id), None)
    if record is None:
        abort(404)
    # Original links use the already sanitized frozen assessment, not raw URLs.
    source_url = row.assessment_snapshot.get("source_links", {}).get(str(record_id))
    return render_template("decision_evidence.html", record=record, source_url=source_url,
                           stored=stored, decision_session=row)


@decisions.post("/<int:session_id>/display")
def display(session_id):
    if not request.is_json:
        abort(415)
    payload = request.get_json()
    if not isinstance(payload, dict) or set(payload) != {"option_id"}:
        abort(400)
    record_display(session_id, current_owner(), payload["option_id"])
    return "", 204


@decisions.post("/<int:session_id>/decision")
def decide(session_id):
    if set(request.form) - {"csrf_token", "choice", "rating", "comment"}:
        abort(400)
    choice = request.form.get("choice", "")
    if choice == "reject":
        action, option_id = "reject", None
    else:
        parts = choice.split(":")
        if (len(parts) != 2 or parts[0] not in ("accept", "select-alternative")
                or not 1 <= len(parts[1]) <= 20 or not parts[1].isascii() or not parts[1].isdigit()):
            raise DecisionInputError("Choose an investigation option or reject the recommendation.")
        action, option_id = parts[0], int(parts[1])
    submit_decision(session_id, current_owner(), action=action, option_id=option_id,
                    rating=request.form.get("rating"), comment=request.form.get("comment"))
    flash("Decision saved.", "success")
    return redirect(url_for("decisions.detail", session_id=session_id), code=303)


@decisions.post("/<int:session_id>/feedback")
def feedback(session_id):
    if set(request.form) - {"csrf_token", "rating", "comment"}:
        abort(400)
    submit_feedback(session_id, current_owner(), rating=request.form.get("rating"), comment=request.form.get("comment"))
    if request.form.get("rating", "").strip() or request.form.get("comment", "").strip():
        flash("Feedback saved.", "success")
    else:
        flash("Feedback skipped. No rating or comment was recorded.", "info")
    return redirect(url_for("decisions.detail", session_id=session_id), code=303)
