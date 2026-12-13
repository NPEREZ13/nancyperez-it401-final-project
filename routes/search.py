"""HTTP entry point for Explore; search behavior lives in the service layer."""

from time import perf_counter

from flask import abort, current_app, make_response, render_template, request, url_for
from sqlalchemy.exc import SQLAlchemyError

from models import db
from services.records import account_owner, current_owner
from services.search_service import prepare_explore
from services.search_telemetry import RETENTION_DAYS, recent_search_events, record_search_event


def register_search_routes(app):
    # Preserve the established endpoint name and all existing /explore links.
    app.add_url_rule("/explore", endpoint="explore", view_func=explore, methods=["GET"])
    app.add_url_rule("/search-activity", endpoint="search_activity", view_func=search_activity, methods=["GET"])


def explore():
    from routes.summaries import ensure_summary_form_tokens
    ensure_summary_form_tokens()
    owner = current_owner()
    started = perf_counter()
    context = prepare_explore(request.args, owner)
    duration_ms = round((perf_counter() - started) * 1000)
    pagination = context["pagination"]
    parameters = context.pop("page_parameters")
    if context["active_tab"] == "search":
        parameters["activity"] = "pagination"
    context["previous_url"] = url_for("explore", **parameters, page=pagination.page - 1) if pagination.page > 1 else None
    context["next_url"] = url_for("explore", **parameters, page=pagination.page + 1) if pagination.page < pagination.pages else None
    html = render_template("explore.html", **context)
    activity = request.args.get("activity")
    if owner and request.method == "GET" and context["active_tab"] == "search" and context["has_search_query"]:
        event_type = None
        if activity == "pagination" and request.args.get("page", type=int, default=0) > 0:
            event_type = "pagination"
        elif "page" not in request.args and activity in (None, "submission"):
            event_type = "submission"
        if event_type:
            try:
                db.session.remove()
                record_search_event(owner, event_type, context, duration_ms)
            except SQLAlchemyError as error:
                current_app.logger.warning("Search activity could not be saved (%s)", type(error).__name__)
    return html


def search_activity():
    owner = current_owner()
    if not owner:
        abort(401)
    response = make_response(render_template("search_activity.html", events=recent_search_events(owner),
                                             retention_days=RETENTION_DAYS, acquisition_owner=account_owner()))
    response.headers["Cache-Control"] = "private, no-store"
    return response
