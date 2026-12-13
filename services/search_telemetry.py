"""Record minimal, owner-scoped search activity with a separate transaction."""

from datetime import timedelta

import click
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from models import SearchEvent, db, utc_now
from services.categories import CATEGORY_OPTIONS
from services.records import owned_query


RETENTION_DAYS = 30
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info", "Unknown")
CATEGORIES = (*CATEGORY_OPTIONS, "IP Reputation")


def filter_label(value, labels):
    if not value:
        return None
    return next((label for label in labels if label.casefold() == value.casefold()), "Custom filter")


def record_search_event(owner, event_type, context, duration_ms):
    pagination = context["pagination"]
    filters = {
        "severity": filter_label(context["selected_severity"], SEVERITIES),
        "category": filter_label(context["selected_category"], CATEGORIES),
    }
    with Session(db.engine) as writer, writer.begin():
        writer.add(SearchEvent(
            owner_sub=owner, event_type=event_type, filters_json=filters,
            sort_order=context["selected_sort"], page_number=pagination.page,
            result_count=pagination.total, duration_ms=duration_ms,
        ))


def recent_search_events(owner):
    return db.session.scalars(owned_query(SearchEvent, owner).where(
        SearchEvent.created_at_utc >= utc_now() - timedelta(days=RETENTION_DAYS),
    ).order_by(SearchEvent.created_at_utc.desc(), SearchEvent.id.desc()).limit(50)).all()


def register_search_retention(app):
    @app.cli.command("purge-search-activity")
    @click.option("--apply", is_flag=True, help="Delete eligible events. The default shows the count.")
    def purge_search_activity(apply):
        """Purge search activity older than 30 days across this database."""
        expired = SearchEvent.created_at_utc < utc_now() - timedelta(days=RETENTION_DAYS)
        try:
            if apply:
                count = db.session.execute(db.delete(SearchEvent).where(expired)).rowcount
                db.session.commit()
            else:
                count = db.session.scalar(db.select(db.func.count()).select_from(SearchEvent).where(expired))
        except SQLAlchemyError:
            db.session.rollback()
            raise click.ClickException("Search activity retention operation failed.") from None
        click.echo(f"{'Deleted' if apply else 'Eligible for deletion'}: {count}.")
