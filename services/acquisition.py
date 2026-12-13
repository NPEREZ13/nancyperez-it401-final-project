"""Operator imports into the existing account-scoped threat collection."""

import click
from flask import current_app
from sqlalchemy.exc import SQLAlchemyError

from models import UserThreat, db, utc_now
from services.data_breaches import acquire_breaches
from services.rapidapi_intelligence import acquire_ip
from services.records import PUBLIC_DEMO_OWNER, owned_query
from services.source_http import AcquisitionError
from services.threat_storage import owner_write_lock


def validate_destination(owner):
    if (not owner or owner == PUBLIC_DEMO_OWNER or owner.startswith("browser:") or len(owner) > 255
            or owner != owner.strip() or not owner.isascii() or not owner.isprintable()):
        raise ValueError("Supply the Google account subject for the destination account.")


def persist_acquisition(owner, records, *, apply):
    validate_destination(owner)
    if not records:
        return 0, 0
    inserted = skipped = 0
    with owner_write_lock(owner):
        try:
            for values in records:
                existing = db.session.scalar(owned_query(UserThreat, owner).with_only_columns(UserThreat.id).where(
                    UserThreat.source_provider == values["source_provider"],
                    UserThreat.source_external_id == values["source_external_id"],
                ))
                if existing is not None:
                    skipped += 1
                    continue
                db.session.add(UserThreat(owner_sub=owner, severity="Unknown", mitigation="",
                                          source_acquired_at=utc_now(), **values))
                inserted += 1
            if apply:
                db.session.commit()
            else:
                db.session.rollback()
        except SQLAlchemyError:
            db.session.rollback()
            raise
    return inserted, skipped


def register_acquisition_command(app):
    @app.cli.command("acquire-threats")
    @click.argument("source", type=click.Choice(["wikipedia", "rapidapi"]))
    @click.option("--owner-sub", required=True, help="Google account subject from Search activity on that account.")
    @click.option("--limit", type=click.IntRange(1, 25), help="Maximum Wikipedia rows (default 20).")
    @click.option("--ip", help="One public unicast IP address for RapidAPI.")
    @click.option("--apply", is_flag=True, help="Commit new rows. The default previews and rolls back.")
    def acquire_threats(source, owner_sub, limit, ip, apply):
        """Import Wikipedia breach records or a public-IP reputation observation."""
        try:
            # Validate the destination before making an external request.
            validate_destination(owner_sub)
            if source == "wikipedia":
                if ip:
                    raise ValueError("Use --ip only with rapidapi.")
                records = acquire_breaches(current_app.config.get("WIKIMEDIA_CONTACT"), limit or 20)
            else:
                if not ip or limit is not None:
                    raise ValueError("RapidAPI requires --ip and accepts no --limit.")
                records = acquire_ip(ip, current_app.config.get("RAPIDAPI_KEY"))
            inserted, skipped = persist_acquisition(owner_sub, records, apply=apply)
        except SQLAlchemyError:
            raise click.ClickException("Acquisition database operation failed. Check the schema and try again.") from None
        except (AcquisitionError, ValueError) as error:
            raise click.ClickException(str(error)) from None
        click.echo(f"{'Imported' if apply else 'Preview'}: {inserted}; skipped duplicates: {skipped}.")
        if not records:
            click.echo("Provider returned no reputation signals to save.")
