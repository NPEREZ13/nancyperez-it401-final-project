"""Apply the versioned additive SQL outside application startup."""

from pathlib import Path

import click
from sqlalchemy import inspect
from sqlalchemy.exc import SQLAlchemyError

from config import BASE_DIR
from models import UserThreat, db


def apply_sql(connection, filename):
    content = (Path(BASE_DIR) / "migrations" / filename).read_text(encoding="utf-8")
    sql = "\n".join(line for line in content.splitlines() if not line.lstrip().startswith("--"))
    for statement in sql.split(";"):
        if statement.strip():
            connection.exec_driver_sql(statement)


def register_final_upgrade(app):
    @app.cli.command("upgrade-final")
    def upgrade_final():
        """Provision A5, A6, and final project additions on an existing MySQL database."""
        if db.engine.dialect.name != "mysql":
            raise click.ClickException("This upgrade targets MySQL only.")
        try:
            with db.engine.begin() as connection:
                schema = inspect(connection)
                if not all(schema.has_table(table) for table in ("user_threats", "profile_devices")):
                    raise click.ClickException("Provision the existing threat and device tables first using docs/schema.sql.")
                columns = {column["name"] for column in schema.get_columns("user_threats")}
                expected = {column.name for column in UserThreat.__table__.columns if column.name.startswith("source_")}
                matching = expected & columns
                unique_keys = {tuple(key["column_names"]) for key in schema.get_unique_constraints("user_threats")}
                has_source_key = ("owner_sub", "source_provider", "source_external_id") in unique_keys
                if (matching or has_source_key) and (matching != expected or not has_source_key):
                    raise click.ClickException("Found a partial threat provenance schema. Review it before continuing.")
                apply_sql(connection, "20261122_01_add_stored_intelligence.sql")
                apply_sql(connection, "20261129_01_add_decision_support.sql")
                if not matching:
                    apply_sql(connection, "20261207_01_add_threat_provenance.sql")
                apply_sql(connection, "20261207_02_add_search_events.sql")
        except SQLAlchemyError:
            raise click.ClickException("MySQL upgrade did not finish. Inspect the additive tables and columns before rerunning.") from None
        click.echo("MySQL final project schema is ready.")
