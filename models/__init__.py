"""Mappings for the existing Aiven tables. No startup DDL is performed."""

from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.dialects import mysql

db = SQLAlchemy()

record_id = db.BigInteger().with_variant(mysql.BIGINT(unsigned=True), "mysql").with_variant(db.Integer(), "sqlite")
owner_type = db.String(255).with_variant(mysql.VARCHAR(255, charset="ascii", collation="ascii_bin"), "mysql")
utc_timestamp = db.DateTime().with_variant(mysql.DATETIME(fsp=6), "mysql")


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class UserThreat(db.Model):
    __tablename__ = "user_threats"
    __table_args__ = (
        db.Index("idx_threats_owner", "owner_sub"),
        db.UniqueConstraint("owner_sub", "source_provider", "source_external_id", name="uq_threat_owner_source"),
    )

    id = db.Column(record_id, primary_key=True, autoincrement=True)
    owner_sub = db.Column(owner_type, nullable=False)
    name = db.Column(db.String(120), nullable=False)
    severity = db.Column(db.String(10), nullable=False)
    category = db.Column(db.String(80), nullable=False)
    description = db.Column(db.Text, nullable=False)
    mitigation = db.Column(db.Text, nullable=False)
    source_provider = db.Column(db.String(64))
    source_url = db.Column(db.String(512))
    source_external_id = db.Column(db.String(80))
    source_published_at = db.Column(utc_timestamp)
    source_updated_at = db.Column(utc_timestamp)
    source_acquired_at = db.Column(utc_timestamp)
    source_edited_at = db.Column(utc_timestamp)

    def to_dict(self):
        values = {key: getattr(self, key) for key in (
            "id", "name", "severity", "category", "description", "mitigation"
        )}
        if self.source_provider:
            for field in ("source_provider", "source_url", "source_external_id"):
                values[field] = getattr(self, field)
            for field in ("source_published_at", "source_updated_at", "source_acquired_at", "source_edited_at"):
                timestamp = getattr(self, field)
                values[field] = timestamp.replace(tzinfo=timezone.utc).isoformat() if timestamp else None
        return values

    def apply_edits(self, values):
        if self.source_provider and any(getattr(self, key) != value for key, value in values.items()):
            self.source_edited_at = utc_now()
        for key, value in values.items():
            setattr(self, key, value)


class ProfileDevice(db.Model):
    __tablename__ = "profile_devices"
    __table_args__ = (db.Index("idx_devices_owner", "owner_sub"),)

    id = db.Column(record_id, primary_key=True, autoincrement=True)
    owner_sub = db.Column(owner_type, nullable=False)
    name = db.Column(db.String(80), nullable=False)
    ip_address = db.Column(db.String(45), nullable=False)
    result_json = db.Column(db.JSON(none_as_null=True))
    checked_at = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, nullable=False, server_default=db.func.current_timestamp())

    def to_dict(self):
        return {
            "id": self.id, "name": self.name, "ip_address": self.ip_address,
            "result_json": self.result_json,
            "checked_at": self.checked_at.isoformat() if self.checked_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class StoredIntelligence(db.Model):
    """Auditable output from one completed threat-summarization generation."""

    __tablename__ = "stored_intelligence"
    __table_args__ = (
        db.Index("idx_intelligence_owner_generated", "owner_sub", "generated_at_utc"),
    )

    id = db.Column(record_id, primary_key=True, autoincrement=True)
    owner_sub = db.Column(owner_type, nullable=False)
    user_request = db.Column(db.Text, nullable=False)
    generated_output = db.Column(db.JSON(none_as_null=True), nullable=False)
    prompt_version = db.Column(db.String(64), nullable=False)
    model_identifier = db.Column(db.String(160), nullable=False)
    generated_at_utc = db.Column(
        db.DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc).replace(tzinfo=None),
    )
    source_record_ids = db.Column(db.JSON(none_as_null=True), nullable=False)
    context_snapshot = db.Column(db.JSON(none_as_null=True), nullable=False)

    def to_dict(self):
        return {
            "id": self.id,
            "user_request": self.user_request,
            "generated_output": self.generated_output,
            "prompt_version": self.prompt_version,
            "model_identifier": self.model_identifier,
            "generated_at_utc": (
                self.generated_at_utc.replace(tzinfo=timezone.utc).isoformat()
                if self.generated_at_utc else None
            ),
            "source_record_ids": self.source_record_ids,
            "context_snapshot": self.context_snapshot,
        }


class SearchEvent(db.Model):
    __tablename__ = "search_events"
    __table_args__ = (
        db.Index("idx_search_owner_created", "owner_sub", "created_at_utc"),
        db.Index("idx_search_created", "created_at_utc"),
        db.CheckConstraint("event_type IN ('submission', 'pagination')", name="ck_search_event_type"),
    )

    id = db.Column(record_id, primary_key=True, autoincrement=True)
    owner_sub = db.Column(owner_type, nullable=False)
    event_type = db.Column(db.String(16), nullable=False)
    filters_json = db.Column(db.JSON(none_as_null=True), nullable=False)
    sort_order = db.Column(db.String(16), nullable=False)
    page_number = db.Column(db.Integer, nullable=False)
    result_count = db.Column(db.Integer, nullable=False)
    duration_ms = db.Column(db.Integer, nullable=False)
    created_at_utc = db.Column(utc_timestamp, nullable=False, default=utc_now)


class DecisionSession(db.Model):
    __tablename__ = "decision_sessions"
    __table_args__ = (
        db.UniqueConstraint("summary_id", "strategy_version", "confidence_version", name="uq_decision_generation_policy"),
        {"mysql_engine": "InnoDB"},
    )

    id = db.Column(record_id, primary_key=True, autoincrement=True)
    summary_id = db.Column(record_id, db.ForeignKey("stored_intelligence.id", ondelete="RESTRICT"), nullable=False)
    user_request = db.Column(db.Text, nullable=False)
    strategy_version = db.Column(db.String(64), nullable=False)
    confidence_version = db.Column(db.String(64), nullable=False)
    created_at_utc = db.Column(utc_timestamp, nullable=False, default=utc_now)
    # A6 envelope only. A5 context and generation metadata stay in the FK target.
    assessment_snapshot = db.Column(db.JSON(none_as_null=True), nullable=False)


class DecisionOption(db.Model):
    __tablename__ = "decision_options"
    __table_args__ = (
        db.UniqueConstraint("session_id", "id", name="uq_option_session_id"),
        db.UniqueConstraint("session_id", "display_rank", name="uq_option_rank"),
        db.UniqueConstraint("session_id", "source_record_id", name="uq_option_source"),
        db.CheckConstraint("role IN ('primary', 'alternative')", name="ck_option_role"),
        db.CheckConstraint("display_rank BETWEEN 1 AND 3", name="ck_option_rank"),
        db.CheckConstraint("confidence IN ('High', 'Medium', 'Low')", name="ck_option_confidence"),
        {"mysql_engine": "InnoDB"},
    )

    id = db.Column(record_id, primary_key=True, autoincrement=True)
    session_id = db.Column(record_id, db.ForeignKey("decision_sessions.id", ondelete="RESTRICT"), nullable=False)
    # Logical historical ID: deliberately no FK to mutable/deletable UserThreat.
    source_record_id = db.Column(record_id, nullable=False)
    role = db.Column(db.String(16), nullable=False)
    display_rank = db.Column(db.Integer, nullable=False)
    explanation = db.Column(db.Text, nullable=False)
    ranking_factors = db.Column(db.JSON(none_as_null=True), nullable=False)
    evidence_references = db.Column(db.JSON(none_as_null=True), nullable=False)
    confidence = db.Column(db.String(6), nullable=False)
    confidence_reasons = db.Column(db.JSON(none_as_null=True), nullable=False)
    displayed_snapshot = db.Column(db.JSON(none_as_null=True), nullable=False)


class UserDecision(db.Model):
    __tablename__ = "user_decisions"
    __table_args__ = (
        db.UniqueConstraint("session_id", name="uq_user_decision_session"),
        db.ForeignKeyConstraint(["session_id", "selected_option_id"],
                                ["decision_options.session_id", "decision_options.id"],
                                name="fk_decision_selected_option", ondelete="RESTRICT"),
        db.CheckConstraint("action IN ('accept', 'reject', 'select-alternative')", name="ck_decision_action"),
        db.CheckConstraint("(action = 'reject' AND selected_option_id IS NULL) OR (action IN ('accept', 'select-alternative') AND selected_option_id IS NOT NULL)", name="ck_decision_selection"),
        db.CheckConstraint("rating IS NULL OR rating BETWEEN 1 AND 5", name="ck_decision_rating"),
        {"mysql_engine": "InnoDB"},
    )

    id = db.Column(record_id, primary_key=True, autoincrement=True)
    session_id = db.Column(record_id, db.ForeignKey("decision_sessions.id", ondelete="RESTRICT"), nullable=False)
    selected_option_id = db.Column(record_id)
    action = db.Column(db.String(24), nullable=False)
    rating = db.Column(db.Integer)
    comment = db.Column(db.Text)
    created_at_utc = db.Column(utc_timestamp, nullable=False, default=utc_now)
    feedback_at_utc = db.Column(utc_timestamp)


class DecisionTelemetry(db.Model):
    __tablename__ = "decision_telemetry"
    __table_args__ = (
        db.UniqueConstraint("session_id", "event_key", name="uq_decision_event"),
        db.ForeignKeyConstraint(["session_id", "option_id"],
                                ["decision_options.session_id", "decision_options.id"],
                                name="fk_telemetry_option", ondelete="RESTRICT"),
        db.CheckConstraint("event_type IN ('recommendation_displayed', 'confidence_displayed', 'alternative_selected', 'decision_submitted', 'feedback_submitted', 'rating_submitted')", name="ck_decision_event_type"),
        {"mysql_engine": "InnoDB"},
    )

    id = db.Column(record_id, primary_key=True, autoincrement=True)
    session_id = db.Column(record_id, db.ForeignKey("decision_sessions.id", ondelete="RESTRICT"), nullable=False)
    option_id = db.Column(record_id)
    event_key = db.Column(db.String(96), nullable=False)
    event_type = db.Column(db.String(32), nullable=False)
    payload = db.Column(db.JSON(none_as_null=True), nullable=False)
    created_at_utc = db.Column(utc_timestamp, nullable=False, default=utc_now)
