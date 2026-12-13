"""Final project paths with isolated SQLite and mocked source/network data."""

import json
from datetime import timedelta
from unittest.mock import Mock

import pytest
import requests
from sqlalchemy.exc import SQLAlchemyError

from app import create_app
from models import SearchEvent, StoredIntelligence, UserDecision, UserThreat, db, utc_now
from services.acquisition import persist_acquisition
from services.ai_service import GenerationResult
from services.data_breaches import ROBOTS_URL, SOURCE_URL, acquire_breaches, parse_breach_tables
from services.rapidapi_intelligence import HOST, acquire_ip
from services.source_http import AcquisitionError, fetch_source


OWNER = "fixture-account"
OTHER = "different-account"
CONTACT = "operator@example.org"
IP = "8.8.8.8"


def breach_html(rows):
    return ("<table class='wikitable'><tr><th>Entity</th><th>Year</th><th>Records</th>"
            "<th>Organization type</th><th>Method</th></tr>" + rows + "</table>").encode()


def breach_row(entity, year="2024", affected="1,200 customers", method="hacked"):
    return f"<tr><td>{entity}</td><td>{year}</td><td>{affected}</td><td>Technology</td><td>{method}</td></tr>"


@pytest.fixture
def app():
    application = create_app(test_config={
        "TESTING": True, "SECRET_KEY": "test-only-secret", "SQLALCHEMY_DATABASE_URI": "sqlite://",
        "WIKIMEDIA_CONTACT": CONTACT, "RAPIDAPI_KEY": "test-only-key",
    })
    with application.app_context():
        db.create_all()
    return application


def login(client, owner):
    with client.session_transaction() as session:
        session.clear()
        if owner.startswith("browser:"):
            session["workspace_owner_sub"] = owner
        else:
            session["user"] = {"sub": owner}


def response(body=b"", status=200, content_type="application/json", **headers):
    result = requests.Response()
    result.status_code = status
    result.headers.update({"Content-Type": content_type, **headers})
    result._content = body
    result._content_consumed = True
    return result


def test_wikipedia_validates_rows_and_uses_stable_identity():
    first = breach_row('Example <sup class="reference">[10]</sup> Company')
    rows = first + first + breach_row("Bad date", "2024/2025") + breach_row("?")
    rows += breach_row("Ambiguous entity") + breach_row("Ambiguous entity", affected="2,900")
    record, = parse_breach_tables(breach_html(rows), 20)
    corrected, = parse_breach_tables(breach_html(breach_row("Example Company", affected="2,000")), 20)
    assert record["name"] == "Example Company (2024)"
    assert "1,200 customers" in record["description"]
    assert record["source_external_id"] == corrected["source_external_id"]
    assert record["source_url"] == SOURCE_URL and "severity" not in record and "mitigation" not in record


def test_wikipedia_keeps_count_units_and_ignores_storage_volumes():
    rows = breach_row("Storage volume", affected="150 GB data") + breach_row("Simple count", affected="2.5 million accounts")
    stored_count, volume = parse_breach_tables(breach_html(rows), 2)
    assert "2.5 million accounts" in stored_count["description"]
    assert "Reported count" not in volume["description"]


@pytest.mark.parametrize("html", [b"<h1>Unexpected HTML</h1>", breach_html(breach_row("Unknown", "?"))])
def test_wikipedia_rejects_unusable_html(html):
    with pytest.raises(AcquisitionError, match="no usable breach"):
        parse_breach_tables(html, 3)


def test_wikipedia_respects_robots_and_fetch_limit(monkeypatch):
    html = breach_html(breach_row("Example A") + breach_row("Example B"))
    monkeypatch.setattr("services.data_breaches.sleep", lambda delay: None)
    get = Mock(side_effect=[response(b"User-agent: *\nDisallow: /other", content_type="text/plain"),
                            response(html, content_type="text/html")])
    monkeypatch.setattr("services.source_http.requests.get", get)
    assert len(acquire_breaches(CONTACT, 1)) == 1
    assert [call.args[0] for call in get.call_args_list] == [ROBOTS_URL, SOURCE_URL]
    assert all(call.kwargs["headers"]["User-Agent"] == f"ThreatLenseBot/1.0 ({CONTACT})"
               for call in get.call_args_list)
    get.reset_mock(side_effect=True)
    get.return_value = response(b"User-agent: *\nDisallow: /wiki/*breaches$", content_type="text/plain")
    with pytest.raises(AcquisitionError, match="disallows"):
        acquire_breaches(CONTACT, 1)
    assert get.call_count == 1
    with pytest.raises(AcquisitionError, match="WIKIMEDIA_CONTACT"):
        acquire_breaches(None, 1)
    assert get.call_count == 1


@pytest.mark.parametrize("failure, expected", [
    (requests.Timeout(), "timed out"),
    (response(status=429, **{"Retry-After": "45"}), "45 seconds"),
    (response(status=302), "HTTP 302"),
    (response(b"abc"), "size limit"),
    (response(content_type="text/html"), "content type"),
])
def test_fetch_is_bounded_and_never_retries(monkeypatch, failure, expected):
    get = Mock(side_effect=[failure])
    monkeypatch.setattr("services.source_http.requests.get", get)
    with pytest.raises(AcquisitionError, match=expected):
        fetch_source(SOURCE_URL, headers={}, media_type="application/json", max_bytes=2)
    get.assert_called_once()
    assert get.call_args.kwargs["timeout"] == (4, 8)
    assert get.call_args.kwargs["allow_redirects"] is False


def ip_payload(**overrides):
    return {"ip": IP, "security": {"threat_score": 7, "is_tor": True, "is_proxy": False,
                                    "is_anonymous": False, "is_known_attacker": False}, **overrides}


def test_rapidapi_validation_headers_and_no_positive_signals(monkeypatch):
    clean = ip_payload(security={"threat_score": 0, "is_tor": False, "is_proxy": False,
                                 "is_anonymous": False, "is_known_attacker": False})
    get = Mock(side_effect=[response(json.dumps(body).encode()) for body in (ip_payload(), clean)])
    monkeypatch.setattr("services.source_http.requests.get", get)
    with pytest.raises(AcquisitionError, match="RAPIDAPI_KEY"):
        acquire_ip(IP, "")
    with pytest.raises(ValueError, match="public"):
        acquire_ip("127.0.0.1", "test-key")
    get.assert_not_called()
    record, = acquire_ip(IP, "test-key")
    assert get.call_args.args == (f"https://{HOST}/ipgeo",)
    args = get.call_args.kwargs
    assert args["params"] == {"ip": IP, "include": "security"}
    assert args["headers"]["X-RapidAPI-Key"] == "test-key"
    assert args["headers"]["X-RapidAPI-Host"] == HOST
    assert record["source_external_id"] == f"ip:{IP}" and "Tor exit node" in record["description"]
    assert acquire_ip(IP, "test-key") == []


@pytest.mark.parametrize("body, status, expected", [
    (b"malformed", 200, "invalid IP security response"),
    (b'{"ip": "1.1.1.1"}', 200, "invalid IP security response"),
    (b'{"ip": "8.8.8.8"}', 200, "lacked security data"),
    (b'{"ip": "8.8.8.8", "security": {"threat_score": true}}', 200, "invalid IP security response"),
    (b"{}", 403, "subscription access"),
])
def test_rapidapi_rejects_bad_responses(monkeypatch, body, status, expected):
    monkeypatch.setattr("services.source_http.requests.get", Mock(return_value=response(body, status)))
    with pytest.raises(AcquisitionError, match=expected):
        acquire_ip(IP, "test-key")


def test_import_preview_duplicate_scope_and_source_outage(app, monkeypatch):
    record, = parse_breach_tables(breach_html(breach_row("Example Company")), 1)
    source = Mock(side_effect=[[record], [record], [record], [record], AcquisitionError("Source rate limit reached")])
    monkeypatch.setattr("services.acquisition.acquire_breaches", source)
    runner = app.test_cli_runner()
    args = ["acquire-threats", "wikipedia", "--owner-sub"]
    assert "Preview: 1" in runner.invoke(args=args + [OWNER]).output
    with app.app_context():
        assert not db.session.scalars(db.select(UserThreat)).all()
    assert "Imported: 1" in runner.invoke(args=args + [OWNER, "--apply"]).output
    assert "skipped duplicates: 1" in runner.invoke(args=args + [OWNER, "--apply"]).output
    assert "Imported: 1" in runner.invoke(args=args + [OTHER, "--apply"]).output
    unavailable = runner.invoke(args=args + [OWNER, "--apply"])
    assert unavailable.exit_code == 1 and "Source rate limit reached" in unavailable.output
    with app.app_context():
        rows = db.session.scalars(db.select(UserThreat)).all()
        assert len(rows) == 2 and {row.owner_sub for row in rows} == {OWNER, OTHER}
        assert all(row.severity == "Unknown" and row.mitigation == "" and row.source_acquired_at for row in rows)


def test_rapidapi_import_supports_normal_crud_without_inventing_assessment(app, monkeypatch):
    get = Mock(return_value=response(json.dumps(ip_payload()).encode()))
    monkeypatch.setattr("services.source_http.requests.get", get)
    result = app.test_cli_runner().invoke(args=["acquire-threats", "rapidapi", "--owner-sub", OWNER, "--ip", IP, "--apply"])
    assert result.exit_code == 0 and "Imported: 1" in result.output
    client = app.test_client()
    login(client, OWNER)
    assert b"JFreaks via RapidAPI" in client.get(f"/explore?q={IP}").data
    api = "/api/threats/1"
    initial = client.get(api).json
    edit = "/my-threats/1/edit"
    page = client.get(edit)
    assert b"<option selected>Unknown</option>" in page.data and b"No documented mitigation" in page.data
    with client.session_transaction() as session:
        token = session["records_csrf"]
    assert client.post(edit, data={"csrf_token": token, "name": "Reviewed IP record", "severity": "Unknown",
                                   "category": "IP Reputation", "description": initial["description"],
                                   "mitigation_choice": "undocumented"}).status_code == 302
    edited = client.get(api).json
    assert edited["source_external_id"] == f"ip:{IP}" and edited["source_acquired_at"] == initial["source_acquired_at"]
    assert edited["source_edited_at"] and edited["name"] == "Reviewed IP record"
    assert edited["severity"] == "Unknown" and edited["mitigation"] == ""
    assert client.patch(api, json={"source_provider": "untrusted"}).status_code == 400
    assert client.delete(api, json={}).status_code == 204


class FixtureGenerator:
    def generate_summary(self, package):
        return GenerationResult(
            output={"summary": "Scripted source context check.", "limitations": ["Fixture output."],
                    "key_findings": [{"finding": record["description"], "supporting_record_ids": [record["record_id"]]}
                                     for record in package["retrieved_context"]["records"]]},
            model_identifier="fixture-model",
        )


def test_acquired_threat_flows_through_search_summary_comparison_and_feedback(app):
    records = parse_breach_tables(breach_html(breach_row("Training Alpha") + breach_row("Training Beta")), 2)
    app.extensions["summary_generator"] = FixtureGenerator()
    with app.app_context():
        assert persist_acquisition(OWNER, records, apply=True) == (2, 0)
    client = app.test_client()
    login(client, OWNER)
    assert b"Training Alpha" in client.get("/explore?q=training").data
    with client.session_transaction() as session:
        form = {"q": "training", "csrf_token": session["summary_csrf"],
                "submission_token": session["summary_submission_token"]}
    summary = client.post("/summaries/generate", data=form, follow_redirects=True)
    assert summary.status_code == 200 and b"Wikipedia" in summary.data and b"entity-year:" in summary.data
    with app.app_context():
        stored = db.session.scalar(db.select(StoredIntelligence))
        assert len(stored.source_record_ids) == 2
        assert all(record["source_acquired_at"] and record["source_published_at"] is None
                   for record in stored.context_snapshot["records"])
        record_id = stored.source_record_ids[0]
    listing = client.get("/decisions/1")
    assert listing.status_code == 200 and b"no supported option has known severity" in listing.data
    assert b"CC BY-SA 4.0" in client.get(f"/decisions/1/evidence/{record_id}").data
    with client.session_transaction() as session:
        token = session["decision_csrf"]
    assert client.post("/decisions/1/decision", data={"csrf_token": token, "choice": "reject"}).status_code == 303
    assert client.post("/decisions/1/feedback", data={"csrf_token": token, "comment": "Scripted persistence check"}).status_code == 303
    assert b"Scripted persistence check" in client.get("/decisions/1").data
    with app.app_context():
        decision = db.session.scalar(db.select(UserDecision))
        assert decision.action == "reject" and decision.feedback_at_utc and decision.rating is None
    login(client, OTHER)
    assert client.get(f"/decisions/1/evidence/{record_id}").status_code == 404


def test_search_activity_is_minimal_private_and_fault_tolerant(app, monkeypatch):
    records = parse_breach_tables(breach_html("".join(breach_row(f"Training {i}") for i in range(11))), 11)
    with app.app_context():
        persist_acquisition(OWNER, records, apply=True)
    client = app.test_client()
    assert client.get("/search-activity").status_code == 401
    login(client, OWNER)
    assert client.get("/explore?q=training&severity=Unknown&category=Data+Breach&sort=alphabetical").status_code == 200
    assert client.get("/explore?q=training&page=2&activity=pagination").status_code == 200
    assert b"No matching threats" in client.get("/explore?q=sensitive&category=secret").data
    assert client.get("/explore?q=training&page=1").status_code == 200
    assert client.head("/explore?q=training").status_code == 200
    assert client.get("/explore?tab=browse").status_code == 200
    assert client.get("/explore?q=+").status_code == 200
    with app.app_context():
        submitted, paged, empty = db.session.scalars(db.select(SearchEvent).order_by(SearchEvent.id)).all()
        assert submitted.event_type == "submission" and submitted.result_count == 11 and submitted.page_number == 1
        assert submitted.filters_json == {"severity": "Unknown", "category": "Data Breach"}
        assert submitted.sort_order == "alphabetical" and submitted.duration_ms >= 0 and submitted.created_at_utc
        assert (paged.event_type, paged.page_number, paged.result_count) == ("pagination", 2, 11)
        assert empty.result_count == 0 and empty.filters_json["category"] == "Custom filter"
        empty.created_at_utc = utc_now() - timedelta(days=31)
        db.session.commit()
    history = client.get("/search-activity")
    assert b"Submission" in history.data and b"Pagination" in history.data
    assert b"Custom filter" not in history.data and b"sensitive" not in history.data and b"training" not in history.data
    assert "no-store" in history.headers["Cache-Control"]
    login(client, "browser:" + "a" * 32)
    assert b"No recent search activity" in client.get("/search-activity", query_string={"owner": OWNER}).data
    assert client.get("/explore?q=workspace-only").status_code == 200
    assert b"Submission" in client.get("/search-activity").data
    login(client, OWNER)
    monkeypatch.setattr("routes.search.record_search_event", Mock(side_effect=SQLAlchemyError("write failed")))
    assert b"Training 1" in client.get("/explore?q=Training+1").data
    runner = app.test_cli_runner()
    assert "Eligible for deletion: 1" in runner.invoke(args=["purge-search-activity"]).output
    assert "Deleted: 1" in runner.invoke(args=["purge-search-activity", "--apply"]).output
