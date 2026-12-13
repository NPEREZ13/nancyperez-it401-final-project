from unittest.mock import patch
import re

import pytest
from sqlalchemy.exc import SQLAlchemyError

from services.ai_service import AiService, AiServiceError, GenerationResult
from models import StoredIntelligence, UserThreat, db
from tests.test_database import THREAT, app, client


def _seed(app, owner="Owner-A"):
    with app.app_context():
        db.session.add_all([
            UserThreat(owner_sub=owner, **{
                **THREAT,
                "name": "Cloud phishing alert",
                "severity": "High",
                "category": "Phishing",
                "description": "Observed <script>alert('source')</script> login lure.",
            }),
            UserThreat(owner_sub=owner, **{
                **THREAT,
                "name": "Low phishing notice",
                "severity": "Low",
                "category": "Phishing",
            }),
        ])
        db.session.commit()


def _tokens(client, query="phishing", **parameters):
    response = client.get("/explore", query_string={
        "tab": "search", "q": query, **parameters,
    })
    assert response.status_code == 200
    with client.session_transaction() as session:
        return response, session["summary_csrf"], session["summary_submission_token"]


def _payload(csrf, submission, **overrides):
    return {
        "csrf_token": csrf,
        "submission_token": submission,
        "q": "phishing",
        "severity": "",
        "category": "",
        "sort": "relevance",
        "page": "1",
        **overrides,
    }


def _use_successful_generator(app):
    class GroundedGenerator:
        def generate_summary(self, prompt_package):
            records = prompt_package["retrieved_context"]["records"]
            return GenerationResult(
                output={
                    "summary": "The supplied records describe phishing activity.",
                    "key_findings": [{
                        "finding": record["description"],
                        "supporting_record_ids": [record["record_id"]],
                    } for record in records],
                    "limitations": [],
                },
                model_identifier="test-hosted-model-2026-11-01",
            )
    app.extensions["summary_generator"] = GroundedGenerator()


def test_search_action_generates_saved_escaped_summary_with_preserved_state(app, client):
    _seed(app)
    _use_successful_generator(app)
    search, csrf, submission = _tokens(
        client, severity="High", category="Phishing", sort="alphabetical",
    )
    assert b"Summarize results" in search.data
    assert b"12,000-byte context limit" in search.data
    assert b'name="severity" value="High"' in search.data

    response = client.post("/summaries/generate", data=_payload(
        csrf,
        submission,
        severity="High",
        category="Phishing",
        sort="alphabetical",
    ))

    assert response.status_code == 303
    assert "/summaries/" in response.headers["Location"]
    detail = client.get(response.headers["Location"])
    assert detail.status_code == 200
    assert b"Generated summary" in detail.data
    assert b"not an original threat record" in detail.data
    assert b"test-hosted-model-2026-11-01" in detail.data
    assert b"Key findings" in detail.data
    assert b"Supporting records" in detail.data
    assert b"View validated structured JSON" in detail.data
    assert b"<script>alert('source')</script>" not in detail.data
    assert b"&lt;script&gt;alert" in detail.data

    with app.app_context():
        stored = db.session.scalar(db.select(StoredIntelligence))
        assert stored.owner_sub == "Owner-A"
        retrieval = stored.context_snapshot["retrieval"]
        assert retrieval["query"] == "phishing"
        assert retrieval["severity"] == "High"
        assert retrieval["category"] == "Phishing"
        assert retrieval["sort"] == "alphabetical"
        assert retrieval["page"] == 1
        assert len(stored.source_record_ids) == 1
        assert stored.context_snapshot["records"][0]["severity"] == "High"

    history = client.get("/summaries")
    assert history.status_code == 200
    assert b"Summarize the current ThreatLense search results for: phishing" in history.data


def test_generation_rejects_repeated_or_browser_supplied_record_content(app, client):
    _seed(app)
    _use_successful_generator(app)
    _, csrf, submission = _tokens(client)
    payload = _payload(csrf, submission)

    first = client.post("/summaries/generate", data=payload)
    assert first.status_code == 303
    assert client.post("/summaries/generate", data=payload).status_code == 400

    _, csrf, submission = _tokens(client)
    untrusted = _payload(csrf, submission, description="Browser supplied record text")
    assert client.post("/summaries/generate", data=untrusted).status_code == 400
    with app.app_context():
        assert db.session.scalar(
            db.select(db.func.count()).select_from(StoredIntelligence)
        ) == 1


def test_generation_no_results_returns_to_same_search_without_storing(app, client):
    class MustNotBeCalled:
        def generate_summary(self, prompt_package):
            raise AssertionError("Provider must not be called for empty retrieval")

    _seed(app)
    app.extensions["summary_generator"] = MustNotBeCalled()
    _, csrf, submission = _tokens(client, query="no-such-threat", severity="High")

    response = client.post("/summaries/generate", data=_payload(
        csrf, submission, q="no-such-threat", severity="High",
    ), follow_redirects=True)

    assert response.status_code == 200
    assert b"No matching source records are available to summarize" in response.data
    assert b'name="q"' in response.data
    assert b'value="no-such-threat"' in response.data
    with app.app_context():
        assert db.session.scalar(
            db.select(db.func.count()).select_from(StoredIntelligence)
        ) == 0


def test_provider_failure_is_safe_and_does_not_store(app, client):
    class FailingGenerator:
        def generate_summary(self, prompt_package):
            raise AiServiceError("secret provider response")

    _seed(app)
    app.extensions["summary_generator"] = FailingGenerator()
    _, csrf, submission = _tokens(client)

    response = client.post(
        "/summaries/generate",
        data=_payload(csrf, submission),
        follow_redirects=True,
    )

    assert response.status_code == 200
    assert b"summary service could not complete" in response.data
    assert b"secret provider response" not in response.data
    with app.app_context():
        assert db.session.scalar(
            db.select(db.func.count()).select_from(StoredIntelligence)
        ) == 0


def test_missing_api_key_preserves_search_and_does_not_store(app, client):
    _seed(app)
    app.extensions["summary_generator"] = AiService(api_key=None, model="test-model")
    _, csrf, submission = _tokens(client)

    response = client.post(
        "/summaries/generate",
        data=_payload(csrf, submission),
        follow_redirects=True,
    )

    assert response.status_code == 200
    assert b"summarization is not configured" in response.data
    assert b"Cloud phishing alert" in response.data
    with app.app_context():
        assert db.session.scalar(
            db.select(db.func.count()).select_from(StoredIntelligence)
        ) == 0


@pytest.mark.parametrize("code,banner", [
    ("credit_balance_exhausted", b"OpenAI API account is out of credits"),
    ("insufficient_quota", b"OpenAI API quota is exhausted"),
    ("rate_limit_exceeded", b"summary service is temporarily busy"),
])
def test_http_429_shows_the_relevant_banner_and_preserves_search(app, client, code, banner):
    _seed(app)
    app.extensions["summary_generator"] = AiService("test-key", "test-model")
    _, csrf, submission = _tokens(client, category="Phishing")
    with patch("services.ai_service.requests.post") as post:
        post.return_value.status_code = 429
        post.return_value.json.return_value = {"error": {"code": code, "message": "private error"}}
        response = client.post(
            "/summaries/generate", data=_payload(csrf, submission, category="Phishing"),
            follow_redirects=True,
        )

    post.assert_called_once()
    assert response.status_code == 200
    assert banner in response.data
    assert b"Cloud phishing alert" in response.data
    assert b"private error" not in response.data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(StoredIntelligence)) == 0


def test_invalid_model_output_is_not_persisted(app, client):
    class InvalidGenerator:
        def generate_summary(self, prompt_package):
            return GenerationResult(
                output={"summary": "Missing required fields"},
                model_identifier="test-model",
            )

    _seed(app)
    app.extensions["summary_generator"] = InvalidGenerator()
    _, csrf, submission = _tokens(client)
    response = client.post(
        "/summaries/generate", data=_payload(csrf, submission), follow_redirects=True,
    )

    assert b"did not pass validation" in response.data
    with app.app_context():
        assert db.session.scalar(
            db.select(db.func.count()).select_from(StoredIntelligence)
        ) == 0


def test_database_read_failure_returns_to_search(app, client):
    _seed(app)
    _use_successful_generator(app)
    _, csrf, submission = _tokens(client)
    with patch(
        "services.summary_generation.build_summary_context",
        side_effect=SQLAlchemyError("private database detail"),
    ):
        response = client.post(
            "/summaries/generate", data=_payload(csrf, submission), follow_redirects=True,
        )

    assert b"Threat records could not be retrieved" in response.data
    assert b"Cloud phishing alert" in response.data
    assert b"private database detail" not in response.data


def test_valid_generation_save_failure_is_distinguished_and_rolled_back(app, client):
    _seed(app)
    _use_successful_generator(app)
    _, csrf, submission = _tokens(client)
    with patch(
        "services.summary_generation.store_validated_summary",
        side_effect=SQLAlchemyError("private write detail"),
    ):
        response = client.post(
            "/summaries/generate", data=_payload(csrf, submission), follow_redirects=True,
        )

    assert b"valid summary was generated but could not be saved" in response.data
    assert b"No stored result is available" in response.data
    assert b"private write detail" not in response.data
    with app.app_context():
        assert db.session.scalar(
            db.select(db.func.count()).select_from(StoredIntelligence)
        ) == 0


def test_summary_history_and_detail_are_owner_scoped(app, client):
    _seed(app)
    _use_successful_generator(app)
    _, csrf, submission = _tokens(client)
    created = client.post("/summaries/generate", data=_payload(csrf, submission))
    summary_url = created.headers["Location"]

    other = app.test_client()
    with other.session_transaction() as session:
        session["owner_sub"] = "other-owner"

    assert other.get(summary_url).status_code == 404
    assert b"Cloud phishing alert" not in other.get("/summaries").data


def test_generation_requires_valid_csrf(app, client):
    _seed(app)
    _tokens(client)

    response = client.post("/summaries/generate", data=_payload("wrong", "wrong"))

    assert response.status_code == 400


def test_decision_support_uses_saved_snapshot_without_provider_or_mutation(app, client):
    _seed(app)
    _use_successful_generator(app)
    _, csrf, submission = _tokens(client)
    created = client.post("/summaries/generate", data=_payload(csrf, submission))
    summary_url = created.headers["Location"]
    with app.app_context():
        before = db.session.scalar(db.select(StoredIntelligence)).to_dict()
        db.session.execute(db.delete(UserThreat))
        db.session.commit()
    with patch.object(app.extensions["summary_generator"], "generate_summary", side_effect=AssertionError("No new AI call")):
        response = client.get(summary_url)
        assert b"Review investigation priorities" in response.data
        response = client.get(re.search(rb'href="(/decisions/\d+)"', response.data).group(1).decode())
    assert response.status_code == 200
    assert b"Which threat should I investigate first?" in response.data
    assert b"Investigate first" in response.data
    assert b"Alternative" in response.data
    assert b"Only 2 supported threat" in response.data
    assert b"Evidence confidence" in response.data
    assert b"generation time is not source freshness" in response.data
    assert b"&lt;script&gt;alert" in response.data
    assert b"<script>alert('source')</script>" not in response.data
    assert b'href="#source-' in response.data
    with app.app_context():
        after = db.session.scalar(db.select(StoredIntelligence)).to_dict()
    assert before == after


def test_decision_panel_renders_three_supported_options_and_original_source_links(app, client):
    from tests.test_decision_support import artifacts, record

    # Synthetic saved artifact: normal threat rows do not have structured URLs.
    output, context, ids = artifacts([record(1, "Low"), record(2, "Critical"), record(3)])
    with app.app_context():
        stored = StoredIntelligence(
            owner_sub="Owner-A", user_request="Synthetic phishing review",
            generated_output=output, context_snapshot=context, source_record_ids=ids,
            prompt_version="a5-threat-summary-v1", model_identifier="fixture-model",
        )
        db.session.add(stored)
        db.session.commit()
        summary_id = stored.id
    with patch("requests.post", side_effect=AssertionError("No provider call")):
        response = client.get(f"/summaries/{summary_id}")
        response = client.get(re.search(rb'href="(/decisions/\d+)"', response.data).group(1).decode())
    assert response.status_code == 200
    panel = response.data.split(b'<section class="decision-support"', 1)[1].split(b'<section class="source-context"', 1)[0]
    assert panel.count(b"Investigate first") == 1
    assert panel.count(b">Alternative<") == 2
    assert panel.index(b'id="option-2"') < panel.index(b'id="option-3"') < panel.index(b'id="option-1"')
    for record_id in ids:
        assert f'href="#source-{record_id}"'.encode() in panel
        assert f'href="https://example.org/threat/{record_id}"'.encode() in panel
        assert f"Recorded finding for threat {record_id}.".encode() in panel
        assert f'id="source-{record_id}"'.encode() in response.data
    assert b"Require documented MFA." in panel
    assert b"better matches the request" in panel
