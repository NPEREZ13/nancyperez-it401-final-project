"""Dedicated review, comparison, evidence and saved-feedback navigation."""

from html.parser import HTMLParser
from unittest.mock import patch

from models import DecisionSession, StoredIntelligence, UserDecision, db
from tests.test_database import app, client
from tests.test_decision_storage import open_session, seed


class Links(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.ids = set()
        self.hrefs = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if "id" in attributes:
            self.ids.add(attributes["id"])
        if tag == "a" and "href" in attributes:
            self.hrefs.append(attributes["href"])


def test_summary_links_to_dedicated_comparison_and_preserves_a5(app, client):
    session_id, _, _, summary_id = open_session(app, client)
    summary = client.get(f"/summaries/{summary_id}")
    assert b"Review investigation priorities" in summary.data
    assert b'aria-label="Generation information"' in summary.data
    assert b"View validated structured JSON" in summary.data
    assert b'<table class="decision-table">' not in summary.data
    with patch("requests.post", side_effect=AssertionError("No new provider call")):
        response = client.get(f"/decisions/{session_id}")
    assert response.status_code == 200
    for text in (
        b"Investigation priorities", b"Original user request", b"Review recorded threats",
        b"3 recorded threat(s) considered", b"3 supported option(s) presented",
        b"A5 summary context", b"Recorded finding for threat 1.",
        b"Source availability and freshness", b"Evidence confidence and reason",
        b"Affected target or category", b"Existing mitigation", b"Main tradeoff or missing information",
        b"does not automatically remediate systems", b"not a scan of your systems",
        b"Accept primary recommendation", b"Select alternative", b"Reject without selecting",
        b"Usefulness (optional)", b"Comment (optional", b"Return to search results",
        b"Revise the request", b"Unknown", b"Original A5 summary",
    ):
        assert text in response.data
    assert response.data.count(b'<th scope="col">') == 8
    assert response.data.count(b'<th scope="row">') == 3
    assert b'role="region" aria-labelledby="comparison-heading"' in response.data
    assert b'tabindex="0"' in response.data
    assert b'<caption>' in response.data
    assert b'<label for="decision-rating">' in response.data
    assert b'<label for="decision-comment">' in response.data
    assert b'<label for="revised-query">' in response.data
    assert b'method="get" class="decision-revise-form"' in response.data
    assert b'name="q" value="phishing"' in response.data
    parsed = Links(response.get_data(as_text=True))
    assert all(href[1:] in parsed.ids for href in parsed.hrefs if href.startswith("#"))
    for record_id in (1, 2, 3):
        assert f"/decisions/{session_id}/evidence/{record_id}" in parsed.hrefs


def test_exact_threat_evidence_and_mitigation_are_owner_scoped(app, client):
    session_id, _, _, summary_id = open_session(app, client)
    response = client.get(f"/decisions/{session_id}/evidence/1")
    assert response.status_code == 200
    for text in (b"Threat details", b"A recorded login lure.", b"Require documented MFA.", b'id="mitigation"', b"Original source #1"):
        assert text in response.data
    assert f"/summaries/{summary_id}#source-1".encode() in response.data
    assert client.get(f"/decisions/{session_id}/evidence/999").status_code == 404
    other = app.test_client()
    with other.session_transaction() as browser:
        browser["owner_sub"] = "other-owner"
    assert other.get(f"/decisions/{session_id}/evidence/1").status_code == 404


def test_history_revisits_saved_decision_and_feedback_without_owner_leaks(app, client):
    session_id, option_ids, token, summary_id = open_session(app, client)
    with app.app_context():
        other_summary = seed("other-owner")
        other_summary.user_request = "OTHER OWNER PRIVATE REQUEST"
        db.session.commit()
    payload = {"csrf_token": token, "choice": f"accept:{option_ids[0]}", "rating": "5", "comment": "<b>Useful comparison</b>"}
    response = client.post(f"/decisions/{session_id}/decision", data=payload, follow_redirects=True)
    assert response.status_code == 200
    assert b'role="status"' in response.data
    assert b"Your investigation choice has been saved" in response.data
    assert b"Saved action: accept" in response.data
    assert b"Usefulness: 5" in response.data
    history = client.get("/decisions")
    assert history.status_code == 200
    assert f'href="/decisions/{session_id}"'.encode() in history.data
    assert f'href="/summaries/{summary_id}"'.encode() in history.data
    assert b"&lt;b&gt;Useful comparison&lt;/b&gt;" in history.data
    assert b"OTHER OWNER PRIVATE REQUEST" not in history.data
    assert b"Usefulness: 5" in history.data
    assert client.get(f"/decisions/{session_id}").status_code == 200
    anonymous = app.test_client()
    assert anonymous.get("/decisions").status_code == 401


def test_shortfall_unknown_fields_and_no_primary_controls(app, client):
    with app.app_context():
        summary = seed(unknown=True)
        context = dict(summary.context_snapshot)
        context["records"] = [dict(context["records"][0], source_url=None, source_published_at=None, mitigation=None)]
        summary.context_snapshot = context
        summary.source_record_ids = [1]
        output = dict(summary.generated_output)
        output["key_findings"] = output["key_findings"][:1]
        summary.generated_output = output
        db.session.commit()
        summary_id = summary.id
    client.get(f"/summaries/{summary_id}")
    with app.app_context():
        session_id = db.session.scalar(db.select(DecisionSession.id))
    response = client.get(f"/decisions/{session_id}")
    assert response.status_code == 200
    assert b"Only 1 supported threat" in response.data
    assert b"No first-investigation recommendation" in response.data
    assert b"Accept primary recommendation" not in response.data
    assert b"Reject without selecting" in response.data
    assert "Unknown — no URL recorded".encode() in response.data
    assert b"Unknown" in response.data


def test_invalid_post_keeps_input_escaped_and_does_not_save(app, client):
    session_id, _, token, _ = open_session(app, client)
    response = client.post(f"/decisions/{session_id}/decision", data={
        "csrf_token": token, "choice": "reject", "rating": "99", "comment": "<script>keep my comment</script>",
    })
    assert response.status_code == 400
    assert b'role="alert" id="decision-error"' in response.data
    assert b"Your decision was not changed" in response.data
    assert b"&lt;script&gt;keep my comment&lt;/script&gt;" in response.data
    assert b'value="reject" checked' in response.data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(UserDecision)) == 0


def test_invalid_a5_artifact_does_not_offer_review_action(app, client):
    with app.app_context():
        summary = seed()
        summary.source_record_ids = [999]
        db.session.commit()
        summary_id = summary.id
    response = client.get(f"/summaries/{summary_id}")
    assert response.status_code == 200
    assert b"Review investigation priorities" not in response.data
    assert b"failed validation" in response.data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(DecisionSession)) == 0


def test_untrusted_option_fields_and_unsafe_links_are_safe_on_all_views(app, client):
    with app.app_context():
        summary = seed()
        context = dict(summary.context_snapshot)
        context["records"] = [dict(r, name="<script>untrusted name</script>",
            mitigation="<img src=x onerror=alert(1)>", category="<b>category</b>",
            source_url="javascript:alert(1)") for r in context["records"]]
        summary.context_snapshot = context
        db.session.commit()
        summary_id = summary.id
    summary_response = client.get(f"/summaries/{summary_id}")
    with app.app_context():
        session_id = db.session.scalar(db.select(DecisionSession.id))
    for response in (summary_response, client.get(f"/decisions/{session_id}"), client.get(f"/decisions/{session_id}/evidence/1")):
        assert response.status_code == 200
        assert b"<script>untrusted name</script>" not in response.data
        assert b"<img src=x onerror=alert(1)>" not in response.data
        assert b"&lt;script&gt;untrusted name&lt;/script&gt;" in response.data
        assert b'href="javascript:' not in response.data
