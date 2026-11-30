"""Capture actual A6 browser UI with synthetic A5 output, never live user data.

Run from the repository root: python docs/evaluate_decisions.py
Requires optional Playwright and installed Microsoft Edge. No MySQL/provider
connection, participant evaluation, usefulness rating, or production telemetry.
"""

import json
import logging
import secrets
import sys
from pathlib import Path
from threading import Thread
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from flask import session
from playwright.sync_api import sync_playwright
from sqlalchemy import text
from werkzeug.serving import make_server

from app import create_app
from models import DecisionOption, DecisionSession, UserDecision, UserThreat, db
from services.ai_service import GenerationResult
from services.summary_generation import generate_and_store_summary

OWNER = "browser:" + "a6" * 16
COMMENT = "Synthetic fixture: scripted persistence check; no usefulness rating supplied."


class FixtureGenerator:
    def generate_summary(self, package):
        return GenerationResult(
            output={
                "summary": "Synthetic fixture — mocked A5 output for browser verification. The supplied records describe account-related training examples.",
                "key_findings": [{"finding": record["description"], "supporting_record_ids": [record["record_id"]]}
                                 for record in package["retrieved_context"]["records"]],
                "limitations": ["Synthetic fixture, not live-provider output or live threat intelligence.",
                                "Source URLs, source dates, and real-system applicability are not recorded."],
            },
            model_identifier="fixture-model-not-a-live-provider",
        )


def fixture():
    app = create_app("development", {
        "TESTING": True, "DEBUG": False, "SECRET_KEY": secrets.token_hex(32),
        "SQLALCHEMY_DATABASE_URI": "sqlite://", "SQLALCHEMY_ENGINE_OPTIONS": {},
        "OPENAI_API_KEY": None, "OPENAI_MODEL": None,
        "GOOGLE_CLIENT_ID": None, "GOOGLE_CLIENT_SECRET": None, "APIFREAKS_API_KEY": None,
    })
    with app.app_context():
        assert db.engine.url.get_backend_name() == "sqlite"
        db.session.execute(text("PRAGMA foreign_keys=ON"))
        db.create_all()  # This isolated in-memory fixture only.
        for name, severity, category, description, mitigation in (
            ("Fixture gateway alert", "Critical", "Gateway", "Synthetic account access alert; applicability to actual systems is unknown.", "Review the recorded gateway configuration."),
            ("account", "Low", "Training", "Synthetic account training notice; it is not a live advisory.", "Review the documented training notice."),
            ("Fixture account phishing", "High", "Phishing", "Synthetic account phishing observation; no organizational exposure is established.", "Review the stored account response guidance."),
        ):
            db.session.add(UserThreat(owner_sub=OWNER, name=name, severity=severity,
                category=category, description=description, mitigation=mitigation))
        db.session.commit()
        summary_ids = []
        for query in ("account", "gateway"):
            result = generate_and_store_summary(
                owner=OWNER,
                user_request=f"Synthetic fixture review: {query} threats. Mocked A5 output, not a live generation.",
                retrieval_parameters={"q": query, "sort": "relevance"}, generator=FixtureGenerator(),
            )
            summary_ids.append(result.stored.id)

    @app.before_request
    def fixture_identity():
        # This callback belongs only to the ephemeral documentation app.
        session["workspace_owner_sub"] = OWNER

    return app, summary_ids


def main():
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    output = ROOT / "docs/screenshots"
    output.mkdir(exist_ok=True)
    report = {
        "environment": "Actual Edge browser / existing Flask UI / isolated SQLite / synthetic records / mocked and validated A5 output",
        "live_mysql": False, "live_provider": False,
        "human_evaluation": "Planned; no participants, usefulness ratings, or task timing results collected",
        "checks": {}, "screenshots": [],
    }
    checks = report["checks"]
    with patch("requests.sessions.Session.request", side_effect=AssertionError("External HTTP forbidden in documentation fixture")):
        app, summary_ids = fixture()
        server = make_server("127.0.0.1", 0, app, threaded=False)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(channel="msedge", headless=True)
                try:
                    page = browser.new_page(viewport={"width": 1440, "height": 1000}, reduced_motion="reduce")

                    def capture(locator, name):
                        # Avoid the sticky navigation obscuring element crops;
                        # this capture-only style does not change application CSS.
                        locator.screenshot(path=str(output / name), style=".site-header, .site-header * { visibility: hidden !important; transition: none !important; }")
                        report["screenshots"].append(name)

                    assert page.goto(base + f"/summaries/{summary_ids[0]}").status == 200
                    page.get_by_role("link", name="Review investigation priorities", exact=True).click()
                    page.wait_for_load_state("networkidle")
                    review_url = page.url
                    checks["primary_and_two_alternatives"] = page.locator(".decision-option").count() == 3
                    checks["severity_over_relevance"] = "Fixture gateway alert" in page.locator(".decision-option").first.inner_text()
                    checks["tradeoff_visible"] = "better matches the request" in page.locator(".decision-options").inner_text()
                    checks["confidence_and_unknown_fields"] = "Low-confidence recommendation" in page.inner_text("body") and "Unknown" in page.locator(".decision-table").inner_text()
                    capture(page.locator(".decision-option").nth(0), "a6-recommendation-explanation.png")
                    capture(page.locator(".decision-option").nth(1), "a6-alternative-high.png")
                    capture(page.locator(".decision-option").nth(2), "a6-alternative-low.png")
                    capture(page.locator(".generated-output").first, "a6-confidence-justification.png")
                    capture(page.locator(".decision-table-region"), "a6-comparison.png")
                    page.get_by_role("link", name="Threat details and evidence #1", exact=True).click()
                    checks["exact_evidence_link"] = page.get_by_role("heading", name="Threat details", exact=True).is_visible()
                    assert page.goto(review_url).status == 200
                    capture(page.locator("section[aria-labelledby='user-decision-heading']"), "a6-feedback-controls.png")
                    page.locator("input[value^='select-alternative:']").first.check()
                    page.get_by_label("Comment (optional, 2,000 characters maximum)").fill(COMMENT)
                    page.get_by_role("button", name="Save decision", exact=True).click()
                    page.wait_for_load_state("networkidle")
                    checks["saved_confirmation"] = "Your investigation choice has been saved" in page.inner_text("body")
                    capture(page.locator("section[aria-labelledby='user-decision-heading']"), "a6-feedback-saved-decision.png")
                    page.reload(wait_until="networkidle")
                    checks["reopened_decision_and_comment"] = COMMENT in page.inner_text("body") and "Not rated" in page.inner_text("body")
                    assert page.goto(base + "/decisions").status == 200
                    checks["saved_summaries_navigation_label"] = page.get_by_role("link", name="Saved summaries", exact=True).is_visible()
                    capture(page.locator("main"), "a6-decision-history.png")
                    page.get_by_role("link", name="Saved summaries", exact=True).click()
                    checks["saved_summaries_opens_history"] = page.get_by_role("heading", name="Saved summaries", exact=True).is_visible()
                    assert page.goto(review_url).status == 200
                    page.set_viewport_size({"width": 390, "height": 844})
                    page.locator(".decision-table-region").scroll_into_view_if_needed()
                    checks["narrow_table_scrolls"] = page.locator(".decision-table-region").evaluate("el => el.scrollWidth > el.clientWidth")
                    checks["narrow_page_has_no_horizontal_overflow"] = page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
                    page.set_viewport_size({"width": 1440, "height": 1000})
                    assert page.goto(base + f"/summaries/{summary_ids[1]}").status == 200
                    page.get_by_role("link", name="Review investigation priorities", exact=True).click()
                    page.wait_for_load_state("networkidle")
                    checks["one_option_fallback"] = page.locator(".decision-option").count() == 1 and "Only 1 supported threat" in page.inner_text("body")
                    capture(page.locator(".decision-support"), "a6-fallback-insufficient-options.png")
                    with app.app_context():
                        saved = db.session.scalar(db.select(UserDecision))
                        option = db.session.get(DecisionOption, saved.selected_option_id)
                        checks["alternative_comment_persisted_rating_null"] = saved.action == "select-alternative" and option.role == "alternative" and saved.comment == COMMENT and saved.rating is None
                        checks["two_frozen_sessions"] = len(db.session.scalars(db.select(DecisionSession)).all()) == 2
                    assert all(checks.values()), checks
                finally:
                    browser.close()
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()
            with app.app_context():
                db.session.remove()
                db.engine.dispose()
    (ROOT / "docs/a6-browser-evaluation.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
