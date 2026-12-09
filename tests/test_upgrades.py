# tests/test_upgrades.py
"""
Automated unit and integration tests for Malicious URL Detection.

Covers:
- URL sanitization & SQLite scan history CRUD / filtering / statistics
- Explainable AI attributions & confidence / inconclusive assessment
- A4 PDF security report generation
- Threat intel (URLhaus vetted indicators) & Domain intel fallback behavior
- Production-mode docs disabling & CORS configuration
- FastAPI route handlers (scan, explain, history, feedback, metrics, report)
- Chrome extension manifest & asset integrity
"""

from __future__ import annotations

import importlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from fastapi import HTTPException

from backend.app import main as app_main
from backend.app.api import routes
from backend.app.database import db
from backend.app.services.domain_intel import fetch_domain_intelligence
from backend.app.services.explainer import (
    compute_confidence_assessment,
    compute_feature_explanation,
)
from backend.app.services.pdf_report import generate_scan_pdf_report
from backend.app.services.predictor import FEATURE_NAMES, RF_MODEL, predict_url
from backend.app.services.threat_intel import check_urlhaus


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class TestDatabaseUpgrades(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_db_path = db.DATABASE_PATH
        self._tmp = tempfile.TemporaryDirectory()
        db.DATABASE_PATH = Path(self._tmp.name) / "test_scans.db"
        db.create_tables()

    def tearDown(self) -> None:
        db.DATABASE_PATH = self._orig_db_path
        self._tmp.cleanup()

    def test_sanitize_url_for_storage_strips_query_and_fragment(self) -> None:
        raw = "https://example.com/reset?token=secret123&user=alice#section"
        self.assertEqual(db.sanitize_url_for_storage(raw), "https://example.com/reset")

    def test_save_filter_delete_and_statistics(self) -> None:
        id1 = db.save_scan(
            url="https://google.com/search?q=secret",
            risk_score=10,
            safety_score=90,
            status="SAFE",
            reasons="Trusted domain",
            metadata={"trusted_domain": True},
        )
        id2 = db.save_scan(
            url="http://192.168.1.1/paypal/login?otp=9999",
            risk_score=96,
            safety_score=4,
            status="MALICIOUS",
            reasons="IP host | Brand impersonation",
            metadata={"gsb_flagged": False},
        )

        self.assertGreater(id1, 0)
        self.assertGreater(id2, id1)

        rec2 = db.get_scan_by_id(id2)
        self.assertIsNotNone(rec2)
        self.assertEqual(rec2["url"], "http://192.168.1.1/paypal/login")
        self.assertEqual(rec2["status"], "MALICIOUS")

        mal_only = db.get_scan_history(limit=20, status="MALICIOUS")
        self.assertEqual(len(mal_only), 1)
        self.assertEqual(mal_only[0]["id"], id2)

        search_res = db.get_scan_history(limit=20, search="google.com")
        self.assertEqual(len(search_res), 1)
        self.assertEqual(search_res[0]["id"], id1)

        stats = db.get_scan_statistics()
        self.assertEqual(stats["total_scans"], 2)
        self.assertEqual(stats["safe_scans"], 1)
        self.assertEqual(stats["malicious_scans"], 1)
        self.assertAlmostEqual(stats["avg_risk_score"], 53.0)
        self.assertTrue(len(stats["top_domains"]) >= 1)

        self.assertTrue(db.delete_scan_by_id(id1))
        self.assertIsNone(db.get_scan_by_id(id1))


class TestExplainabilityAndPdf(unittest.TestCase):
    def test_confidence_inconclusive_band(self) -> None:
        uncertain = compute_confidence_assessment(
            ml_prob_percent=50.0,
            security_evidence=1,
            trusted_domain_override=False,
            confirmed_threat=False,
        )
        self.assertTrue(uncertain["uncertain_prediction"])
        self.assertIn("INCONCLUSIVE", uncertain["confidence_level"])

        confident = compute_confidence_assessment(
            ml_prob_percent=95.0,
            security_evidence=10,
            trusted_domain_override=False,
            confirmed_threat=True,
        )
        self.assertFalse(confident["uncertain_prediction"])
        self.assertEqual(confident["confidence_level"], "HIGH")

    def test_feature_explanation_and_pdf_generation(self) -> None:
        pred = predict_url("http://192.168.1.10/paypal/login.php")
        exp = compute_feature_explanation(
            model=RF_MODEL,
            feature_names=FEATURE_NAMES,
            feature_values=pred["features"],
            prob_percent=pred["ml_phishing_probability"],
        )
        self.assertIn("top_risk_increasing", exp)
        self.assertIn("top_risk_decreasing", exp)
        self.assertGreater(len(exp["limitations"]), 0)

        pdf_bytes = generate_scan_pdf_report(
            {
                "id": 1,
                "url": "http://192.168.1.10/paypal/login.php",
                "status": "MALICIOUS",
                "risk_score": 100,
                "safety_score": 0,
                "reasons": pred["reasons"],
                "metadata": {
                    "ml_phishing_probability": pred["ml_phishing_probability"],
                    "security_evidence_score": pred["security_evidence_score"],
                    "confidence_level": "HIGH",
                    "explanation": exp,
                },
            }
        )
        self.assertTrue(pdf_bytes.startswith(b"%PDF-1.4"))
        self.assertTrue(pdf_bytes.strip().endswith(b"%%EOF"))


class TestThreatAndDomainIntel(unittest.TestCase):
    def test_urlhaus_vetted_indicator(self) -> None:
        res = check_urlhaus("https://testsafebrowsing.appspot.com/s/phishing.html")
        self.assertIsNotNone(res)
        self.assertTrue(res["listed"])

    def test_domain_intel_handles_empty_url(self) -> None:
        res = fetch_domain_intelligence("")
        self.assertEqual(res["status"], "unavailable")


class TestApiRoutesAndExtension(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_db_path = db.DATABASE_PATH
        self._tmp = tempfile.TemporaryDirectory()
        db.DATABASE_PATH = Path(self._tmp.name) / "test_routes.db"
        db.create_tables()

    def tearDown(self) -> None:
        db.DATABASE_PATH = self._orig_db_path
        self._tmp.cleanup()

    def test_explain_and_metrics_routes(self) -> None:
        exp_resp = routes.explain_url(
            routes.URLRequest(url="http://192.168.1.5/verify", include_domain_intel=False)
        )
        self.assertIn("explanation", exp_resp)
        self.assertIn("top_risk_increasing", exp_resp["explanation"])

        metrics_resp = routes.get_model_metrics()
        self.assertEqual(metrics_resp["feature_count"], 41)
        self.assertIn("metrics", metrics_resp)

    def test_feedback_validation_and_pdf_route(self) -> None:
        with self.assertRaises(HTTPException) as ctx:
            routes.submit_feedback(
                routes.FeedbackRequest(url="https://example.com", reported_as="invalid")
            )
        self.assertEqual(ctx.exception.status_code, 400)

        scan_id = db.save_scan("https://example.com", 10, 90, "SAFE", "Clean")
        pdf_resp = routes.download_scan_pdf_report(scan_id)
        self.assertEqual(pdf_resp.media_type, "application/pdf")
        self.assertTrue(pdf_resp.body.startswith(b"%PDF-1.4"))

    def test_production_mode_disables_docs(self) -> None:
        orig_env = os.environ.get("APP_ENV")
        try:
            os.environ["APP_ENV"] = "production"
            reloaded = importlib.reload(app_main)
            self.assertIsNone(reloaded.app.docs_url)
            self.assertIsNone(reloaded.app.redoc_url)
            self.assertIsNone(reloaded.app.openapi_url)
        finally:
            if orig_env is None:
                os.environ.pop("APP_ENV", None)
            else:
                os.environ["APP_ENV"] = orig_env
            importlib.reload(app_main)

    def test_extension_manifest_and_assets_exist(self) -> None:
        ext_dir = PROJECT_ROOT / "backend" / "app" / "extension"
        manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["manifest_version"], 3)
        self.assertEqual(manifest["options_page"], "options/options.html")
        self.assertIn("content/link-hover.js", manifest["content_scripts"][0]["js"])
        for perm in ("tabs", "storage", "webNavigation", "declarativeNetRequest", "alarms"):
            self.assertIn(perm, manifest["permissions"])
        for rel in (
            "content/link-hover.js",
            "options/options.html",
            "options/options.css",
            "options/options.js",
            "rules/static-rules.json",
            "scripts/i18n.js",
        ):
            self.assertTrue((ext_dir / rel).exists(), f"Missing extension asset: {rel}")

        rules = json.loads((ext_dir / "rules" / "static-rules.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(rules), 2)

    def test_auth_and_preferences_flow(self) -> None:
        from backend.app.api.routers import auth as auth_router_mod
        from backend.app.services.auth_service import get_required_user

        reg = auth_router_mod.register(
            auth_router_mod.UserRegisterRequest(
                name="Alice",
                email="alice@example.com",
                password="strongpassword",
            )
        )
        token = reg["access_token"]
        self.assertEqual(reg["user"]["email"], "alice@example.com")

        login_res = auth_router_mod.login(
            auth_router_mod.UserLoginRequest(
                email="alice@example.com",
                password="strongpassword",
            )
        )
        self.assertTrue(login_res["access_token"])

        user = get_required_user(authorization=f"Bearer {token}")
        self.assertEqual(user["email"], "alice@example.com")

        updated_prefs = auth_router_mod.put_preferences(
            auth_router_mod.PreferencesUpdateRequest(language="hi", block_malicious=False),
            current_user=user,
        )
        self.assertEqual(updated_prefs["language"], "hi")
        self.assertFalse(updated_prefs["block_malicious"])

    def test_dashboard_connectivity_and_cors_preserved(self) -> None:
        from starlette.middleware.cors import CORSMiddleware

        health = app_main.health_check()
        self.assertEqual(health["status"], "healthy")

        cors_cfg = [mw.kwargs for mw in app_main.app.user_middleware if "CORS" in str(mw.cls)][0]
        cm = CORSMiddleware(app=app_main.app, **cors_cfg)
        for allowed in (
            "http://localhost:8000",
            "http://127.0.0.1:8000",
            "http://127.0.0.1:5500",
            "http://localhost:3000",
            "http://[::1]:8000",
            "null",
        ):
            self.assertTrue(cm.is_allowed_origin(allowed), f"Origin should be allowed: {allowed}")
        self.assertFalse(cm.is_allowed_origin("https://evil.example"))

        dash_js = (PROJECT_ROOT / "dashboard" / "script.js").read_text(encoding="utf-8")
        dash_html = (PROJECT_ROOT / "dashboard" / "index.html").read_text(encoding="utf-8")
        for symbol in (
            "getCandidateApiBaseUrls",
            "probeAPIHealth",
            "checkAPIStatus",
            "loadModelBenchmark",
            "renderAnalyticsCharts",
        ):
            self.assertIn(symbol, dash_js)
        for elem_id in ("trend-chart", "benchmark-body", "lang-select", "verdict-chart", "top-domains-chart"):
            self.assertIn(f'id="{elem_id}"', dash_html)


if __name__ == "__main__":
    unittest.main()
