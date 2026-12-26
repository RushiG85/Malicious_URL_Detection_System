"""Offline backend regression tests, including the real FastAPI analysis route."""
import os
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app import main
from backend.app.api import routes
from backend.app.services import predictor, threat_intel
from backend.app.services.content_inspector import public_address
from backend.app.services.model_registry import load_active
from backend.app.services.risk_engine import _build_final_decision


class DetectionTests(unittest.TestCase):
    def test_severity_and_overrides(self):
        base = dict(status="SAFE", ml_phishing_probability=10, security_evidence_score=1)
        clean = _build_final_decision({}, base)
        self.assertEqual(clean["risk_score"], 6)
        young = _build_final_decision({}, base, age_delta=4)
        self.assertEqual(young["status"], "SAFE")
        self.assertEqual(young["risk_components"]["domain_age"], 5)
        self.assertEqual(young["risk_components"]["url_rules"], 1)
        scores = [_build_final_decision({}, base, content_score=x)["risk_score"]
                  for x in (5, 7, 10)]
        # Adjacent evidence levels can round to the same integer.
        self.assertTrue(50 <= scores[0] <= scores[1] <= scores[2] <= 84)
        self.assertLess(scores[0], scores[-1])
        for status, expected in [("SUSPICIOUS", 50), ("MALICIOUS", 85)]:
            self.assertEqual(_build_final_decision({}, {"status": status})["risk_score"], expected)
        high = dict(status="SAFE", ml_phishing_probability=100)
        self.assertEqual(_build_final_decision({}, high)["status"], "SUSPICIOUS")
        self.assertEqual(_build_final_decision({}, high, incomplete=True)["risk_score"], 50)
        for status, low, high in [("SAFE", 0, 49), ("SUSPICIOUS", 50, 84), ("MALICIOUS", 85, 100)]:
            for prob in range(101):
                decision = _build_final_decision({}, dict(base, status=status, ml_phishing_probability=prob))
                if status == "SAFE" and prob >= 97:
                    self.assertEqual(decision["status"], "SUSPICIOUS")
                else:
                    self.assertTrue(low <= decision["risk_score"] <= high)
                self.assertEqual(decision["risk_score"] + decision["safety_score"], 100)
        trusted = dict(base, trusted_domain_override=True, ml_phishing_probability=99)
        self.assertLessEqual(_build_final_decision({}, trusted)["risk_score"], 20)
        self.assertEqual(_build_final_decision({}, trusted, content_score=6)["status"], "SUSPICIOUS")
        self.assertGreaterEqual(_build_final_decision({}, trusted, confirmed=True)["risk_score"], 92)

    def test_guarded_score_first_decision(self):
        sample = dict(status="SUSPICIOUS", ml_phishing_probability=81, security_evidence_score=1)
        for extra in (dict(incomplete=True), dict(uncertain=True)):
            self.assertEqual(_build_final_decision({}, sample, supported_page=True, **extra)["status"], "SUSPICIOUS")
        result = _build_final_decision({}, sample, supported_page=True)
        self.assertEqual(result["status"], "SAFE")
        self.assertEqual(result["weighted_evidence"], 41.5)
        for changes in (dict(ml_phishing_probability=98), dict(structural_danger=True),
                        dict(security_evidence_score=4)):
            self.assertEqual(_build_final_decision({}, sample | changes, supported_page=True)["status"], "SUSPICIOUS")
        self.assertEqual(_build_final_decision({}, sample, confirmed=True, supported_page=True)["status"], "MALICIOUS")

    def test_context_signals(self):
        from urllib.parse import urlsplit
        from backend.app.services.content_inspector import form_signals
        host = "https://example.org/"
        self.assertTrue(predictor.is_informational_path(urlsplit(host + "docs/security")))
        for path in ("docs/login", "docs/account", "docs/security?next=other", "login"):
            self.assertFalse(predictor.is_informational_path(urlsplit(host + path)))
        for src, expected in (("/local", 0), ("https://other.example/", 2)):
            markup = f'<iframe style="display: none" src="{src}"></iframe>'
            self.assertEqual(form_signals(host, markup)[0], expected)
        self.assertEqual(form_signals(host, '<iframe width="050" src="https://other.example/"></iframe>')[0], 0)

    @patch.object(routes.limiter, "enabled", False)
    def test_inspected_article_and_sensitive_transfer(self):
        url = "https://www.example.org/community/security/honeynet/"
        sample = dict(status="SUSPICIOUS", registered_domain="example.org",
                      ml_phishing_probability=81, security_evidence_score=1)
        client = TestClient(main.app)
        with (patch.object(routes, "_cached_predict", return_value=sample),
              patch.object(routes, "check_urlhaus", return_value=None),
              patch.object(routes, "check_google_safe_browsing", return_value=None),
              patch.object(routes, "openphish_listed", return_value=False),
              patch.object(routes, "database_lookup", return_value=None),
              patch.object(routes, "get_domain_age_days", return_value=500),
              patch("backend.app.services.content_inspector.inspect_public") as page):
            def scan(markup):
                page.return_value = (url, markup)
                return client.post("/api/analyze", json=dict(
                    url=url, fetch_content=True, save_to_history=False)).json()["status"]
            self.assertEqual(scan("<article>Reference</article>"), "SAFE")
            self.assertEqual(scan("<form><input type=password></form>"), "SUSPICIOUS")
            self.assertEqual(scan('<iframe hidden src="https://other.net"></iframe>'), "SUSPICIOUS")
            self.assertEqual(scan('<form action="https://other.net"><input type=password></form>'), "SUSPICIOUS")

            url = "https://www.example.org/sports/matches/123456"
            sample.update(security_evidence_score=0, component_probabilities={
                "forest": 98, "xgboost": 96, "text0": 10, "text2": 1})
            self.assertEqual(scan("<main>Schedule</main>"), "SAFE")
            self.assertEqual(scan("<main><form></form></main>"), "SUSPICIOUS")
            self.assertEqual(scan("<main><iframe src='/frame'></iframe></main>"), "SUSPICIOUS")
            sample["ml_phishing_probability"] = 96
            self.assertEqual(scan("<main>Schedule</main>"), "SUSPICIOUS")
            sample["ml_phishing_probability"] = 81
            url += "?redirect=https://other.example/"
            self.assertEqual(scan("<main>Schedule</main>"), "SUSPICIOUS")

    def test_forest_contributions_reconstruct_prediction(self):
        import numpy as np
        from backend.app.services.explainer import forest_path_contributions
        result = predictor.predict_url("https://example.org/sports/match/123456")
        row = np.array([[result["features"][k] for k in predictor.FEATURE_NAMES]], dtype=np.float32)
        baseline, impact = forest_path_contributions(predictor.RF_MODEL, row)
        self.assertAlmostEqual(baseline + impact.sum(), predictor.RF_MODEL.predict_proba(row)[0, 1])

    def test_combined_weight_transfers(self):
        base = dict(status="SUSPICIOUS", security_evidence_score=10)
        for checked, failed, rules in [(True, False, 20), (False, False, 35),
                                       (True, True, 30), (False, True, 45)]:
            with self.subTest(checked=checked, failed=failed):
                result = _build_final_decision({}, base, reputation_checked=checked,
                                               html_unavailable=failed)
                self.assertEqual(result["risk_weights_pct"], dict(
                    ml=50, url_rules=rules, threat=15 if checked else 0,
                    html=0 if failed else 10, domain_age=5))
                self.assertEqual(result["risk_components"]["url_rules"], rules / 2)
                self.assertEqual(result["status"], "SUSPICIOUS")

    def test_reputation_weight_transfer(self):
        base = {"status": "SUSPICIOUS", "security_evidence_score": 10,
                "ml_phishing_probability": 60}
        def score(**kwargs):
            return _build_final_decision({}, base, content_score=2, age_delta=2, **kwargs)

        offline = score(reputation_checked=False)
        online = score(reputation_checked=True)
        self.assertEqual(online["risk_components"]["url_rules"], 10)
        self.assertEqual(offline["risk_components"], {
            **online["risk_components"], "url_rules": 17.5, "threat": 0,
        })
        self.assertGreater(offline["weighted_evidence"], online["weighted_evidence"])
        self.assertEqual(offline["risk_score"], 52)
        self.assertEqual(online["risk_score"], 50)
        confirmed = score(confirmed=True, reputation_checked=False)
        self.assertEqual(confirmed["risk_components"]["threat"], 15)
        self.assertEqual(confirmed["status"], "MALICIOUS")
        self.assertGreaterEqual(confirmed["risk_score"], 92)

    def test_provider_coverage_controls_rule_weight(self):
        client = TestClient(main.app)
        payload = {"url": "https://www.linkedin.com/login/", "save_to_history": False,
                   "fetch_content": False}
        with (patch.object(routes, "check_google_safe_browsing", return_value=None),
              patch.object(routes, "check_urlhaus", return_value=None) as remote,
              patch.object(routes, "openphish_listed", return_value=None) as local,
              patch.object(routes, "PHISHING_DB") as db,
              patch.object(routes, "get_domain_age_days", return_value=None)):
            db.is_file.return_value = False
            def scan():
                response = client.post("/api/analyze", json=payload)
                self.assertEqual(response.status_code, 200)
                return response.json()["risk_components"]

            offline = scan()
            self.assertGreater(offline["url_rules"], 0)
            for state in ("unavailable", "rate_limited"):
                remote.return_value = {state: True}
                self.assertEqual(scan(), offline)
            local.return_value = False
            partial = scan()
            self.assertAlmostEqual(offline["url_rules"], partial["url_rules"] * 35 / 20)
            remote.return_value = {"listed": False}
            self.assertEqual(scan(), partial)
            local.return_value = True
            self.assertEqual(scan()["threat"], 15)

    def test_scan_and_analysis_share_scoring(self):
        client = TestClient(main.app)
        with (patch.object(routes, "check_google_safe_browsing", return_value=None),
              patch.object(routes, "check_urlhaus", return_value={"listed": False}),
              patch.object(routes, "openphish_listed", return_value=False),
              patch.object(routes, "get_domain_age_days", return_value=None),
              patch.object(routes, "save_scan") as save):
            payload = {"url": "https://www.linkedin.com/login/", "save_to_history": False}
            quick, full = [client.post("/api/" + name, json=payload).json()
                           for name in ("scan", "analyze")]
            save.assert_not_called()
            for field in ("status", "risk_score", "safety_score", "risk_components"):
                self.assertEqual(quick[field], full[field])
            self.assertEqual(full["ml_risk_score"], round(full["ml_phishing_probability"]))
            self.assertGreater(full["ml_risk_score"], full["risk_score"])
            self.assertEqual(full["decision_confidence"], "MEDIUM")

    def test_form_destinations(self):
        from backend.app.services.content_inspector import form_signals
        for markup, dangerous in [
            ('<form action="/login"><input type=password>', False),
            ('<form action="http://example.org"><input autocomplete=one-time-code>', True),
            ('<base href="https://other.net/"><form action=submit><input type=password>', True),
            ('<form><input type=password><button formaction="//other.net/">', True),
            ('<form action="//other.net/"><input type=search>', False),
        ]:
            with self.subTest(markup=markup):
                score, _ = form_signals("https://example.org/", markup)
                self.assertEqual(score >= 5, dangerous)

    def test_inspection_and_feed_states(self):
        client = TestClient(main.app)
        url = "https://google.com/"
        with (patch.object(routes, "check_google_safe_browsing", return_value=None),
              patch.object(routes, "check_urlhaus", return_value={"listed": False}) as feed,
              patch.object(routes, "openphish_listed", return_value=None),
              patch.object(routes, "database_lookup", return_value=None),
              patch.object(routes, "get_domain_age_days", return_value=None),
              patch("backend.app.services.content_inspector.inspect_public",
                    return_value=(url, "<html>Example</html>")) as inspect):
            def scan(enabled=True, dynamic=False):
                response = client.post("/api/analyze", json=dict(
                    url=url, save_to_history=False, fetch_content=enabled,
                    rendered_sensitive=dynamic, rendered_unsafe_action=dynamic))
                self.assertEqual(response.status_code, 200)
                return response.json()

            self.assertEqual(scan(False, True)["content_inspection_status"], "disabled")
            inspect.assert_not_called()
            clean = scan()
            self.assertEqual(clean["content_inspection_status"], "completed")
            self.assertEqual(clean["content_inspection_score"], 0)
            self.assertEqual(clean["status"], "SAFE")
            self.assertEqual(scan(dynamic=True)["status"], "SUSPICIOUS")
            inspect.side_effect = TimeoutError()
            # A direct, low-risk trusted visit has one completed reputation check.
            failed = scan()
            self.assertEqual(failed["content_inspection_status"], "failed")
            self.assertIsNone(failed["content_inspection_score"])
            self.assertEqual(failed["status"], "SAFE")
            feed.return_value = {"listed": None, "unavailable": True}
            unverified = scan()
            self.assertEqual(unverified["status"], "INCONCLUSIVE")
            self.assertEqual(unverified["content_inspection_failure"], "timeout")
            feed.return_value = {"listed": None, "rate_limited": True}
            limited = scan(False)
            self.assertEqual(limited["status"], "SAFE")
            self.assertEqual(limited["decision_confidence"], "MEDIUM")
            self.assertEqual(limited["threat_check_status"]["urlhaus"], "rate_limited")
            self.assertEqual(limited["risk_score"], clean["risk_score"])
            inspect.side_effect = None
            self.assertEqual(scan()["status"], "SAFE")
            self.assertEqual(scan(dynamic=True)["status"], "SUSPICIOUS")
            feed.return_value = {"listed": True}
            self.assertEqual(scan()["status"], "MALICIOUS")

    def test_offline_reputation_needs_independent_support(self):
        client = TestClient(main.app)
        with (patch.object(routes, "check_google_safe_browsing", return_value=None),
              patch.object(routes, "check_urlhaus", return_value={"unavailable": True}),
              patch.object(routes, "openphish_listed", return_value=None),
              patch.object(routes, "database_lookup", return_value=None),
              patch.object(routes, "get_domain_age_days", return_value=500),
              patch("backend.app.services.content_inspector.inspect_public",
                    side_effect=lambda url, **kw: (url, "<html>Example</html>"))):
            def scan(url):
                return client.post("/api/analyze", json={
                    "url": url, "fetch_content": True, "save_to_history": False
                }).json()

            for url in ("https://example.org/", "https://www.python.org/", "https://www.youtube.com/"):
                result = scan(url)
                self.assertEqual(result["status"], "SAFE", url)
                self.assertEqual(result["decision_confidence"], "MEDIUM")
            self.assertEqual(scan("https://www.linkedin.com/login/")["status"], "INCONCLUSIVE")

    def test_loopback_stays_local(self):
        client = TestClient(main.app)
        with (patch.object(routes, "check_urlhaus") as feed,
              patch.object(routes, "check_google_safe_browsing") as google,
              patch.object(routes, "_inspect_page_content") as page,
              patch.object(routes, "fetch_domain_intelligence_async") as intel):
            for url in ("http://localhost:8501/", "http://127.0.0.1:8501/", "http://[::1]:8501/"):
                result = client.post("/api/analyze", json=dict(
                    url=url, fetch_content=True, include_domain_intel=True, save_to_history=False
                )).json()
                self.assertEqual(result["status"], "INCONCLUSIVE", url)
                self.assertEqual(result["content_inspection_status"], "skipped_local")
            for service in (feed, google, page, intel):
                service.assert_not_called()
        self.assertFalse(routes._loopback("https://localhost.example.org/"))

    def test_feed_manifest(self):
        from backend.app.services.openphish import feed_parts
        part = "phishing-links-ACTIVE1.txt"
        self.assertEqual(len(feed_parts(part + chr(10) + part)), 1)
        for invalid in ("", "../" + part, "https://example.org/" + part):
            with self.assertRaises(ValueError):
                feed_parts(invalid)

    def test_feed_refresh_age(self):
        from backend.app.services import openphish
        with (patch.object(openphish, "refresh") as refresh,
              patch.object(openphish, "_read", return_value=(100, {"hash"})),
              patch.object(openphish.time, "time", return_value=101) as clock):
            openphish.refresh_due("openphish", Path(__file__))
            refresh.assert_not_called()
            clock.return_value = 100 + 43200
            openphish.refresh_due("openphish", Path(__file__))
            refresh.assert_called_once_with("openphish")

    def test_trusted_path_still_checks_evidence(self):
        client = TestClient(main.app)
        with (patch.object(routes, "check_google_safe_browsing", return_value=None),
              patch.object(routes, "check_urlhaus", return_value=None),
              patch.object(routes, "openphish_listed", return_value=None) as feed,
              patch.object(routes, "database_lookup", return_value=None),
              patch.object(routes, "get_domain_age_days", return_value=800),
              patch.object(routes, "_inspect_page_content", return_value=(0, [])) as page):
            def scan():
                return client.post("/api/analyze", json=dict(
                    url="https://www.youtube.com/watch", fetch_content=True,
                    save_to_history=False)).json()["status"]
            self.assertEqual(scan(), "SAFE")
            page.return_value = (None, [])
            self.assertEqual(scan(), "INCONCLUSIVE")
            page.return_value = (6, [])
            self.assertEqual(scan(), "SUSPICIOUS")
            feed.return_value = True
            self.assertEqual(scan(), "MALICIOUS")

    @patch.object(routes.limiter, "enabled", False)
    def test_browser_fallback_requires_independent_evidence(self):
        from backend.app.services.content_inspector import PageUnavailable
        import ssl
        client = TestClient(main.app)
        with (patch.object(routes, "check_google_safe_browsing", return_value=None),
              patch.object(routes, "check_urlhaus", return_value=None),
              patch.object(routes, "openphish_listed", return_value=False) as feed,
              patch.object(routes, "database_lookup", return_value=None),
              patch.object(routes, "get_domain_age_days", return_value=800),
              patch("backend.app.services.content_inspector.inspect_public",
                    side_effect=PageUnavailable("http_403")) as inspect):
            def scan(**options):
                payload = dict(url="https://claude.ai/new", fetch_content=True,
                               rendered_page_checked=True, save_to_history=False)
                return client.post("/api/analyze", json=payload | options).json()

            result = scan()
            self.assertEqual(result["status"], "SAFE")
            self.assertTrue(result["browser_inspection_used"])
            inspect.side_effect = PageUnavailable("http_999")
            self.assertTrue(scan(url="https://www.linkedin.com/in/example/")["browser_inspection_used"])
            self.assertEqual(result["risk_weights_pct"]["html"], 10)
            self.assertEqual(scan(fetch_content=False)["risk_weights_pct"]["html"], 10)
            self.assertEqual(scan(rendered_page_checked=False)["risk_weights_pct"]["url_rules"], 30)
            unsafe = scan(rendered_sensitive=True, rendered_unsafe_action=True)
            self.assertEqual(unsafe["risk_components"]["html"], 6)
            self.assertEqual(result["content_inspection_failure"], "http_403")
            self.assertEqual(result["content_inspection_status"], "failed")
            self.assertFalse(scan(fetch_content=False)["browser_inspection_used"])
            for state in ("loading", "challenge", "empty", "embedded", "unavailable"):
                rejected = scan(rendered_page_state=state)
                self.assertFalse(rejected["browser_inspection_used"])
                self.assertEqual(rejected["browser_inspection_state"], state)
            self.assertEqual(scan(rendered_page_checked=False)["status"], "INCONCLUSIVE")
            self.assertEqual(scan(rendered_sensitive=True, rendered_unsafe_action=True)["status"], "SUSPICIOUS")
            feed.return_value = None
            self.assertEqual(scan()["status"], "INCONCLUSIVE")
            self.assertEqual(scan()["risk_weights_pct"]["url_rules"], 45)
            feed.return_value = True
            self.assertEqual(scan()["status"], "MALICIOUS")
            feed.return_value = False
            inspect.side_effect = ssl.SSLCertVerificationError()
            self.assertEqual(scan()["status"], "INCONCLUSIVE")

    def test_partial_reputation_and_trusted_visits(self):
        client = TestClient(main.app)
        with (patch.object(routes, "check_google_safe_browsing", return_value=None),
              patch.object(routes, "check_urlhaus", return_value={"unavailable": True}),
              patch.object(routes, "openphish_listed", return_value=False) as local,
              patch.object(routes, "get_domain_age_days", return_value=None),
              patch("backend.app.services.content_inspector.inspect_public",
                    side_effect=TimeoutError()) as page):
            def scan(host):
                response = client.post("/api/analyze", json={
                    "url": "https://" + host, "fetch_content": True, "save_to_history": False})
                self.assertEqual(response.status_code, 200)
                return response.json()

            for host in ["www.youtube.com/", "chatgpt.com/", "www.canva.com/"]:
                data = scan(host)
                self.assertEqual(data["status"], "SAFE", host)
                self.assertEqual(data["content_inspection_status"], "failed")
                self.assertEqual(data["threat_check_status"]["openphish"], "no_match")
            # This release scores the path above the low-risk cutoff but below
            # the binary threshold. A failed inspection must remain visible.
            visit = scan("claude.ai/new")
            self.assertGreaterEqual(visit["ml_phishing_probability"], 35)
            self.assertLess(visit["ml_phishing_probability"], 45)
            self.assertEqual(visit["content_inspection_status"], "failed")
            self.assertEqual(visit["status"], "INCONCLUSIVE")
            self.assertEqual(scan("chatgpt.com/?q=example")["status"], "INCONCLUSIVE")
            self.assertEqual(scan("www.linkedin.com/login/")["status"], "INCONCLUSIVE")
            page.side_effect = lambda url, **kwargs: (url, "<html><body>Hello</body></html>")
            self.assertEqual(scan("claude.ai/new")["status"], "SAFE")
            page.side_effect = lambda url, **kwargs: (url, '<form><input type=password></form>')
            self.assertEqual(scan("www.linkedin.com/login/")["status"], "SAFE")
            page.side_effect = lambda url, **kwargs: (url, '<form action="https://other.net"><input type=password>')
            self.assertEqual(scan("www.linkedin.com/login/")["status"], "SUSPICIOUS")
            local.return_value = True
            self.assertEqual(scan("www.linkedin.com/login/")["status"], "MALICIOUS")

    def test_missing_artifacts(self):
        _, digest, package = load_active(Path(__file__).with_suffix(".missing"))
        self.assertFalse(digest)
        self.assertEqual(package["model_type"], "unavailable")
        with patch.object(predictor, "FEATURE_NAMES", []), patch.object(predictor, "HAS_ENSEMBLE", False):
            self.assertEqual(predictor.predict_url("https://google.com")["status"], "INCONCLUSIVE")

    def test_artifact(self):
        self.assertEqual(predictor.MODEL_VERSION, "V1.0")
        self.assertGreater(len(predictor.FEATURE_NAMES), 0)
        metrics = routes.get_model_metrics()
        self.assertEqual(metrics["feature_count"], len(predictor.FEATURE_NAMES))
        self.assertEqual(metrics["model_sha256"], main.health_check()["model"]["sha256"])
        self.assertEqual(len(metrics["model_sha256"]), 64)

    def test_idna_consistency(self):
        raw = predictor.predict_url("https://b\u00fccher.example/")
        encoded = predictor.predict_url("https://xn--bcher-kva.example/")
        self.assertEqual(raw["features"], encoded["features"])
        self.assertEqual(raw["status"], encoded["status"])

    def test_full_model(self):
        import numpy as np
        from backend.app.services.model_service import probability
        from backend.app.services.model_registry import MODEL_SHA256
        package = predictor.MODEL_PACKAGE
        self.assertEqual(predictor.MODEL_SHA256, MODEL_SHA256)
        self.assertEqual(package["evaluation_counts"]["train"]["total"], 640000)
        self.assertEqual(package["specialist"].n_features_in_,147)
        self.assertAlmostEqual(predictor.MALICIOUS_THRESHOLD, package["malicious_threshold"])
        self.assertTrue(package["estimators"])
        self.assertEqual(len(package["estimators"]), len(package["weights"]))
        if "forest" in package["estimators"]:
            self.assertEqual(len(package["estimators"]["forest"].estimators_), 500)
        self.assertAlmostEqual(float(sum(package["weights"])), 1.0)
        for url in ("https://example.org/", "https://example.org/about?lang=en"):
            result = predictor.predict_url(url)
            x = np.array([[result["features"].get(k, 0) for k in predictor.FEATURE_NAMES]])
            _, p = probability(package, x, url)
            self.assertAlmostEqual(result["ml_phishing_probability"], round(100*p,2))
            self.assertEqual(result["model_version"], predictor.MODEL_VERSION)

    def test_redirect_and_lookalike(self):
        self.assertFalse(predictor._is_cross_domain_redirect("https://example.org/?next=/help"))
        self.assertTrue(predictor._is_cross_domain_redirect(
            "https://example.org/?next=%252F%252Fother.net%252Flogin"))
        self.assertEqual(predictor.lookalike_brand("p\u0430ypal.example"), "paypal")
        self.assertIsNone(predictor.lookalike_brand("paypal.example"))

    def test_separate_forms_and_external_button(self):
        from backend.app.services.content_inspector import form_signals
        page = '<form id="login"><input type=password></form><form action="//other.net/"></form>'
        self.assertLess(form_signals("https://example.org", page)[0], 5)
        flags = {}
        score, _ = form_signals("https://example.org", page +
                                 '<button form="login" formaction="//other.net/">', flags)
        self.assertTrue(flags["sensitive_transfer"])
        self.assertGreaterEqual(score, 5)

    def test_redirect_snapshot_match(self):
        from backend.app.services import openphish
        from tempfile import TemporaryDirectory
        import json
        import time
        hop = "https://other.net/test"
        def page(url, *, chain):
            chain.extend([url, hop, "https://example.net/end"])
            return chain[-1], "<p>Test</p>"
        with TemporaryDirectory() as temp:
            path = Path(temp) / "snapshot.json"
            path.write_text(json.dumps(dict(fetched=time.time(), hashes=[openphish.fingerprint(hop)])))
            with (patch.object(routes, "PHISHING_DB", path),
                  patch.object(openphish, "PHISHING_DB", path),
                  patch.object(routes, "check_google_safe_browsing", return_value=None),
                  patch.object(routes, "check_urlhaus", return_value=None),
                  patch.object(routes, "get_domain_age_days", return_value=None),
                  patch("backend.app.services.content_inspector.inspect_public", side_effect=page)):
                result = TestClient(main.app).post("/api/analyze", json=dict(
                    url="https://example.org/", fetch_content=True, save_to_history=False)).json()
                self.assertTrue(result["phishing_database_flagged"])
                self.assertEqual(result["status"], "MALICIOUS")
                self.assertEqual(result["redirect_hops"], 2)

    def test_training_views_and_domain_groups(self):
        from ml.training import train_model_v1_0 as train
        from backend.app.services.model_service import views
        self.assertEqual(views("https://example.org/signin?a=b"),
                         ("example.org", "/signin?a=b", "https://example.org/signin?a=b"))
        frame, audit = train.collect([("original", [
            ("https://EXAMPLE.org:443", 0), ("https://example.org/", 0),
            ("https://sub.example.org/login", 1), ("https://example.net", 1),
            ("https://example.net/", 0)])])
        self.assertEqual(len(frame), 2)
        self.assertEqual(audit["original"]["conflicting_keys"], 1)
        self.assertEqual(len(set(train.domain_ids(frame))), 1)

    def test_public_only(self):
        for address in ["127.0.0.1", "10.1.2.3", "::1", "169.254.1.1"]:
            with self.assertRaises(ValueError):
                public_address(address, 443)
        with self.assertRaises(ValueError):
            public_address("example.org", 22)

    def test_threat_matches_host_only(self):
        with patch.dict(os.environ, ENABLE_URLHAUS="false"):
            self.assertIsNone(threat_intel.check_urlhaus("https://example.org/?q=testsafebrowsing.appspot.com"))
            self.assertTrue(threat_intel.check_urlhaus("https://testsafebrowsing.appspot.com/")["listed"])

    def test_enrichment(self):
        base = dict(status="SAFE", risk_score=9)
        for kwargs, expected in [
            (dict(age_delta=4), "SAFE"),
            (dict(content_score=5), "SUSPICIOUS"),
            (dict(age_delta=4, content_score=2), "SUSPICIOUS"),
            (dict(uncertain=True), "INCONCLUSIVE"),
            (dict(confirmed=True, uncertain=True), "MALICIOUS"),
        ]:
            result = _build_final_decision({}, base, **kwargs)
            self.assertEqual(result["status"], expected)
            self.assertEqual(result["risk_score"] + result["safety_score"], 100)

    def test_checksum_rejection(self):
        import tempfile
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "url_model_v1_0.joblib").write_bytes(b"invalid")
            (Path(temp) / "url_model_v1_0.json").write_text("{}")
            with patch("backend.app.services.model_registry.joblib.load") as loader:
                _, _, package = load_active(temp)
                loader.assert_not_called()
                self.assertEqual(package["model_type"], "unavailable")

    def test_cross_domain_password_form(self):
        with patch("backend.app.services.content_inspector.inspect_public",
                   return_value=("https://example.org", '<form action="//other.net/"><input type="password"></form>')):
            score, reasons = routes._inspect_page_content("https://example.org", "example.org")
            self.assertGreaterEqual(score, 5)
            self.assertTrue(reasons)

    def test_local_feed(self):
        import json
        import tempfile
        import time
        from backend.app.services import openphish
        url = "https://example.org/item"
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "cached.json"
            now = time.time()
            path.write_text(json.dumps(dict(fetched=now,hashes=[openphish.fingerprint(url)])))
            with patch.object(openphish, "SNAPSHOT", path):
                self.assertTrue(openphish.listed(url))
                self.assertFalse(openphish.listed(url + "/other"))
                with patch.object(openphish.time, "time", return_value=now+86401):
                    self.assertFalse(openphish.listed(url))

    def test_openphish_verdict(self):
        client = TestClient(main.app)
        with patch.object(routes, "check_google_safe_browsing", return_value=None), \
             patch.object(routes, "check_urlhaus", return_value=None), \
             patch.object(routes, "get_domain_age_days", return_value=None), \
             patch.object(routes, "openphish_listed", return_value=True):
            result = client.post("/api/analyze", json={"url":"https://example.org/", "save_to_history":False})
        self.assertEqual(result.status_code, 200, result.text)
        self.assertTrue(result.json()["openphish_flagged"])
        self.assertEqual(result.json()["status"], "MALICIOUS")

    def test_analysis(self):
        client = TestClient(main.app)
        with patch.object(routes, "check_google_safe_browsing", return_value=None), \
             patch.object(routes, "check_urlhaus", return_value=None) as feed, \
             patch.object(routes, "get_domain_age_days", return_value=None), \
             patch.object(routes, "_inspect_page_content", return_value=(6, ["Multiple page indicators"])):
            payload = {"url": "https://google.com/", "save_to_history": False}
            for expected in ("SAFE", "SUSPICIOUS", "MALICIOUS"):
                payload["fetch_content"] = expected != "SAFE"
                if expected == "MALICIOUS":
                    feed.return_value = {"listed": True, "source": "test"}
                response = client.post("/api/analyze", json=payload)
                self.assertEqual(response.status_code, 200, response.text)
                data = response.json()
                self.assertEqual(data["status"], expected)
                self.assertEqual(data["risk_score"] + data["safety_score"], 100)
