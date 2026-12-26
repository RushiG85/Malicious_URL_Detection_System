"""V1.0 production release checks."""
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from backend.app.services import model_registry
class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(__file__).resolve().parents[1] / "ml" / "saved_models"
        self.report = json.loads((self.folder/"url_model_v1_0.json").read_text())

    def test_saved_comparisons(self):
        self.assertEqual(self.report["sha256"], model_registry.MODEL_SHA256)
        self.assertEqual(self.report["version"], "V1.0")
        self.assertTrue(self.report["sampling"]["enhanced"])
        self.assertEqual(self.report["threshold"], 0.45)
        self.assertEqual(len(self.report["weights"]), len(self.report["estimators"]))
        self.assertEqual(self.report["partitions"]["test"]["total"], 120000)
        self.assertEqual(sum(v["total"] for v in self.report["partitions"].values()), 800000)

    def test_no_fallback_on_digest_failure(self):
        with patch.object(model_registry, "MODEL_SHA256", "invalid"), patch.object(model_registry.joblib, "load") as loader:
            _, digest, model = model_registry.load_active(self.folder)
        loader.assert_not_called()
        self.assertEqual(digest, "")
        self.assertEqual(model["model_version"], "unavailable")
