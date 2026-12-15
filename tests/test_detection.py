import unittest
from main import Detector


class DetectionCompatibilityTests(unittest.TestCase):
    def test_password(self):
        detector = Detector()
        value = '{"password":"example-secret"}'
        self.assertNotIn("example-secret", detector.redact(value, detector.find(value)))

    def test_safe(self):
        self.assertEqual(Detector().find("Hello world"), [])

    def test_custom(self):
        self.assertTrue(Detector(("custom",)).find('{"custom":"synthetic-value"}'))

    def test_github(self):
        self.assertIn("github-token", {hit.rule for hit in Detector().find("ghp_" + "A" * 36)})
