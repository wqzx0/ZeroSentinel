import unittest
from main import inspect

class DetectionTests(unittest.TestCase):
    def test_password(self):
        clean, hits = inspect('{"password":"example-secret"}')
        self.assertNotIn("example-secret", clean)
        self.assertIn("credential_field", hits)

    def test_safe(self):
        self.assertEqual(inspect("Hello world"), ("Hello world", set()))

    def test_custom(self):
        self.assertIn("credential_field", inspect('{"custom":"example"}', ["custom"])[1])

    def test_github(self):
        self.assertIn("github", inspect("ghp_" + "A" * 36)[1])
