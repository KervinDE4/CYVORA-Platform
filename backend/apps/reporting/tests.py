from django.test import SimpleTestCase

from .views import _canonicalize_target, _fingerprint_target


class ReportTargetNormalizationTests(SimpleTestCase):
    def test_phone_numbers_ignore_formatting(self):
        self.assertEqual(
            _canonicalize_target("call_trust", "+268 7612 3456"),
            _canonicalize_target("call_trust", "+268-7612-3456"),
        )

    def test_international_dial_prefix_is_normalized(self):
        self.assertEqual(
            _canonicalize_target("call_trust", "0026876123456"),
            "phone:26876123456",
        )

    def test_url_host_and_path_are_case_insensitive(self):
        self.assertEqual(
            _canonicalize_target("threat_scan", "https://Example.COM/Login/"),
            "url:example.com/Login",
        )

    def test_message_whitespace_is_normalized(self):
        self.assertEqual(
            _canonicalize_target("threat_scan", "  Claim   your   prize  "),
            "payload:claim your prize",
        )

    def test_fingerprint_is_a_sha256_hex_digest(self):
        fingerprint = _fingerprint_target("threat_scan", "Suspicious message")
        self.assertEqual(len(fingerprint), 64)
        self.assertTrue(all(char in "0123456789abcdef" for char in fingerprint))
