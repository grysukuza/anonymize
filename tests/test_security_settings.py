"""Optional deployment settings in security_config. Needs only Werkzeug."""

from pathlib import Path
import sys
import unittest

from werkzeug.security import generate_password_hash

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "presidio_service"))

from security_config import load_security_config  # noqa: E402

BASE = {
    "PRESIDIO_SESSION_SECRET": "s" * 48,
    "PRESIDIO_USERNAME": "operator",
    "PRESIDIO_PASSWORD_HASH": generate_password_hash("correct horse battery staple"),
}


class OptionalSettingsTest(unittest.TestCase):
    def test_defaults_apply_when_nothing_is_set(self):
        config = load_security_config(BASE)
        self.assertEqual(config.session_hours, 8)
        self.assertEqual(config.trusted_proxies, 1)
        self.assertEqual(config.max_text_chars, 100_000)
        self.assertEqual(config.pattern_seconds, 10)
        self.assertEqual(config.frame_ancestors, "'none'")

    def test_valid_values_are_read(self):
        config = load_security_config(
            {
                **BASE,
                "PRESIDIO_SESSION_HOURS": "2",
                "PRESIDIO_TRUSTED_PROXIES": "0",
                "PRESIDIO_MAX_TEXT_CHARS": "5000",
                "PRESIDIO_FRAME_ANCESTORS": "'self' https://replit.com https://*.replit.dev",
            }
        )
        self.assertEqual(
            (config.session_hours, config.trusted_proxies, config.max_text_chars), (2, 0, 5000)
        )
        self.assertEqual(config.frame_ancestors, "'self' https://replit.com https://*.replit.dev")

    def test_the_pattern_limit_may_be_one_to_sixty_seconds(self):
        for value in (1, 7, 60):
            with self.subTest(value=value):
                config = load_security_config({**BASE, "PRESIDIO_PATTERN_SECONDS": str(value)})
                self.assertEqual(config.pattern_seconds, value)

    def test_out_of_range_or_malformed_numbers_stop_startup(self):
        for name, value in [
            ("PRESIDIO_SESSION_HOURS", "0"),
            ("PRESIDIO_SESSION_HOURS", "forever"),
            ("PRESIDIO_TRUSTED_PROXIES", "9"),
            ("PRESIDIO_TRUSTED_PROXIES", "-1"),
            ("PRESIDIO_MAX_TEXT_CHARS", "10"),
            # str.isdigit() accepts these; int() rejects the first and reads the second as 3.
            ("PRESIDIO_SESSION_HOURS", "\u00b2"),
            ("PRESIDIO_TRUSTED_PROXIES", "\u0663"),
            ("PRESIDIO_MAX_TEXT_CHARS", "9" * 5000),
            ("PRESIDIO_PATTERN_SECONDS", "0"),
            ("PRESIDIO_PATTERN_SECONDS", "61"),
        ]:
            with self.subTest(name=name, value=value), self.assertRaisesRegex(RuntimeError, name):
                load_security_config({**BASE, name: value})

    def test_frame_ancestors_accepts_none_spelled_out_and_ports(self):
        for value in ("'none'", "https://ok.example:8443", "'self' https://*.ok.example", "https://localhost:5000"):
            with self.subTest(value=value):
                config = load_security_config({**BASE, "PRESIDIO_FRAME_ANCESTORS": value})
                self.assertEqual(config.frame_ancestors, value)

    def test_frame_ancestors_reach_the_header_separated_by_plain_spaces(self):
        for separator in ("\n", "\t", "\x0b", "\u00a0", "\u2028", "\x85", "   "):
            with self.subTest(separator=repr(separator)):
                value = f" https://a.example{separator}https://b.example "
                config = load_security_config({**BASE, "PRESIDIO_FRAME_ANCESTORS": value})
                self.assertEqual(config.frame_ancestors, "https://a.example https://b.example")

    def test_frame_ancestors_rejects_anything_but_csp_sources(self):
        for value in (
            "*",
            "https://*",
            "https://*.*",
            "https://a.*.example",
            "https://nodot",
            "http://insecure.example",
            "https://ok.example; script-src *",
            "'unsafe-inline'",
            "'none' https://ok.example",
            # Full-width digits: \d would accept them.
            "https://a.example:\uff14\uff14\uff13",
            "https://localhost.",
        ):
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "PRESIDIO_FRAME_ANCESTORS"):
                load_security_config({**BASE, "PRESIDIO_FRAME_ANCESTORS": value})


if __name__ == "__main__":
    unittest.main()
