import contextlib
import importlib.util
import logging
import os
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch
import uuid

from werkzeug.security import generate_password_hash

ROOT = Path(__file__).resolve().parents[1]
SERVICE_DIR = ROOT / "presidio_service"
sys.path.insert(0, str(SERVICE_DIR))

from security_config import load_security_config  # noqa: E402


def presidio_limits():
    return {
        name: loaded.REGEX_TIMEOUT_SECONDS
        for name, loaded in sys.modules.items()
        if name.startswith("presidio_analyzer") and hasattr(loaded, "REGEX_TIMEOUT_SECONDS")
    }


@contextlib.contextmanager
def real_presidio_left_as_it_was():
    """Undo what loading the app does to Presidio where the real one is installed.

    Two things outlive the load: the time limits in Presidio's modules and the
    handlers on its logger.
    """
    presidio_log = logging.getLogger("presidio-analyzer")
    handlers = list(presidio_log.handlers)
    limits = presidio_limits()
    try:
        yield
    finally:
        for handler in list(presidio_log.handlers):
            if handler not in handlers:
                presidio_log.removeHandler(handler)
        for name, seconds in limits.items():
            sys.modules[name].REGEX_TIMEOUT_SECONDS = seconds


class SecurityConfigTests(unittest.TestCase):
    def valid_env(self):
        return {
            "PRESIDIO_SESSION_SECRET": "s" * 48,
            "PRESIDIO_USERNAME": "operator",
            "PRESIDIO_PASSWORD_HASH": generate_password_hash("correct horse battery staple"),
        }

    def test_missing_configuration_fails_closed(self):
        with self.assertRaisesRegex(RuntimeError, "PRESIDIO_SESSION_SECRET"):
            load_security_config({})

        with self.assertRaisesRegex(RuntimeError, "PRESIDIO_SESSION_SECRET"):
            self.load_app({})

    def test_weak_or_malformed_security_values_are_rejected(self):
        env = self.valid_env()
        env["PRESIDIO_SESSION_SECRET"] = "too-short"
        with self.assertRaisesRegex(RuntimeError, "at least 32"):
            load_security_config(env)

        env = self.valid_env()
        env["PRESIDIO_PASSWORD_HASH"] = "plaintext-password"
        with self.assertRaisesRegex(RuntimeError, "valid Werkzeug"):
            load_security_config(env)

        env["PRESIDIO_PASSWORD_HASH"] = "scrypt:1:2:3$foo$bar"
        with self.assertRaisesRegex(RuntimeError, "n>=32768"):
            load_security_config(env)

        env["PRESIDIO_PASSWORD_HASH"] = "pbkdf2:sha1:1$foo$bar"
        with self.assertRaisesRegex(RuntimeError, "iterations>=600000"):
            load_security_config(env)

        env["PRESIDIO_PASSWORD_HASH"] = "scrypt:32768:8:1$abcdefghijklmnop$bar"
        with self.assertRaisesRegex(RuntimeError, "valid Werkzeug"):
            load_security_config(env)

        env["PRESIDIO_PASSWORD_HASH"] = (
            "pbkdf2:sha256:600000$abcdefghijklmnop$not-a-hex-digest"
        )
        with self.assertRaisesRegex(RuntimeError, "valid Werkzeug"):
            load_security_config(env)

    def test_valid_configuration_drives_login(self):
        module = self.load_app(self.valid_env())
        client = module.app.test_client()

        rejected = client.post(
            "/login", json={"username": "operator", "password": "wrong"}
        )
        self.assertEqual(rejected.status_code, 401)

        accepted = client.post(
            "/login",
            json={
                "username": "operator",
                "password": "correct horse battery staple",
            },
        )
        self.assertEqual(accepted.status_code, 200)

        state = client.get("/session")
        self.assertEqual(
            state.get_json(), {"authenticated": True, "username": "operator"}
        )

    def test_the_service_does_not_start_when_a_forced_pattern_timeout_goes_unnoticed(self):
        self.load_app(self.valid_env())
        with self.assertRaisesRegex(RuntimeError, "went unnoticed"):
            self.load_app(self.valid_env(), timeouts_are_logged=False)

    def test_the_service_applies_the_pattern_limit_it_was_given(self):
        self.assertEqual(self.load_app(self.valid_env()).limit_set_at_startup, 10)
        env = {**self.valid_env(), "PRESIDIO_PATTERN_SECONDS": "7"}
        self.assertEqual(self.load_app(env).limit_set_at_startup, 7)

    def test_loading_the_service_leaves_the_real_logger_and_limits_as_they_were(self):
        presidio_log = logging.getLogger("presidio-analyzer")
        handlers = list(presidio_log.handlers)
        limits = presidio_limits()
        self.load_app({**self.valid_env(), "PRESIDIO_PATTERN_SECONDS": "7"})
        self.assertEqual(presidio_log.handlers, handlers)
        self.assertEqual(presidio_limits(), limits)

    def test_app_and_ui_contain_no_deployable_default_credentials(self):
        app_source = (SERVICE_DIR / "app.py").read_text()
        template_source = (SERVICE_DIR / "templates" / "index.html").read_text()
        docker_source = (SERVICE_DIR / "Dockerfile").read_text()
        readme_source = (SERVICE_DIR / "README.md").read_text()

        combined = app_source + template_source
        previous_secret = "-".join(("change", "me", "in", "production"))
        previous_password = "".join(("anonymize", "123"))
        self.assertNotIn(previous_secret, combined)
        self.assertNotIn(previous_password, combined)
        self.assertIn("load_security_config()", app_source)
        self.assertIn("check_password_hash", app_source)
        # The image builds from the repo root so it can include anonymize_data/.
        self.assertIn("COPY presidio_service/security_config.py .", docker_source)
        self.assertLess(
            readme_source.index('f"{base_url}/login"'),
            readme_source.index('f"{base_url}/anonymize"'),
        )

    @staticmethod
    def load_app(env, *, timeouts_are_logged=True):
        analyzer_module = types.ModuleType("presidio_analyzer")
        enhancers_module = types.ModuleType("presidio_analyzer.context_aware_enhancers")
        anonymizer_module = types.ModuleType("presidio_anonymizer")

        class _Registry:
            def add_recognizer(self, recognizer):
                pass

        class AnalyzerEngine:
            def __init__(self, *args, **kwargs):
                self.registry = _Registry()
                self.nlp_engine = types.SimpleNamespace(nlp={})

            def analyze(self, text, language, ad_hoc_recognizers=()):
                # The service's startup probe is a pattern that cannot finish.
                # This is the warning Presidio logs when it gives up on one.
                if ad_hoc_recognizers and timeouts_are_logged:
                    logging.getLogger("presidio-analyzer").warning(
                        "Regex pattern '%s' timed out after %s seconds, skipping.", "timeout_probe", 0.01
                    )
                return []

        class LemmaContextAwareEnhancer:
            pass

        class AnonymizerEngine:
            pass

        class OperatorConfig:
            def __init__(self, *args, **kwargs):
                pass

        class Pattern:
            def __init__(self, *args, **kwargs):
                pass

        class PatternRecognizer:
            def __init__(self, *args, **kwargs):
                pass

        analyzer_module.AnalyzerEngine = AnalyzerEngine
        # The service sets the per-pattern time limit wherever Presidio keeps
        # one, and checks that module logs where the service listens.
        analyzer_module.REGEX_TIMEOUT_SECONDS = 60
        analyzer_module.logger = logging.getLogger("presidio-analyzer")
        analyzer_module.Pattern = Pattern
        analyzer_module.PatternRecognizer = PatternRecognizer
        analyzer_module.RecognizerResult = type("RecognizerResult", (), {})
        enhancers_module.LemmaContextAwareEnhancer = LemmaContextAwareEnhancer
        anonymizer_module.AnonymizerEngine = AnonymizerEngine
        anonymizer_module.OperatorConfig = OperatorConfig

        module_name = f"presidio_app_test_{uuid.uuid4().hex}"
        spec = importlib.util.spec_from_file_location(module_name, SERVICE_DIR / "app.py")
        module = importlib.util.module_from_spec(spec)

        with (
            real_presidio_left_as_it_was(),
            patch.dict(os.environ, env, clear=True),
            patch.dict(
                sys.modules,
                {
                    "presidio_analyzer": analyzer_module,
                    "presidio_analyzer.context_aware_enhancers": enhancers_module,
                    "presidio_anonymizer": anonymizer_module,
                },
            ),
        ):
            # The app must build on the stand-ins above even when another test
            # has already imported the package against real Presidio.
            for name in [name for name in sys.modules if name.split(".")[0] == "anonymize_data"]:
                del sys.modules[name]
            spec.loader.exec_module(module)

        module.limit_set_at_startup = analyzer_module.REGEX_TIMEOUT_SECONDS
        return module


if __name__ == "__main__":
    unittest.main()
