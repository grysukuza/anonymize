"""Unit tests for the failed-login limiter. Standard library only."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "presidio_service"))

from throttle import LoginThrottle  # noqa: E402


class LoginThrottleTest(unittest.TestCase):
    def setUp(self):
        self.now = 1000.0
        self.throttle = LoginThrottle(max_failures=3, window_seconds=60, max_keys=4, clock=lambda: self.now)

    def test_blocks_after_the_limit_and_reports_the_wait(self):
        for _ in range(2):
            self.throttle.record_failure("a")
        self.assertEqual(self.throttle.retry_after("a"), 0)
        self.throttle.record_failure("a")
        self.assertGreater(self.throttle.retry_after("a"), 0)
        self.assertLessEqual(self.throttle.retry_after("a"), 61)
        self.assertEqual(self.throttle.retry_after("b"), 0)

    def test_failures_expire_with_the_window(self):
        for _ in range(3):
            self.throttle.record_failure("a")
        self.now += 61
        self.assertEqual(self.throttle.retry_after("a"), 0)

    def test_reset_clears_one_key_or_all(self):
        for key in ("a", "b"):
            for _ in range(3):
                self.throttle.record_failure(key)
        self.throttle.reset("a")
        self.assertEqual(self.throttle.retry_after("a"), 0)
        self.assertGreater(self.throttle.retry_after("b"), 0)
        self.throttle.reset()
        self.assertEqual(self.throttle.retry_after("b"), 0)

    def test_key_count_is_bounded(self):
        for i in range(50):
            self.throttle.record_failure(f"key-{i}")
        self.assertLessEqual(len(self.throttle._failures), 4)


if __name__ == "__main__":
    unittest.main()
