"""Unit tests for the failed-login limiter. Standard library only."""

from pathlib import Path
import sys
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "presidio_service"))

from throttle import LoginThrottle  # noqa: E402


class LoginThrottleTest(unittest.TestCase):
    def setUp(self):
        self.now = 1000.0
        self.throttle = LoginThrottle(max_failures=3, window_seconds=60, max_keys=4, clock=lambda: self.now)

    def test_blocks_after_the_limit_and_reports_the_wait(self):
        for _ in range(2):
            self.throttle.begin("a")
        self.assertEqual(self.throttle.retry_after("a"), 0)
        self.throttle.begin("a")
        self.assertEqual(self.throttle.retry_after("a"), 60)
        self.assertEqual(self.throttle.retry_after("b"), 0)

    def test_the_wait_is_not_a_second_long(self):
        for _ in range(3):
            self.throttle.begin("a")
        self.now += 10
        self.assertEqual(self.throttle.retry_after("a"), 50)
        self.now += 49.5
        self.assertEqual(self.throttle.retry_after("a"), 1)

    def test_begin_refuses_once_the_limit_is_reached_and_counts_nothing_more(self):
        self.assertEqual([self.throttle.begin("a") for _ in range(3)], [0, 0, 0])
        self.assertEqual(self.throttle.begin("a"), 60)
        self.assertEqual(len(self.throttle._failures["a"]), 3)

    def test_undo_takes_back_one_attempt_only(self):
        for _ in range(3):
            self.throttle.begin("a")
        self.throttle.undo("a")
        self.assertEqual(self.throttle.retry_after("a"), 0)
        self.assertEqual(len(self.throttle._failures["a"]), 2)
        self.throttle.undo("missing")

    def test_simultaneous_attempts_cannot_exceed_the_limit(self):
        throttle = LoginThrottle(max_failures=5, window_seconds=300)
        start = threading.Barrier(40)
        allowed = []

        def attempt():
            start.wait()
            if throttle.begin("a") == 0:
                allowed.append(1)

        threads = [threading.Thread(target=attempt) for _ in range(40)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(allowed), 5)

    def test_failures_expire_with_the_window(self):
        for _ in range(3):
            self.throttle.begin("a")
        self.now += 61
        self.assertEqual(self.throttle.retry_after("a"), 0)

    def test_reset_clears_one_key_or_all(self):
        for key in ("a", "b"):
            for _ in range(3):
                self.throttle.begin(key)
        self.throttle.reset("a")
        self.assertEqual(self.throttle.retry_after("a"), 0)
        self.assertGreater(self.throttle.retry_after("b"), 0)
        self.throttle.reset()
        self.assertEqual(self.throttle.retry_after("b"), 0)

    def test_key_count_is_bounded(self):
        for i in range(50):
            self.throttle.begin(f"key-{i}")
        self.assertEqual(len(self.throttle._failures), 4)

    def test_a_flood_of_new_keys_cannot_push_a_paused_key_out(self):
        for _ in range(3):
            self.throttle.begin("target")
        self.now += 10
        refused = [self.throttle.begin(f"flood-{i}") for i in range(50)]
        self.assertEqual(refused[:3], [0, 0, 0])
        # The table is full; the first slot frees when the target's window ends.
        self.assertEqual(set(refused[3:]), {50})
        self.assertEqual(self.throttle.retry_after("target"), 50)
        self.assertEqual(self.throttle.begin("target"), 50)

    def test_a_key_already_counted_is_still_counted_when_the_table_is_full(self):
        for key in ("a", "b", "c", "d"):
            self.throttle.begin(key)
        self.assertGreater(self.throttle.begin("new"), 0)
        self.assertEqual(self.throttle.begin("b"), 0)
        self.assertEqual(len(self.throttle._failures["b"]), 2)

    def test_expired_keys_make_room(self):
        for key in ("a", "b", "c", "d"):
            self.throttle.begin(key)
        self.now += 30
        self.assertEqual(self.throttle.begin("new"), 30)
        self.now += 30
        self.assertEqual(self.throttle.begin("new"), 0)
        self.assertEqual(list(self.throttle._failures), ["new"])

    def test_undo_and_reset_make_room_at_once(self):
        for key in ("a", "b", "c", "d"):
            self.throttle.begin(key)
        self.assertGreater(self.throttle.begin("new"), 0)
        self.throttle.undo("a")
        self.assertEqual(self.throttle.begin("new"), 0)
        self.throttle.reset("b")
        self.assertEqual(self.throttle.begin("newer"), 0)

    def test_a_full_table_is_swept_once_per_expiry_not_once_per_refusal(self):
        for key in ("a", "b", "c", "d"):
            self.throttle.begin(key)
        self.throttle.begin("new")
        first = self.throttle._full_until
        self.now += 5
        self.assertEqual(self.throttle.begin("newer"), 55)
        self.assertEqual(self.throttle._full_until, first)


if __name__ == "__main__":
    unittest.main()
