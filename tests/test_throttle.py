"""Unit tests for the failed-login limiter. Standard library only."""

import math
from pathlib import Path
import random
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

    def test_taking_back_an_attempt_can_free_a_slot_sooner(self):
        self.throttle.begin("a")
        self.now += 20
        for key in ("a", "b", "c", "d"):
            self.throttle.begin(key)
        self.assertEqual(self.throttle.begin("new"), 60)
        # "a" is left with its first attempt only, which expires 20 seconds earlier.
        self.throttle.undo("a")
        self.now += 41
        self.assertEqual(self.throttle.begin("new"), 0)


class AgainstAModelTest(unittest.TestCase):
    """Random sequences of calls, checked against the rules written out plainly."""

    def walk(self, seed):
        rng = random.Random(seed)  # noqa: S311 - a repeatable sequence for a test
        now = [1000.0]
        limit, window, max_keys = rng.randint(1, 6), rng.choice([30, 60, 300]), rng.randint(1, 8)
        throttle = LoginThrottle(limit, window, max_keys=max_keys, clock=lambda: now[0])
        counted = {}  # key -> times of attempts counted and not taken back, still in the window
        keys = [f"k{i}" for i in range(rng.randint(2, 14))]
        for step in range(200):
            now[0] += rng.choice([0, 0, 0.5, 1, 7, window / 3, window + 1])
            counted = {key: [t for t in times if t > now[0] - window] for key, times in counted.items()}
            counted = {key: times for key, times in counted.items() if times}
            call, key = rng.choice(["begin"] * 6 + ["undo", "reset", "retry_after"]), rng.choice(keys)
            where = (seed, step, call, key)
            at_limit = len(counted.get(key, [])) >= limit
            if call == "begin":
                wait = throttle.begin(key)
                no_room = key not in counted and len(counted) >= max_keys
                self.assertEqual(wait > 0, at_limit or no_room, where)
                if at_limit:
                    self.assertEqual(wait, max(1, math.ceil(counted[key][0] + window - now[0])), where)
                elif no_room:
                    soonest = min(times[-1] for times in counted.values())
                    self.assertEqual(wait, max(1, math.ceil(soonest + window - now[0])), where)
                else:
                    counted.setdefault(key, []).append(now[0])
            elif call == "undo":
                throttle.undo(key)
                if key in counted:
                    counted[key].pop()
            elif call == "reset":
                throttle.reset(key)
                counted.pop(key, None)
            else:
                self.assertEqual(throttle.retry_after(key) > 0, at_limit, where)
            counted = {key: times for key, times in counted.items() if times}
            # Nothing still in its window was forgotten, and the table stays bounded.
            kept = {key: [t for t in times if t > now[0] - window] for key, times in throttle._failures.items()}
            self.assertEqual({key: times for key, times in kept.items() if times}, counted, where)
            self.assertLessEqual(len(throttle._failures), max_keys, where)

    def test_three_hundred_random_sequences(self):
        for seed in range(300):
            self.walk(seed)


if __name__ == "__main__":
    unittest.main()
