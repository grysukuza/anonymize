"""In-memory limit on failed logins.

State is per process, so with two gunicorn workers an attacker gets twice the
attempts. That still turns an unbounded guessing rate into a handful per
window, which is the point.

An attempt is counted before its password is checked and uncounted only if
the password turns out right. Counting afterwards would let any number of
simultaneous guesses through, each seeing the count as it stood before the
others finished.

Memory is bounded by refusing, never by forgetting: when the table is full of
keys whose failures are still in their window, a key not yet in it has to
wait. Dropping the stalest key instead would let a flood of made-up keys push
a paused one out and hand it fresh attempts.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from collections.abc import Callable
import math
import threading
import time


class LoginThrottle:
    """Allow a key ``max_failures`` failed logins within ``window_seconds``."""

    def __init__(
        self,
        max_failures: int,
        window_seconds: float,
        *,
        max_keys: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self._max_keys = max_keys
        self._clock = clock
        self._failures: OrderedDict[str, deque[float]] = OrderedDict()
        # While the table is full: the time before which no key leaves it.
        self._full_until = 0.0
        self._lock = threading.Lock()

    def _recent(self, key: str) -> deque[float]:
        """Return the key's failures still inside the window. Caller holds the lock."""
        failures = self._failures.get(key)
        if failures is None:
            return deque()
        cutoff = self._clock() - self.window_seconds
        while failures and failures[0] <= cutoff:
            failures.popleft()
        if not failures:
            del self._failures[key]
        return failures

    def _wait(self, failures: deque[float]) -> int:
        """Seconds until the oldest failure leaves the window; 0 when under the limit."""
        if len(failures) < self.max_failures:
            return 0
        return max(1, math.ceil(failures[0] + self.window_seconds - self._clock()))

    def retry_after(self, key: str) -> int:
        """Seconds until ``key`` may try again; 0 when it is not blocked."""
        with self._lock:
            return self._wait(self._recent(key))

    def _wait_for_room(self) -> int:
        """Seconds until the full table has room; 0 once expired keys were dropped.

        Caller holds the lock. The sweep over every key runs at most once per
        expiry: its answer is kept until then.
        """
        now = self._clock()
        if now >= self._full_until:
            cutoff = now - self.window_seconds
            for stale in [key for key, failures in self._failures.items() if failures[-1] <= cutoff]:
                del self._failures[stale]
            if len(self._failures) < self._max_keys:
                return 0
            self._full_until = min(failures[-1] for failures in self._failures.values()) + self.window_seconds
        return max(1, math.ceil(self._full_until - now))

    def begin(self, key: str) -> int:
        """Count an attempt for ``key`` unless it is blocked.

        Returns 0 when the attempt was counted and may go ahead, otherwise the
        seconds to wait. The check and the count happen under one lock.
        """
        with self._lock:
            wait = self._wait(self._recent(key))
            if wait:
                return wait
            if key not in self._failures and len(self._failures) >= self._max_keys:
                wait = self._wait_for_room()
                if wait:
                    return wait
            self._failures.setdefault(key, deque()).append(self._clock())
            self._failures.move_to_end(key)
            return 0

    def undo(self, key: str) -> None:
        """Take back the attempt ``begin`` last counted for ``key``."""
        with self._lock:
            failures = self._failures.get(key)
            if failures:
                failures.pop()
                if not failures:
                    del self._failures[key]

    def reset(self, key: str | None = None) -> None:
        """Forget one key's failures, or every key's when ``key`` is None."""
        with self._lock:
            if key is None:
                self._failures.clear()
            else:
                self._failures.pop(key, None)
