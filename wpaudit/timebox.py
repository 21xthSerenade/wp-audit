"""timebox.py — time-boxing for long mass-probe runs (spec #10).

Pure and unit-testable: no I/O, no network, no clock mocking needed
(the clock is time.monotonic, injected only for tests via an optional
parameter). All comments in simple English. Python 3.8+ stdlib only.
"""

import re
import time

# "30m" / "2h" / "90s" / "120" (bare number = seconds).
_TIME_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([smh]?)\s*$",
                      re.IGNORECASE)
_UNIT_SECONDS = {"": 1, "s": 1, "m": 60, "h": 3600}


def parse_max_time(spec):
    """Parse a time spec into seconds (int).

    Accepts: int/float (already seconds), or a string like "30m",
    "2h", "90s", "120" (bare = seconds). Raises ValueError on bad
    input (empty string, unknown unit, negative, zero).
    """
    if isinstance(spec, bool):
        raise ValueError("boolean is not a time spec: %r" % (spec,))
    if isinstance(spec, (int, float)):
        seconds = int(spec)
        if seconds <= 0:
            raise ValueError("max time must be > 0 seconds, got %r"
                             % (spec,))
        return seconds
    if not isinstance(spec, str):
        raise ValueError("time spec must be a string or number, got %r"
                         % (spec,))
    match = _TIME_RE.match(spec)
    if not match:
        raise ValueError(
            "bad time spec %r — use e.g. '90s', '30m', '2h', or '120'"
            % (spec,))
    amount = float(match.group(1))
    seconds = int(amount * _UNIT_SECONDS[match.group(2).lower()])
    if seconds <= 0:
        raise ValueError("max time must be > 0 seconds, got %r" % (spec,))
    return seconds


class TimeboxExceeded(Exception):
    """Raised by Timebox.check() when the time budget is spent."""


class Timebox:
    """A deadline for one run. Start it, then poll remaining() /
    exceeded() or call check() to raise when time is up.

    ``clock`` is injectable (default time.monotonic) so unit tests can
    use a fake clock instead of sleeping.
    """

    def __init__(self, max_seconds=None, clock=None):
        self._clock = clock or time.monotonic
        self.max_seconds = None
        self._deadline = None
        if max_seconds is not None:
            self.start(max_seconds)

    def start(self, max_seconds):
        """(Re)start the timebox with a fresh budget in seconds.

        max_seconds may be a number or a parse_max_time() string.
        Returns self so calls can chain.
        """
        if isinstance(max_seconds, str):
            max_seconds = parse_max_time(max_seconds)
        if max_seconds <= 0:
            raise ValueError("max_seconds must be > 0, got %r"
                             % (max_seconds,))
        self.max_seconds = max_seconds
        self._deadline = self._clock() + max_seconds
        return self

    @property
    def started(self):
        """True once start() has been called."""
        return self._deadline is not None

    def remaining(self):
        """Seconds left (float, never below 0). None if not started."""
        if self._deadline is None:
            return None
        return max(0.0, self._deadline - self._clock())

    def exceeded(self):
        """True when the budget is spent. False when not started."""
        if self._deadline is None:
            return False
        return self._clock() >= self._deadline

    def check(self):
        """Raise TimeboxExceeded if the budget is spent, else do nothing."""
        if self.exceeded():
            raise TimeboxExceeded(
                "timebox exceeded after %s seconds" % self.max_seconds)


if __name__ == "__main__":
    for spec in ("90s", "30m", "2h", "120"):
        print("%-5s -> %d seconds" % (spec, parse_max_time(spec)))
    box = Timebox("30m")
    print("started, remaining ~%.0f s, exceeded=%s"
          % (box.remaining(), box.exceeded()))
