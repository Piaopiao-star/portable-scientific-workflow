"""Wall-clock and output limits used by the Mac Docker controller."""
import os
from pathlib import Path
import stat
import time


MEMORY_BYTES = 8 * 1024**3
LEARNER_SECONDS = 7200
SUBMISSION_OUTPUT_BYTES = 1024**3


class ResourceSetupError(RuntimeError):
    """An unavailable or failed infrastructure boundary."""


class LearnerLimitExceeded(RuntimeError):
    def __init__(self, reason, details):
        super().__init__(reason)
        self.reason = reason
        self.details = details


def output_bytes(root):
    """Count logical bytes of regular artifacts without following any symlinks."""
    def fail(error):
        raise error

    total = 0
    for current, _, files in os.walk(root, followlinks=False, onerror=fail):
        for name in files:
            path = Path(current) / name
            info = path.lstat()
            if stat.S_ISREG(info.st_mode):
                total += info.st_size
    return total


class AttemptDeadline:
    """One monotonic deadline for formal control-plane RPC and tool execution."""

    def __init__(self, seconds, *, clock=time.monotonic):
        self.clock = clock
        self.seconds = seconds
        self.started = self.clock()
        self.end = self.started + seconds

    def remaining(self, phase):
        remaining = self.end - self.clock()
        if remaining <= 0:
            raise LearnerLimitExceeded("attempt_wall_clock", {
                "phase": phase, "limit_seconds": self.seconds,
            })
        return remaining
