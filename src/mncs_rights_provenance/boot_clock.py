"""Linux boot clock adapter for the local-root-monotonic provider."""

import time
from pathlib import Path
from uuid import UUID

from .continuity import BootSample


def sample() -> BootSample:
    epoch = UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip())
    if not epoch.int:
        raise ValueError("missing boot identity")
    return BootSample(str(epoch), time.clock_gettime_ns(time.CLOCK_BOOTTIME))
