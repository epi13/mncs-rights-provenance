"""Resolve a live corpus runner without changing production runtime defaults."""

import os
from pathlib import Path

import pytest

from mncs_rights_provenance.license_action_runtime import (
    NativeActionRuntimeError,
    _language_binary_on_path,
    _selected_binary,
    _supports_experiment,
)


def experiment_runner() -> str:
    if os.environ.get("MNCS_BIN") or os.environ.get("MNCS"):
        # A broken explicit configuration must fail the test, never silently skip.
        return str(_selected_binary()[0])
    try:
        return str(_language_binary_on_path())
    except NativeActionRuntimeError:
        pass
    target = Path(__file__).resolve().parents[2] / "mncs-language" / "target"
    for profile in ("release", "debug"):
        candidate = target / profile / "mncs"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            info = candidate.stat()
            identity = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
            if _supports_experiment(candidate, identity):
                return str(candidate)
    pytest.skip("no MNCS experiment runner on PATH or in sibling language build")
