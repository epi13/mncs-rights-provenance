"""Run as an unprivileged user with systemd --user. Isolated ephemeral Store."""

import fcntl
import json
import os
import signal
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

workspace = Path(sys.argv[1]).resolve()
sys.path[:0] = [str(workspace / "mncs-environment"), str(workspace / "mncs-rights-provenance/src")]
from mncs_env.store_backend import StoreBackend

from mncs_rights_provenance.hierarchy import process_identity
from mncs_rights_provenance.partitioning import admit_partition_policy


def child(root, pin):
    with (root / "lease").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        pid = os.getpid()
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        actor = process_identity(pid, boot + "-" + Path("/proc/self/stat").read_text().split()[21])

        def emit(event, **facts):
            with (root / "events").open("a") as out:
                print(
                    json.dumps(
                        dict(
                            actor=actor,
                            invocation=os.environ["INVOCATION_ID"],
                            uid=os.getuid(),
                            event=event,
                            time_ns=time.monotonic_ns(),
                            **facts,
                        )
                    ),
                    file=out,
                    flush=True,
                )
                os.fsync(out.fileno())

        if not (root / "dependency").exists():
            emit("dependency_unavailable")
            return 75
        store = StoreBackend(root, defer_mutation=True)
        try:
            actual = store.generation()
            if not (store.read_snapshot("ses_trial") == {"session_id": "ses_trial", "revision": 1}):
                raise RuntimeError(
                    "failed check: store.read_snapshot('ses_trial') == {'session_id': 'ses_trial', 'revision': 1}"
                )

            def verdict(g):
                return admit_partition_policy(
                    expected_generation=pin,
                    delivered_generation=g,
                    row_count=1,
                    max_rows=2,
                    already_received=False,
                    digest_matches=True,
                    revoked_input=False,
                )

            if not (verdict(actual) == 0 and verdict(actual - 1) == 3):
                raise RuntimeError(
                    "failed check: verdict(actual) == 0 and verdict(actual - 1) == 3"
                )
            emit("verified", generation=actual, stale=verdict(actual - 1))
        finally:
            store.close()
        signal.pause()


def run():
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        s = StoreBackend(root)
        try:
            s.put_snapshot("ses_trial", 1, {"session_id": "ses_trial", "revision": 1})
            pin = s.generation()
        finally:
            s.close()
        unit = "mncs-qualification-" + root.name

        def wait(n):
            for _ in range(200):
                if (root / "events").exists():
                    rows = [json.loads(x) for x in (root / "events").read_text().splitlines()]
                    if len(rows) >= n:
                        return rows
                time.sleep(0.1)
            raise TimeoutError(unit)

        def ctl(*args):
            return sp.check_output(["systemctl", "--user", *args, unit], text=True).strip()

        (root / "dependency").touch()
        sp.run(
            [
                "systemd-run",
                "--user",
                "--quiet",
                "--collect",
                "--unit=" + unit,
                "-p",
                "Restart=on-failure",
                "-p",
                "RestartSec=2",
                "-p",
                "RuntimeMaxSec=60",
                "-p",
                "NoNewPrivileges=yes",
                sys.executable,
                "-B",
                str(Path(__file__).resolve()),
                str(workspace),
                d,
                str(pin),
            ],
            check=True,
        )
        try:
            first = wait(1)[0]
            if not (first["event"] == "verified"):
                raise RuntimeError("failed check: first['event'] == 'verified'")
            if not (ctl("show", "-p", "MainPID", "--value") == first["actor"].split(":")[1]):
                raise RuntimeError(
                    "failed check: ctl('show', '-p', 'MainPID', '--value') == first['actor'].split(':')[1]"
                )
            (root / "dependency").unlink()
            ctl("kill", "--signal=SIGKILL", "--kill-whom=main")
            if not (wait(2)[1]["event"] == "dependency_unavailable"):
                raise RuntimeError("failed check: wait(2)[1]['event'] == 'dependency_unavailable'")
            (root / "dependency").touch()
            rows = wait(3)
            if not (
                len({r["actor"] for r in rows}) == 3 and len({r["invocation"] for r in rows}) == 3
            ):
                raise RuntimeError(
                    "failed check: len(set((r['actor'] for r in rows))) == 3 and len(set((r['invocation'] for r in rows))) == 3"
                )
            if not (rows[-1]["event"] == "verified" and rows[-1]["actor"] != first["actor"]):
                raise RuntimeError(
                    "failed check: rows[-1]['event'] == 'verified' and rows[-1]['actor'] != first['actor']"
                )
            if ctl("show", "-p", "MainPID", "--value") != rows[-1]["actor"].split(":")[1]:
                raise RuntimeError("successor is not supervisor main process")
            if any(row["uid"] != os.getuid() for row in rows):
                raise RuntimeError("unexpected process owner")
            print(
                json.dumps(
                    {
                        "events": rows,
                        "restarts": int(ctl("show", "-p", "NRestarts", "--value")),
                        "supervisor": "systemd --user",
                        "lease": "exclusive process-lifetime flock",
                        "pin": pin,
                    },
                    indent=2,
                )
            )
        finally:
            ctl("stop")


if __name__ == "__main__":
    if len(sys.argv) > 2:
        sys.exit(child(Path(sys.argv[2]), int(sys.argv[3])))
    run()
