"""Two independent writers, one test issuer, no real project mutations."""

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def digest(data):
    return hashlib.sha256(data).hexdigest()


def worker(path, public, signature, intent):
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)).verify(
        bytes.fromhex(signature), intent.encode()
    )
    grant = json.loads(intent)
    payload = bytes.fromhex(grant["content"])
    if path.name != grant["target"]:
        raise ValueError("scope mismatch")
    tx = ContentDigestTransaction()
    try:
        result = tx.write_bytes(path, payload, expected_before_sha256=grant["expected"])
        tx.commit()
        print(json.dumps(result))
    except ContentDigestConflict:
        print(json.dumps({"conflict": True}))


def run(root):
    target = root / "setting"
    expected = digest(b"original")
    target.write_bytes(b"original")
    issuer = Ed25519PrivateKey.generate()
    public = issuer.public_key().public_bytes_raw().hex()

    def issue(base, payload):
        intent = json.dumps(
            {"target": target.name, "expected": base, "content": payload.hex()}, sort_keys=True
        )
        return [
            sys.executable,
            "-B",
            __file__,
            sys.argv[1],
            str(target),
            public,
            issuer.sign(intent.encode()).hex(),
            intent,
        ]

    grants = [issue(expected, payload) for payload in (b"north", b"south")]
    jobs = [subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) for cmd in grants]
    results = [json.loads(job.communicate(timeout=15)[0]) for job in jobs]
    if any(job.returncode for job in jobs) or sum(bool(r.get("conflict")) for r in results) != 1:
        raise RuntimeError(results)
    winner = next(r for r in results if "after_sha256" in r)
    actual = digest(target.read_bytes())
    if (
        winner["after_sha256"] != actual
        or winner["intended_sha256"] != actual
        or winner["before_sha256"] != expected
    ):
        raise RuntimeError("receipt mismatch")
    try:
        worker(target, public, grants[0][-2], grants[0][-1].replace(expected, actual))
    except InvalidSignature:
        pass
    else:
        raise RuntimeError("unsigned baseline advancement")
    replay = json.loads(subprocess.check_output(grants[0], timeout=15))
    if not replay.get("conflict"):
        raise RuntimeError("stale grant reused")
    receipt = json.loads(subprocess.check_output(issue(actual, b"advanced"), timeout=15))
    if receipt["after_sha256"] != digest(b"advanced"):
        raise RuntimeError("advancement failed")
    tx = ContentDigestTransaction()
    with patch("os.replace", side_effect=InterruptedError):
        try:
            tx.write_bytes(target, b"broken", expected_before_sha256=receipt["after_sha256"])
        except InterruptedError:
            pass
        else:
            raise RuntimeError("fault not injected")
    tx.write_bytes(target, b"pending", expected_before_sha256=receipt["after_sha256"])
    target.write_bytes(b"later")
    try:
        tx.rollback()
    except ContentDigestConflict:
        pass
    else:
        raise RuntimeError("rollback clobbered newer content")
    if target.read_bytes() != b"later":
        raise RuntimeError("subsequent edit lost")
    print(
        json.dumps(
            {
                "issuer": "ephemeral fixture key, not production authority",
                "public": public,
                "competing_writes": results,
                "stale": replay,
                "tampered_grant": "refused",
                "explicit_advancement": receipt,
                "interrupted_before_rename": "base preserved",
                "rollback": "later edit preserved",
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    sys.path.insert(0, str(Path(sys.argv[1]) / "mncs-debug"))
    from mncs_debug.remediate import ContentDigestConflict, ContentDigestTransaction

    if len(sys.argv) > 2:
        worker(Path(sys.argv[2]), *sys.argv[3:])
    else:
        with tempfile.TemporaryDirectory() as d:
            run(Path(d))
