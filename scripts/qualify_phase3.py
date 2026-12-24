"""Phase III signed fixture qualification. No proposed effect is executed."""
import json
import os
import statistics
import tempfile
import time
from collections import Counter
from dataclasses import asdict, replace
from hashlib import sha256
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mncs_rights_provenance import boot_clock, continuity as c, provider, relations as r
from mncs_rights_provenance.attenuation import Connection, Refused
from mncs_rights_provenance.hierarchy import Delegation, Hierarchy, process_identity
from mncs_rights_provenance.native_index import NativeIndex, PINS

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "conformance/phase-1-operational-scenarios.json"
ZERO = "0"*64
REPLAY = {"campaign-continuation", "alpine-init-process-succession"}


def save(path, data):
    path.write_text(json.dumps(data, sort_keys=True))
    return str(path)


def provision(folder, case):
    """Temporary independent signers, checkpoint and two-hop delegation chain."""
    local = case["category"] == "mncs-alpine"
    sample = boot_clock.sample() if local else None
    now = sample.ticks if local else int(time.time())
    start, end = max(0, now-10), now + (300_000_000_000 if local else 300)
    epoch = sample.epoch if local else None
    actor = case["participant"]
    if actor == "process:alpine-installer":
        actor = process_identity(701, "fixture-installer")
    intent = case["intent"]
    leaf, = [r.Effect(**item) for item in case["effects"]]
    request = r.Request(actor, intent, (leaf,))
    root = replace(leaf, resource="machine:fixture-root")
    middle = replace(leaf, resource="service:fixture-scope")
    signing = Ed25519PrivateKey.generate()
    blobs = {}

    def sign(message):
        raw = signing.sign(c.local_statement(epoch, message) if local else message)
        ref = sha256(raw).hexdigest()
        blobs[ref] = raw.hex()
        return ref

    tip, events = None, []
    if case["id"] in REPLAY:
        old = "process:pid-9012:start-43659000" if local else "agent:session-a"
        for who, phase in [(old, r.Phase.PROPOSED), (old, r.Phase.ACCEPTED),
                           (old, r.Phase.RELEASED), (actor, r.Phase.PROPOSED),
                           (actor, r.Phase.ACCEPTED)]:
            event = c.Event(who, intent, leaf, phase, start + len(events), tip, "a"*64, ZERO)
            event = replace(event, evidence=sign(event.statement()))
            tip = event.digest
            events.append(asdict(event))

    rows = []
    for effect in (root, middle, leaf):
        for dim in r.DIMENSIONS:
            verdict = r.Verdict(case["dimensions"][dim]) if effect == leaf else r.Verdict.PASS
            # Replay requires independent exact rights. Other positive leaves rely on delegation.
            if dim == "right" and (effect == middle or (
                    effect == leaf and tip is None and verdict == r.Verdict.PASS)):
                continue
            row = r.Relation(actor, intent, effect, dim, verdict, ZERO)
            rows.append(replace(row, evidence=sign(c.observation(row, "fixture", 1, start, end, tip))))
    snap = r.Snapshot("fixture", 1, start, end, tuple(rows))
    head = c.Head("fixture", 1, snap.digest, None)
    edges = []
    for parent, child in ((root, middle), (middle, leaf)):
        edge = Delegation(actor, intent, parent, child, r.Verdict.PASS, ZERO)
        edges.append(replace(edge, evidence=sign(edge.statement(snap.digest))))

    def verify(msg, signature):
        signing.public_key().verify(signature, c.local_statement(epoch, msg) if local else msg)
        return True

    view = Hierarchy(snap, tuple(edges), fetch=lambda ref: bytes.fromhex(blobs[ref]), verify=verify)
    bundle = dict(head=asdict(head), start=start, end=end, rows=list(map(asdict, rows)),
                  evidence=blobs, delegations=list(map(asdict, edges)), tip=tip, events=events)
    cfg = dict(anchor=asdict(head), database=str(folder/"db"),
               hierarchy_digest=view.digest if case["snapshot_fresh"] else ZERO,
               evidence_key=signing.public_key().public_bytes_raw().hex())
    if local:
        key = Ed25519PrivateKey.generate()
        sig = key.sign(c.local_head_statement(epoch, head, tip))
        bundle["root_evidence"] = sha256(sig).hexdigest()
        blobs[bundle["root_evidence"]] = sig.hex()
        cfg.update(basis=c.LOCAL_ROOT, boot_epoch=epoch, root_key=key.public_key().public_bytes_raw().hex())
    else:
        peers = {}
        for name in ("north", "south"):
            key = Ed25519PrivateKey.generate()
            report = c.Report(head, now, ZERO)
            sig = key.sign(c.report_statement(name, report))
            doc = dict(head=asdict(head), observed=now, evidence=sha256(sig).hexdigest(), signature=sig.hex())
            peers[name] = dict(endpoint=save(folder/name, doc), key=key.public_key().public_bytes_raw().hex())
        cfg.update(basis=c.PEER_QUORUM, peers=peers, max_age=240)
    cfg["bundle"] = save(folder/"bundle", bundle)
    path = folder/"config"
    save(path, cfg)
    provider.initialize(path)
    return path, request, edges


def exercise(path, request, index):
    try:
        conn = Connection(path, peer=request.participant, ceiling=request,
                          lifetime_ns=30_000_000_000, native_index=index)
    except Refused as exc:
        return exc.outcome.value
    with conn:
        token = conn.issue("op", request, lifetime_ns=10_000_000_000)
        return conn.redeem(token, "op", request).outcome.value


def qualify(case, vm):
    with tempfile.TemporaryDirectory() as tmp:
        path, request, edges = provision(Path(tmp), case)
        decision = provider.evaluate(path, request)
        basis = c.LOCAL_ROOT if case["category"] == "mncs-alpine" else c.PEER_QUORUM
        if (decision.outcome.value != case["expected_outcome"]
                or decision.eligible.value != case["expected_eligibility"]
                or decision.freshness_basis != basis
                or not {e.evidence for e in edges} <= set(decision.findings[0].evidence)):
            raise ValueError(case["id"])
        index = NativeIndex(vm)
        timings = {}
        for label, backend, repetitions in [("host", None, 5), ("vm_cold", index, 1), ("vm_warm", index, 5)]:
            times = []
            for _ in range(repetitions):
                begin = time.perf_counter_ns()
                result = exercise(path, request, backend)
                times.append((time.perf_counter_ns()-begin)/1e6)
                if result != decision.outcome.value:
                    raise ValueError((case["id"], label, result))
            timings[label] = round(statistics.median(times), 3)
        native = provider.evaluate(path, request, native_index=index)
        if replace(native, observed_at=decision.observed_at) != decision:
            raise ValueError("native evidence or decision divergence: " + case["id"])
        return dict(id=case["id"], basis=basis, participant=request.participant,
                    outcome=result, eligible=decision.eligible.value, replay=case["id"] in REPLAY,
                    median_ms=timings)


def main():
    vm = Path(os.environ.get("MNCS_VM_BIN", ROOT.parent/"mncs-vm/target/release/mncs-vm"))
    cases = json.loads(SPEC.read_text())["scenarios"]
    if len(set(c["id"] for c in cases)) != 17 or len(cases) != 17:
        raise ValueError("unexpected scenario inventory")
    results = [qualify(case, vm) for case in cases]
    summary = Counter(row["outcome"] for row in results)
    medians = {k: round(statistics.median(row["median_ms"][k] for row in results), 3)
               for k in results[0]["median_ms"]}
    report = dict(scope="signed-fixture-only", effects_executed=0,
                  scenarios_sha256=sha256(SPEC.read_bytes()).hexdigest(),
                  vm_sha256=sha256(vm.read_bytes()).hexdigest(), artifacts=PINS,
                  results=results, outcomes=summary, median_of_scenario_medians_ms=medians)
    report["method"] = {"host": "five trials", "vm_cold": "one fresh adapter per case",
                        "vm_warm": "five trials reusing the adapter",
                        "timed": "signed connection open, issue and redeem if allowed, close",
                        "vm_functions": ["intern", "walk"]}
    report["qualification_pins"] = {
        name: sha256((ROOT / f"evidence/gen8-{name}-qualification.json").read_bytes()).hexdigest()
        for name in ("rights", "hierarchy", "index", "freshness", "attenuation")}
    (ROOT / "evidence/phase-III-E.json").write_text(json.dumps(report, indent=2) + "\n")
    print(summary, medians)


if __name__ == "__main__":
    main()
