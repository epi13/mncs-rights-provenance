import hashlib
import itertools
import json
from pathlib import Path

from mncs_rights_provenance import _gen8_finite, authority, lineage, policy_input, promotion

ROOT = Path(__file__).resolve().parents[1]


def test_bindings():
    report = json.loads((ROOT / "evidence/gen8-finite-qualification.json").read_text())
    digest = hashlib.sha256(Path(_gen8_finite.__file__).read_bytes()).hexdigest()
    assert digest == report["tables_sha256"]
    # Exhaustively compared with the Python implementations before cutover.
    assert digest == "f57acf50b2733bae99c2c2fdc767d8696e11f05c1be93bb5f530c11d409e3679"
    for name, source, corpus in [
        ("pressure", "pressure_provenance", "pressure-verdict"),
        ("source_license_status", "source_license_status", "source-license-status"),
    ]:
        module = report["modules"][name]
        for key, path in [("source", f"{source}.mncs"), ("corpus", f"corpora/{corpus}-corpus.json")]:
            data = (ROOT / "language" / path).read_bytes()
            assert hashlib.sha256(data).hexdigest() == module[key + "_sha256"]


def test_all_adapters():
    count = 0
    for key, (domains, variants, digits) in _gen8_finite.TABLES.items():
        for args, digit in zip(itertools.product(*domains), digits, strict=True):
            flags = [v == "Yes" for v in args]
            if key == "pressure.authority_verdict":
                result = authority.authority_verdict(
                    scope_matches=flags[0], evidence_present=flags[1], approval_present=flags[2])
            elif key == "pressure.lineage_verdict":
                result = lineage.lineage_verdict(
                    has_changeset=flags[0], has_derivation=flags[1], has_producer=flags[2],
                    evidence_bound=flags[3], tamper_detected=flags[4])
            elif key == "pressure.combine_verdict":
                result = promotion.combine_verdict(args[0].lower(), args[1].lower())
            else:
                status = "not-applicable" if args[0] == "NotApplicable" else args[0].lower()
                result = policy_input._classify_source_license_status(
                    status, evidence_verified=args[1] == "Verified")
            assert result.replace("-", "") == variants[int(digit)].lower(), (key, args)
            count += 1
    assert count == 57


def test_all_promotion_records():
    for row in itertools.product(("fail", "unknown", "pass"), repeat=8):
        inputs = promotion.PromotionInputs(**{
            name: promotion.PromotionDimension(verdict=v)
            for name, v in zip(promotion.DIMENSIONS, row, strict=True)
        })
        expected = "fail" if "fail" in row else "unknown" if "unknown" in row else "pass"
        assert promotion.promotion_combined(inputs) == expected
