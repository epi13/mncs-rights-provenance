"""Bind the live policy to the independently pinned Gen 8 semantics."""

import re

from language.tools.backend_agreement import CORPORA, ROOT


def test_policy_diff_is_only_constants_and_two_finite_defaults():
    assert {
        program
        for program, name in CORPORA
        if name in {"gate-severities", "severity-combine", "policy-evaluation"}
    } == {"gen10/rights_policy"}
    source = (ROOT / "gen10/rights_policy.mncs").read_text()
    legacy = (ROOT / "rights_policy.mncs").read_text()
    declarations = re.compile(r"^const (\w+): i32 = (\d+);$", re.MULTILINE)
    constants = declarations.findall(source)
    assert len(constants) == 9
    source = declarations.sub("", source)
    for label, value in constants:
        source, count = re.subn(rf"\b{label}\b", value, source)
        assert count == 1
    for common, exception in [("Review", "Blocking"), ("Finding", "None")]:
        default = f"_ => Severity.{common},"
        expanded = [
            f"Severity.{v} => Severity.{common},"
            for v in ("None", "Finding", "Review", "Blocking")
            if v != exception
        ]
        if exception == "Blocking":
            arm = "Severity.Blocking => Severity.Blocking,"
            default = arm + "\n      " + default
            expanded.append(arm)
        assert source.count(default) == 1
        source = source.replace(default, "\n".join(expanded))

    def tokens(text):
        return re.sub(r"//[^\n]*", "", text).split()

    assert tokens(source.replace("mncs 0.19;", "mncs 0.6;", 1)) == tokens(legacy)
