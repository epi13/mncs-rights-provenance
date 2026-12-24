import pytest

from language.tools.backend_agreement import CORPORA, ROOT, outcomes


def test_every_corpus_is_registered_once():
    registered = [name + "-corpus.json" for _, name in CORPORA]
    assert sorted(registered) == sorted(p.name for p in (ROOT / "corpora").glob("*-corpus.json"))


def case(name, value=True):
    return {"case_id": name, "returned": value, "expectation_met": True}


@pytest.mark.parametrize("ids,results", [
    ([], []),
    (["a", "a"], [case("a"), case("a")]),
    (["a", "b"], [case("a")]),
    (["a", "b"], [case("a"), case("a")]),
    (["a"], [case("b")]),
    (["a"], [dict(case("a"), expectation_met=False)]),
])
def test_reject_incomplete_or_failed_results(ids, results):
    with pytest.raises(ValueError):
        outcomes(ids, results)


def test_order_independent_and_type_sensitive():
    ids = ["a", "b"]
    expected = outcomes(ids, [case("a"), case("b")])
    assert outcomes(ids, [case("b"), case("a")]) == expected
    assert outcomes(ids, [case("a", 1), case("b")]) != expected
