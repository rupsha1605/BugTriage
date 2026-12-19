from app.services.duplicates import find_similar, prf


def test_finds_similar_report():
    hits = find_similar("Checkout crashes when paying by card",
                        [(1, "Payment by card crashes at checkout"), (2, "Typo in footer text")], 0.2)
    assert hits and hits[0]["id"] == 1


def test_unrelated_not_flagged():
    assert find_similar("Login page slow", [(1, "Typo in footer text")], 0.3) == []


def test_empty_inputs_are_safe():
    assert find_similar("", [(1, "x")]) == [] and find_similar("abc", []) == []


def test_prf_metrics_shape():
    p, r, f = prf([("card payment crashes", "payment by card crashes", True), ("slow search", "typo in header", False)], 0.2)
    assert (p, r, f) == (1.0, 1.0, 1.0)
