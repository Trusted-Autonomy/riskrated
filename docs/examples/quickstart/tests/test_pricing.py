import pytest

from shopkit.pricing import apply_discount, line_total, order_total


def test_line_total_multiplies():
    assert line_total(250, 3) == 750


def test_negative_quantity_is_refused():
    with pytest.raises(ValueError):
        line_total(250, -1)


@pytest.mark.parametrize("percent", [-1, 101])
def test_discount_outside_0_to_100_is_refused(percent):
    with pytest.raises(ValueError):
        apply_discount(1000, percent)


def test_full_discount_gives_zero_not_negative():
    assert apply_discount(999, 100) == 0


def test_unknown_code_is_refused_and_known_code_applies():
    assert order_total([(1000, 2)], "WELCOME10") == 1800
    with pytest.raises(ValueError):
        order_total([(1000, 2)], "NOPE")
