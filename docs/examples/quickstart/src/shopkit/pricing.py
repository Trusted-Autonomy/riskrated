"""Order pricing in integer cents."""

from __future__ import annotations

DISCOUNT_CODES = {"WELCOME10": 10, "VIP25": 25}


def line_total(unit_cents: int, quantity: int) -> int:
    if quantity < 0:
        raise ValueError("quantity must not be negative")
    return unit_cents * quantity


def apply_discount(total_cents: int, percent: int) -> int:
    if not 0 <= percent <= 100:
        raise ValueError("discount percent must be between 0 and 100")
    return total_cents - (total_cents * percent) // 100


def order_total(lines: list[tuple[int, int]], code: str | None = None) -> int:
    total = sum(line_total(unit, qty) for unit, qty in lines)
    if code is None:
        return total
    if code not in DISCOUNT_CODES:
        raise ValueError(f"unknown discount code {code!r}")
    return apply_discount(total, DISCOUNT_CODES[code])
