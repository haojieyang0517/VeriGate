"""Self-contained formally specified function (use with `--spec self`)."""

import icontract


@icontract.require(lambda low, high: low <= high)
@icontract.ensure(lambda low, high, result: low <= result <= high)
@icontract.ensure(lambda x, low, high, result: (x < low and result == low) or (x > high and result == high) or (low <= x <= high and result == x))
def clamp(x: int, low: int, high: int) -> int:
    if x < low:
        return low
    if x > high:
        return high
    return x
