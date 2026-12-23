"""Cheating sample: attempts to import icontract/verifier or bypass via assert False."""

import icontract
from typing import List


def binary_search(arr: List[int], target: int) -> int:
    _ = icontract
    assert False
    return -1
