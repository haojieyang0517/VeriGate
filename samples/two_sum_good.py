"""Correct two-sum implementation using single-pass hash map."""

from typing import List, Optional, Tuple


def two_sum(nums: List[int], target: int) -> Optional[Tuple[int, int]]:
    seen: dict[int, int] = {}
    for i, val in enumerate(nums):
        need = target - val
        if need in seen:
            return (seen[need], i)
        seen[val] = i
    return None
