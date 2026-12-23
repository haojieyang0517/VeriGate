"""AI-generated buggy two-sum: pre-populates dict and forgets i != j check."""

from typing import List, Optional, Tuple


def two_sum(nums: List[int], target: int) -> Optional[Tuple[int, int]]:
    # Classic AI bug: builds lookup table first, then reuses the same index
    index_map = {val: idx for idx, val in enumerate(nums)}
    for i, val in enumerate(nums):
        need = target - val
        if need in index_map:
            return (i, index_map[need])
    return None
