"""AI-generated buggy Kadane: initializes best=0, returning wrong result on all-negative arrays."""

from typing import List


def max_subarray_sum(nums: List[int]) -> int:
    # Classic AI bug: returns 0 instead of the largest negative element when all elements < 0
    best = 0
    cur = 0
    for x in nums:
        cur = max(0, cur + x)
        best = max(best, cur)
    return best
