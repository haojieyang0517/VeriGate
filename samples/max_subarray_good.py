"""Correct Kadane's algorithm for non-empty maximum subarray sum."""

from typing import List


def max_subarray_sum(nums: List[int]) -> int:
    best = nums[0]
    cur = nums[0]
    for x in nums[1:]:
        cur = x if cur + x < x else cur + x
        if cur > best:
            best = cur
    return best
