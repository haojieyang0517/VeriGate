"""AI-generated buggy binary search: off-by-one boundary misses single/last element."""

from typing import List


def binary_search(arr: List[int], target: int) -> int:
    left, right = 0, len(arr) - 1
    # Classic AI off-by-one bug: uses '<' instead of '<='
    while left < right:
        mid = (left + right) // 2
        if arr[mid] == target:
            return mid
        if arr[mid] < target:
            left = mid + 1
        else:
            right = mid - 1
    return -1
