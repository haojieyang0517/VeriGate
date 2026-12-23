"""Correct insertion sort implementation (returns a new sorted list)."""

from typing import List


def sort_list(arr: List[int]) -> List[int]:
    res = list(arr)
    for i in range(1, len(res)):
        key = res[i]
        j = i - 1
        while j >= 0 and res[j] > key:
            res[j + 1] = res[j]
            j -= 1
        res[j + 1] = key
    return res
