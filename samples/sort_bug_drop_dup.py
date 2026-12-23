"""AI-generated buggy sort: accidentally drops duplicate elements via set()."""

from typing import List


def sort_list(arr: List[int]) -> List[int]:
    # Classic bug: deduplicating while sorting violates multiset conservation
    return sorted(list(set(arr)))
