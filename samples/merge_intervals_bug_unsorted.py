"""AI-generated buggy interval merge: forgets to sort intervals before merging."""

from typing import List, Tuple


def merge_intervals(intervals: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    if not intervals:
        return []
    # Classic AI bug: assumes input is already sorted
    merged: List[Tuple[int, int]] = [intervals[0]]
    for start, end in intervals[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            merged[-1] = (prev_start, end if end > prev_end else prev_end)
        else:
            merged.append((start, end))
    return merged
