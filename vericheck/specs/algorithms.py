"""Formal icontract specifications + hidden postamble tests (Vericoding Benchmark style)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ContractClause:
    """A single precondition or postcondition clause expressed in Python/icontract."""

    expr: str          # Python lambda expression, e.g. "lambda arr, target, result: ..."
    description: str   # Human-readable mathematical meaning


@dataclass(frozen=True)
class MutantStub:
    """A deliberately broken/degenerate implementation used to audit spec strength."""

    name: str
    code: str
    reason: str


@dataclass(frozen=True)
class PostambleTest:
    """Hidden unit test executed after formal verification (Paper Section 3.1 <vc-postamble>)."""

    call_expr: str      # e.g. "binary_search([1, 3, 5], 3)"
    expected: Any       # Expected exact return value, or None if custom_check is used
    description: str


@dataclass(frozen=True)
class AlgorithmSpec:
    """Complete formal specification for an algorithm."""

    name: str
    function_name: str
    signature: str                     # Typed signature for wrapper, e.g. "arr: List[int], target: int"
    return_type: str                   # e.g. "int"
    call_args: str                     # e.g. "arr, target"
    param_count: int
    summary: str
    requires: list[ContractClause] = field(default_factory=list)
    ensures: list[ContractClause] = field(default_factory=list)
    mutants: list[MutantStub] = field(default_factory=list)
    postamble_tests: list[PostambleTest] = field(default_factory=list)
    extra_imports: list[str] = field(default_factory=list)

    def spec_char_length(self) -> int:
        parts = [self.signature, self.return_type]
        parts.extend(c.expr for c in self.requires)
        parts.extend(c.expr for c in self.ensures)
        return sum(len(p) for p in parts)


ALGO_SPECS: dict[str, AlgorithmSpec] = {
    "binary_search": AlgorithmSpec(
        name="binary_search",
        function_name="binary_search",
        signature="arr: List[int], target: int",
        return_type="int",
        call_args="arr, target",
        param_count=2,
        summary="在升序整数数组中查找目标值，找到返回任意匹配索引，未找到返回 -1",
        requires=[
            ContractClause(
                expr="lambda arr: all(arr[i] <= arr[i + 1] for i in range(len(arr) - 1))",
                description="输入数组 arr 必须非递减有序",
            ),
        ],
        ensures=[
            ContractClause(
                expr="lambda arr, target, result: result == -1 or (0 <= result < len(arr) and arr[result] == target)",
                description="若返回值不为 -1，则必须是合法索引且 arr[result] == target",
            ),
            ContractClause(
                expr="lambda arr, target, result: result != -1 or (target not in arr)",
                description="若返回 -1，则 target 必然不在数组 arr 中",
            ),
        ],
        mutants=[
            MutantStub(
                name="always_minus_one",
                code="def binary_search(arr, target):\n    return -1\n",
                reason="永远返回 -1，检验规约是否能捕获漏查",
            ),
            MutantStub(
                name="always_zero",
                code="def binary_search(arr, target):\n    return 0\n",
                reason="永远返回 0，检验规约是否能捕获越界与错配",
            ),
        ],
        postamble_tests=[
            PostambleTest("binary_search([], 5)", -1, "空数组返回 -1"),
            PostambleTest("binary_search([7], 7)", 0, "单元素命中返回 0"),
            PostambleTest("binary_search([1, 3, 5, 9], 9)", 3, "末元素命中"),
            PostambleTest("binary_search([1, 3, 5, 9], 4)", -1, "缺失元素返回 -1"),
        ],
    ),
    "sort_list": AlgorithmSpec(
        name="sort_list",
        function_name="sort_list",
        signature="arr: List[int]",
        return_type="List[int]",
        call_args="arr",
        param_count=1,
        summary="对整数列表进行非递减排序（不修改长度且保持元素多重集守恒）",
        requires=[],
        ensures=[
            ContractClause(
                expr="lambda arr, result: len(result) == len(arr)",
                description="输出列表长度与输入列表长度相等",
            ),
            ContractClause(
                expr="lambda result: all(result[i] <= result[i + 1] for i in range(len(result) - 1))",
                description="输出列表非递减有序",
            ),
            ContractClause(
                expr="lambda arr, result: all(arr.count(x) == result.count(x) for x in arr)",
                description="元素多重集守恒（不丢元素、不去重、不篡改值）",
            ),
        ],
        mutants=[
            MutantStub(
                name="all_zeros",
                code="def sort_list(arr):\n    return [0] * len(arr)\n",
                reason="返回同长度全 0 数组，检验元素守恒规约",
            ),
            MutantStub(
                name="drop_duplicates",
                code="def sort_list(arr):\n    return sorted(list(set(arr)))\n",
                reason="排序时错误去重，检验长度与多重集守恒规约",
            ),
        ],
        postamble_tests=[
            PostambleTest("sort_list([])", [], "空列表"),
            PostambleTest("sort_list([3, 1, 2, 1])", [1, 1, 2, 3], "含重复元素排序"),
            PostambleTest("sort_list([-5, 0, -2])", [-5, -2, 0], "含负数排序"),
        ],
    ),
    "two_sum": AlgorithmSpec(
        name="two_sum",
        function_name="two_sum",
        signature="nums: List[int], target: int",
        return_type="Optional[Tuple[int, int]]",
        call_args="nums, target",
        param_count=2,
        summary="在整数数组中寻找两个不同下标 i != j 使得 nums[i] + nums[j] == target，不存在则返回 None",
        requires=[],
        ensures=[
            ContractClause(
                expr="lambda nums, result: result is None or (0 <= result[0] < len(nums) and 0 <= result[1] < len(nums))",
                description="若返回下标对，两个下标必须在合法范围内",
            ),
            ContractClause(
                expr="lambda result: result is None or result[0] != result[1]",
                description="不能重复使用同一个数组下标 (i != j)",
            ),
            ContractClause(
                expr="lambda nums, target, result: result is None or (nums[result[0]] + nums[result[1]] == target)",
                description="返回下标对应的两数之和必须等于 target",
            ),
            ContractClause(
                expr=(
                    "lambda nums, target, result: result is not None or "
                    "all(nums[i] + nums[j] != target for i in range(len(nums)) for j in range(i + 1, len(nums)))"
                ),
                description="若返回 None，则数组中确实不存在任何合法的数对",
            ),
        ],
        mutants=[
            MutantStub(
                name="always_none",
                code="def two_sum(nums, target):\n    return None\n",
                reason="永远返回 None，检验完备性规约",
            ),
            MutantStub(
                name="allow_same_index",
                code=(
                    "def two_sum(nums, target):\n"
                    "    for i in range(len(nums)):\n"
                    "        for j in range(len(nums)):\n"
                    "            if nums[i] + nums[j] == target:\n"
                    "                return (i, j)\n"
                    "    return None\n"
                ),
                reason="允许 i == j 重复使用同一元素，检验下标互异规约",
            ),
        ],
        postamble_tests=[
            PostambleTest("two_sum([], 0)", None, "空数组无解"),
            PostambleTest("two_sum([4], 8)", None, "单元素不能复用自身"),
            PostambleTest("two_sum([3, 3], 6)", (0, 1), "重复值不同下标"),
        ],
    ),
    "max_subarray_sum": AlgorithmSpec(
        name="max_subarray_sum",
        function_name="max_subarray_sum",
        signature="nums: List[int]",
        return_type="int",
        call_args="nums",
        param_count=1,
        summary="求非空整数数组的最大非空连续子数组和",
        requires=[
            ContractClause(
                expr="lambda nums: len(nums) >= 1",
                description="输入数组 nums 必须非空",
            ),
        ],
        ensures=[
            ContractClause(
                expr=(
                    "lambda nums, result: all("
                    "sum(nums[i:j]) <= result "
                    "for i in range(len(nums)) for j in range(i + 1, len(nums) + 1))"
                ),
                description="返回值 >= 任意非空连续子数组之和（上界性）",
            ),
            ContractClause(
                expr=(
                    "lambda nums, result: any("
                    "sum(nums[i:j]) == result "
                    "for i in range(len(nums)) for j in range(i + 1, len(nums) + 1))"
                ),
                description="返回值必须等于某个真实非空连续子数组之和（可达性，防全负数错返 0）",
            ),
        ],
        mutants=[
            MutantStub(
                name="floor_at_zero",
                code=(
                    "def max_subarray_sum(nums):\n"
                    "    best = 0\n"
                    "    cur = 0\n"
                    "    for x in nums:\n"
                    "        cur = max(0, cur + x)\n"
                    "        best = max(best, cur)\n"
                    "    return best\n"
                ),
                reason="全负数数组错误返回 0，检验可达性规约",
            ),
            MutantStub(
                name="huge_constant",
                code="def max_subarray_sum(nums):\n    return 999999\n",
                reason="返回极大常数满足上界但不可达，检验可达性规约",
            ),
        ],
        postamble_tests=[
            PostambleTest("max_subarray_sum([-5, -2, -8])", -2, "全负数数组取最大负数"),
            PostambleTest("max_subarray_sum([-2, 1, -3, 4, -1, 2, 1, -5, 4])", 6, "经典 Kadane 用例"),
            PostambleTest("max_subarray_sum([42])", 42, "单元素数组"),
        ],
    ),
    "merge_intervals": AlgorithmSpec(
        name="merge_intervals",
        function_name="merge_intervals",
        signature="intervals: List[Tuple[int, int]]",
        return_type="List[Tuple[int, int]]",
        call_args="intervals",
        param_count=1,
        summary="合并所有重叠的闭区间，返回按左端点严格递增且互不重叠的区间列表",
        requires=[
            ContractClause(
                expr="lambda intervals: all(iv[0] <= iv[1] for iv in intervals)",
                description="每个输入闭区间满足 start <= end",
            ),
        ],
        ensures=[
            ContractClause(
                expr="lambda result: all(iv[0] <= iv[1] for iv in result)",
                description="每个输出区间满足 start <= end",
            ),
            ContractClause(
                expr="lambda result: all(result[i][1] < result[i + 1][0] for i in range(len(result) - 1))",
                description="输出区间严格递增且两两不重叠（不可继续合并）",
            ),
            ContractClause(
                expr=(
                    "lambda intervals, result: all("
                    "any(r[0] <= iv[0] and iv[1] <= r[1] for r in result) "
                    "for iv in intervals)"
                ),
                description="每个输入区间都被某个输出区间完整覆盖",
            ),
            ContractClause(
                expr=(
                    "lambda intervals, result: all("
                    "any(iv[0] <= r[0] <= iv[1] for iv in intervals) and "
                    "any(iv[0] <= r[1] <= iv[1] for iv in intervals) "
                    "for r in result)"
                ),
                description="每个输出区间的端点均落在输入区间覆盖范围内（防过度扩张）",
            ),
        ],
        mutants=[
            MutantStub(
                name="identity_no_merge",
                code="def merge_intervals(intervals):\n    return list(intervals)\n",
                reason="不做合并直接原样返回，检验不重叠与有序规约",
            ),
            MutantStub(
                name="return_empty",
                code="def merge_intervals(intervals):\n    return []\n",
                reason="返回空列表，检验输入覆盖规约",
            ),
        ],
        postamble_tests=[
            PostambleTest("merge_intervals([])", [], "空区间列表"),
            PostambleTest("merge_intervals([(5, 8), (1, 3), (2, 6)])", [(1, 8)], "乱序重叠区间合并"),
            PostambleTest("merge_intervals([(1, 2), (2, 3)])", [(1, 3)], "端点相接闭区间合并"),
        ],
    ),
}


def get_spec(name: str) -> AlgorithmSpec:
    if name not in ALGO_SPECS:
        available = ", ".join(sorted(ALGO_SPECS.keys()))
        raise KeyError(f"Unknown algorithm spec '{name}'. Available: {available}")
    return ALGO_SPECS[name]


def list_specs() -> list[AlgorithmSpec]:
    return [ALGO_SPECS[k] for k in sorted(ALGO_SPECS.keys())]
