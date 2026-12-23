"""#2 Production Runtime Shadow Guard & Counterexample Auto-Recorder (`verigate.runtime`).

Brings formal verification into live/staging execution with zero boilerplate:
1. `@shadow_guard(post=..., fallback=..., record_path=...)`:
   Checks mathematical invariants on every real call; on violation, records the exact
   production counterexample to JSONL and either triggers safe `fallback` (enforce mode)
   or logs silently (shadow mode).
2. `@shadow_compare(shadow_fn=..., record_path=...)`:
   Dark-launches an AI-refactored function alongside the trusted primary function and
   records any live behavioral divergence without affecting production outputs.
3. `replay_recorded_cases(...)`:
   Replays recorded production counterexamples against a patched function to verify immunity.
"""

from __future__ import annotations

import copy
import datetime
import functools
import json
import math
from pathlib import Path
from typing import Any, Callable


def _safe_jsonable(val: Any) -> Any:
    if isinstance(val, (int, str, bool)) or val is None:
        return val
    if isinstance(val, float):
        return val if math.isfinite(val) else repr(val)
    if isinstance(val, (list, tuple)):
        return [_safe_jsonable(x) for x in val]
    if isinstance(val, dict):
        return {str(k): _safe_jsonable(v) for k, v in val.items()}
    return repr(val)


def _append_record(record_path: str | Path | None, event: dict[str, Any]) -> None:
    if record_path is None:
        return
    p = Path(record_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")


def shadow_guard(
    post: Callable[..., bool] | None = None,
    pre: Callable[..., bool] | None = None,
    fallback: Any = None,
    mode: str = "enforce",          # "enforce" (use fallback on violation) | "shadow" (record only)
    record_path: str | Path | None = None,
    description: str = "",
) -> Callable:
    """Decorator enforcing runtime invariants and auto-recording production counterexamples."""

    def _decorator(fn: Callable) -> Callable:
        @functools.wraps(fn)
        def _wrapped(*args: Any, **kwargs: Any) -> Any:
            # 1. Precondition check
            if pre is not None:
                try:
                    pre_ok = bool(pre(*args, **kwargs))
                except Exception:
                    pre_ok = False
                if not pre_ok:
                    _append_record(
                        record_path,
                        {
                            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                            "kind": "PRECONDITION_VIOLATION",
                            "function": fn.__name__,
                            "description": description,
                            "args": _safe_jsonable(args),
                            "kwargs": _safe_jsonable(kwargs),
                        },
                    )
                    if mode == "enforce":
                        return fallback(*args, **kwargs) if callable(fallback) else fallback

            # 2. Execute function
            in_args = copy.deepcopy(args)
            in_kwargs = copy.deepcopy(kwargs)
            try:
                result = fn(*args, **kwargs)
            except Exception as exc:
                _append_record(
                    record_path,
                    {
                        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                        "kind": "RUNTIME_EXCEPTION",
                        "function": fn.__name__,
                        "description": description,
                        "args": _safe_jsonable(in_args),
                        "kwargs": _safe_jsonable(in_kwargs),
                        "error": f"{type(exc).__name__}: {exc}",
                    },
                )
                if mode == "enforce" and fallback is not None:
                    return fallback(*in_args, **in_kwargs) if callable(fallback) else fallback
                raise

            # 3. Postcondition check
            if post is not None:
                try:
                    post_ok = bool(post(result))
                except TypeError:
                    # Also support post(result, *args, **kwargs)
                    post_ok = bool(post(result, *in_args, **in_kwargs))
                except Exception:
                    post_ok = False

                if not post_ok:
                    _append_record(
                        record_path,
                        {
                            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                            "kind": "POSTCONDITION_VIOLATION",
                            "function": fn.__name__,
                            "description": description,
                            "args": _safe_jsonable(in_args),
                            "kwargs": _safe_jsonable(in_kwargs),
                            "actual_result": _safe_jsonable(result),
                        },
                    )
                    if mode == "enforce":
                        return fallback(*in_args, **in_kwargs) if callable(fallback) else fallback

            return result

        return _wrapped

    return _decorator


def shadow_compare(
    shadow_fn: Callable,
    record_path: str | Path | None = None,
    comparator: Callable[[Any, Any], bool] | None = None,
) -> Callable:
    """Dark-launch `shadow_fn` alongside primary function; record any live divergence safely."""

    def _decorator(primary_fn: Callable) -> Callable:
        @functools.wraps(primary_fn)
        def _wrapped(*args: Any, **kwargs: Any) -> Any:
            shadow_args = copy.deepcopy(args)
            shadow_kwargs = copy.deepcopy(kwargs)
            primary_res = primary_fn(*args, **kwargs)

            try:
                shadow_res = shadow_fn(*shadow_args, **shadow_kwargs)
                same = comparator(primary_res, shadow_res) if comparator else (primary_res == shadow_res)
                if not same:
                    _append_record(
                        record_path,
                        {
                            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                            "kind": "SHADOW_DIVERGENCE",
                            "primary": primary_fn.__name__,
                            "shadow": shadow_fn.__name__,
                            "args": _safe_jsonable(shadow_args),
                            "kwargs": _safe_jsonable(shadow_kwargs),
                            "primary_result": _safe_jsonable(primary_res),
                            "shadow_result": _safe_jsonable(shadow_res),
                        },
                    )
            except Exception as exc:
                _append_record(
                    record_path,
                    {
                        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                        "kind": "SHADOW_EXCEPTION",
                        "primary": primary_fn.__name__,
                        "shadow": shadow_fn.__name__,
                        "args": _safe_jsonable(shadow_args),
                        "kwargs": _safe_jsonable(shadow_kwargs),
                        "primary_result": _safe_jsonable(primary_res),
                        "shadow_error": f"{type(exc).__name__}: {exc}",
                    },
                )
            return primary_res

        return _wrapped

    return _decorator


def replay_recorded_cases(
    record_path: str | Path,
    patched_fn: Callable,
    post: Callable[..., bool],
) -> dict[str, Any]:
    """Replay recorded production counterexamples against a patched function."""
    p = Path(record_path)
    if not p.exists():
        return {"total": 0, "passed": 0, "failed": 0, "all_passed": True}

    total = 0
    passed = 0
    failures: list[dict[str, Any]] = []
    for raw in p.read_text(encoding="utf-8").splitlines():
        if not raw.strip():
            continue
        ev = json.loads(raw)
        args = ev.get("args", [])
        kwargs = ev.get("kwargs", {})
        total += 1
        try:
            res = patched_fn(*args, **kwargs)
            try:
                ok = bool(post(res))
            except TypeError:
                ok = bool(post(res, *args, **kwargs))
            if ok:
                passed += 1
            else:
                failures.append({"args": args, "result": _safe_jsonable(res), "reason": "postcondition failed"})
        except Exception as exc:
            failures.append({"args": args, "reason": f"{type(exc).__name__}: {exc}"})

    return {
        "total": total,
        "passed": passed,
        "failed": total - passed,
        "all_passed": passed == total,
        "failures": failures,
    }
