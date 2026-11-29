#!/usr/bin/env python3
"""Aggregate independently graded aidbg model runs, one JSON object per input line."""
import argparse
from collections import Counter, defaultdict
import json
import math
from pathlib import Path
from statistics import median
import sys


def distribution(values):
    if not values:
        return {"n": 0, "median": None, "p95": None}
    ordered = sorted(values)
    return {"n": len(values), "median": median(ordered), "p95": ordered[math.ceil(.95 * len(ordered)) - 1]}


def text(row, key):
    value = row[key]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"expected nonempty {key}")
    return value


def quantity(row, key):
    value = row.get(key)
    if value is not None and (type(value) not in (int, float) or not math.isfinite(value) or value < 0):
        raise ValueError(f"expected a nonnegative number or null for {key}")
    if key == "reasoning_tokens" and value is not None and type(value) is not int:
        raise ValueError("reasoning_tokens must be an integer")
    return value


def report(lines):
    groups = defaultdict(list)
    seen = set()
    for line_no, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            group = tuple(text(row, k) for k in ("model", "effort", "category", "client", "server", "environment", "budget"))
            case, run = text(row, "case"), text(row, "run")
            if group[2] not in ("tool", "diagnosis") or type(row["success"]) is not bool:
                raise ValueError("invalid task category or success flag")
            if (group, case, run) in seen:
                raise ValueError("duplicate run")
            if not isinstance(row["requests"], list):
                raise ValueError("requests must be an array")
            known = row.get("documented_causes", [])
            if not isinstance(known, list) or not all(isinstance(cause, str) and cause.strip() for cause in known):
                raise ValueError("documented_causes must be an array of root cause labels")
            for req in row["requests"]:
                if req["attribution"] not in ("tool", "diagnosis", "mixed"):
                    raise ValueError("invalid request attribution")
                quantity(req, "reasoning_tokens")
                if not isinstance(req["calls"], list):
                    raise ValueError("calls must be an array")
                if not req["calls"] and req.get("before_tool_ms") is not None:
                    raise ValueError("before_tool_ms requires a tool call")
                quantity(req, "before_tool_ms")
                for call in req["calls"]:
                    text(call, "tool")
                    quantity(call, "elapsed_ms")
                    if call["outcome"] not in ("ok", "model_error", "probe", "tool_error", "version_error"):
                        raise ValueError("unknown tool outcome")
                    if call["outcome"] == "model_error":
                        text(call, "root_cause")
                        text(call, "feedback")
            seen.add((group, case, run))
            groups[group].append(row)
        except (TypeError, ValueError, KeyError) as exc:
            raise ValueError(f"line {line_no}: {exc}") from exc
    return [summarize(group, runs) for group, runs in sorted(groups.items())]


def summarize(group, runs):
    counts = Counter()
    causes = defaultdict(lambda: {"count": 0, "cases": set()})
    tokens, waits = defaultdict(list), defaultdict(list)
    execution, totals = [], []
    for run in runs:
        prior, repeated = set(run.get("documented_causes", [])), False
        run_tokens = []
        for req in run["requests"]:
            amount = req.get("reasoning_tokens")
            run_tokens.append(amount)
            attribution = req["attribution"]
            if amount is not None:
                tokens[attribution].append(amount)
            if req.get("before_tool_ms") is not None:
                waits[attribution].append(req["before_tool_ms"])
            # Calls batched in one model request have not seen one another's feedback.
            feedback = set()
            for call in req["calls"]:
                counts[call["outcome"]] += 1
                if call.get("elapsed_ms") is not None:
                    execution.append(call["elapsed_ms"])
                if call["outcome"] == "model_error":
                    cause = call["root_cause"]
                    if cause in prior:
                        repeated = True
                        counts["repeats"] += 1
                    feedback.add(cause)
                    entry = causes[cause]
                    entry["count"] += 1
                    entry["cases"].add(run["case"])
                    entry.setdefault("example", {"tool": call["tool"], "feedback": call["feedback"]})
            prior.update(feedback)
        if run_tokens and None not in run_tokens:
            totals.append(sum(run_tokens))
        counts["repeat_runs"] += repeated
    errors = counts["model_error"]
    calls = sum(counts[k] for k in ("ok", "model_error", "probe", "tool_error", "version_error"))
    for entry in causes.values():
        entry["cases"] = sorted(entry["cases"])
    success = sum(run["success"] for run in runs)
    return dict(zip(("model", "effort", "category", "client", "server", "environment", "budget"), group),
                runs=len(runs), successes=success, success_rate=success/len(runs),
                calls=calls, outcomes=dict((k, counts[k]) for k in ("ok", "model_error", "probe", "tool_error", "version_error")),
                error_rate=errors/calls if calls else None, repeated_errors=counts["repeats"],
                repeated_share=counts["repeats"]/errors if errors else None, repeat_runs=counts["repeat_runs"],
                causes=dict(causes), run_reasoning_tokens=distribution(totals),
                request_metrics={label: {"reasoning_tokens": distribution(tokens[label]),
                                         "before_tool_ms": distribution(waits[label])}
                                 for label in ("tool", "mixed", "diagnosis")},
                tool_elapsed_ms=distribution(execution))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", type=Path)
    args = parser.parse_args()
    try:
        with args.runs.open(encoding="utf-8") as f:
            print(json.dumps(report(f), ensure_ascii=False, indent=2, allow_nan=False))
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
