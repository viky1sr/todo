#!/usr/bin/env python3
"""Render thesis figures only from paired, correctness-PASS thesis_bench JSONL."""
import argparse
import json
import math
import random
import statistics
import sys
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


def percentile(values, fraction):
    values = sorted(values)
    return values[max(0, math.ceil(len(values) * fraction) - 1)]


def bootstrap_speedup_ci(log_speedups, seed=12345, resamples=10000):
    rng = random.Random(seed)
    size = len(log_speedups)
    means = sorted(
        sum(log_speedups[rng.randrange(size)] for _ in range(size)) / size
        for _ in range(resamples)
    )
    return math.exp(percentile(means, .025)), math.exp(percentile(means, .975))


def load_pairs(path):
    grouped = defaultdict(dict)
    for line_no, text in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not text.strip():
            continue
        row = json.loads(text)
        required = ("case_id", "bench_kind", "trial", "implementation", "total_ns",
                    "correctness", "tag_hex", "compressed_bytes", "segments")
        absent = [key for key in required if key not in row]
        if absent or row["correctness"] != "PASS" or row["implementation"] not in ("sequential", "parallel"):
            raise ValueError(f"line {line_no}: incomplete or unverified row")
        key = (row["case_id"], row["bench_kind"], row["trial"])
        if row["implementation"] in grouped[key]:
            raise ValueError(f"line {line_no}: duplicate paired arm")
        grouped[key][row["implementation"]] = row

    cases = defaultdict(list)
    for (case_id, kind, _trial), arms in grouped.items():
        if set(arms) != {"sequential", "parallel"}:
            raise ValueError(f"unpaired trial for {case_id}/{kind}")
        seq, par = arms["sequential"], arms["parallel"]
        if (seq["compressed_bytes"], seq["tag_hex"]) != (par["compressed_bytes"], par["tag_hex"]):
            raise ValueError(f"oracle mismatch for {case_id}/{kind}")
        cases[(case_id, kind)].append((seq, par))
    if not cases:
        raise ValueError("no paired trials")
    return cases


def summarize(cases):
    summary = []
    for (case_id, kind), pairs in sorted(cases.items()):
        if len(pairs) < 30:
            raise ValueError(f"{case_id}/{kind}: n={len(pairs)}; thesis figure requires n >= 30")
        seq = [pair[0]["total_ns"] / 1e6 for pair in pairs]
        par = [pair[1]["total_ns"] / 1e6 for pair in pairs]
        log_speedups = [math.log(s / p) for s, p in zip(seq, par)]
        ci_low, ci_high = bootstrap_speedup_ci(log_speedups)
        sample = pairs[0][1]
        summary.append({
            "label": kind,
            "n": len(pairs),
            "seq_p50": statistics.median(seq),
            "par_p50": statistics.median(par),
            "seq_p95": percentile(seq, .95),
            "par_p95": percentile(par, .95),
            "speedup": math.exp(statistics.mean(log_speedups)),
            "ci_low": ci_low,
            "ci_high": ci_high,
            "segments": sample.get("executed_segments", sample["segments"]),
            "threads": sample["threads"],
            "case_id": case_id,
        })
    return summary


def plot(summary, output):
    labels = [item["label"] for item in summary]
    x = np.arange(len(labels))
    width = .34
    fig, (ax_time, ax_speedup) = plt.subplots(1, 2, figsize=(12, 5.5), dpi=300)

    seq = [item["seq_p50"] for item in summary]
    par = [item["par_p50"] for item in summary]
    seq_bars = ax_time.bar(x - width / 2, seq, width, label="Sequential", color="#1f77b4")
    par_bars = ax_time.bar(x + width / 2, par, width, label="Parallel", color="#d62728")
    ax_time.bar_label(seq_bars, fmt="%.4f ms", padding=3, fontsize=8)
    ax_time.bar_label(par_bars, fmt="%.4f ms", padding=3, fontsize=8)
    ax_time.set_title("Paired median latency (P50)")
    ax_time.set_ylabel("Latency (ms)")
    ax_time.set_xticks(x, labels)
    ax_time.grid(axis="y", linestyle="--", alpha=.45)
    ax_time.legend()

    speedups = [item["speedup"] for item in summary]
    error = [[item["speedup"] - item["ci_low"] for item in summary],
             [item["ci_high"] - item["speedup"] for item in summary]]
    bars = ax_speedup.bar(x, speedups, color="#2ca02c", yerr=error, capsize=5)
    ax_speedup.axhline(1, color="black", linewidth=1)
    for bar, item in zip(bars, summary):
        ax_speedup.annotate(
            f"{item['speedup']:.3f}x\n[{item['ci_low']:.3f}, {item['ci_high']:.3f}]",
            (bar.get_x() + bar.get_width() / 2, item["ci_high"]),
            xytext=(0, 4), textcoords="offset points", ha="center", fontsize=8,
        )
    ax_speedup.set_title("Paired geometric-mean speedup (seq/par), bootstrap 95% CI")
    ax_speedup.set_ylabel("Speedup")
    ax_speedup.set_xticks(x, labels)
    ax_speedup.grid(axis="y", linestyle="--", alpha=.45)

    first = summary[0]
    fig.suptitle(
        "Parallel POLYVAL thesis measurement: paired trials, correctness PASS",
        fontsize=14, fontweight="bold",
    )
    caption = "; ".join(
        f"{item['label']}: n={item['n']}, {item['segments']} segments, {item['threads']} parallel threads"
        for item in summary
    )
    fig.text(.01, .01, f"Case: {first['case_id']}. {caption}. Bootstrap: 10,000 resamples, seed 12345; no cross-scope comparison.", fontsize=7.5)
    fig.tight_layout(rect=(0, .05, 1, .93))
    fig.savefig(output)
    print(output)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("jsonl", type=Path)
    parser.add_argument("--output", type=Path, default=Path("thesis_parallel_polyval_comparison.png"))
    args = parser.parse_args()
    try:
        plot(summarize(load_pairs(args.jsonl)), args.output)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"refusing thesis figure: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
