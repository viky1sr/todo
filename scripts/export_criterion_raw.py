#!/usr/bin/env python3

import csv
import json
import re
from pathlib import Path

CRITERION_DIR = Path("target/criterion")
OUTPUT = Path("criterion_raw_export.csv")

SIZE_PATTERN = re.compile(r"(\d+)$")


def ns_to_ms(ns: float) -> float:
    return ns / 1_000_000.0


def ns_to_s(ns: float) -> float:
    return ns / 1_000_000_000.0


def bytes_to_mib(n: int) -> float:
    return n / (1024 * 1024)


def throughput_mib_s(size_bytes: int, time_ns: float) -> float:
    seconds = ns_to_s(time_ns)
    if seconds == 0:
        return 0.0
    return bytes_to_mib(size_bytes) / seconds


def read_estimate(path: Path):
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def infer_size_from_path(path: Path):
    """
    Criterion path biasanya seperti:
    target/criterion/crypto_mode/seal/aegis-256/1048576/new/estimates.json

    Fungsi ini mencari komponen path numerik terakhir sebelum folder 'new'.
    """
    parts = path.parts
    for part in reversed(parts):
        if part.isdigit():
            return int(part)
    return None


def infer_group_and_case(path: Path):
    """
    Mengubah path estimates.json menjadi group/case yang lebih mudah dibaca.
    """
    rel = path.relative_to(CRITERION_DIR)

    # Hilangkan /new/estimates.json
    parts = list(rel.parts)
    if len(parts) >= 2 and parts[-2] == "new" and parts[-1] == "estimates.json":
        parts = parts[:-2]

    size_bytes = None
    if parts and parts[-1].isdigit():
        size_bytes = int(parts[-1])
        case_parts = parts[:-1]
    else:
        case_parts = parts

    benchmark_path = "/".join(case_parts)

    return benchmark_path, size_bytes


def main():
    estimate_files = sorted(CRITERION_DIR.glob("**/new/estimates.json"))

    rows = []

    for estimate_file in estimate_files:
        data = read_estimate(estimate_file)

        benchmark_path, size_bytes = infer_group_and_case(estimate_file)

        mean_ns = data["mean"]["point_estimate"]
        median_ns = data["median"]["point_estimate"]
        std_dev_ns = data["std_dev"]["point_estimate"]

        mean_lower_ns = data["mean"]["confidence_interval"]["lower_bound"]
        mean_upper_ns = data["mean"]["confidence_interval"]["upper_bound"]

        median_lower_ns = data["median"]["confidence_interval"]["lower_bound"]
        median_upper_ns = data["median"]["confidence_interval"]["upper_bound"]

        throughput_mean_mib_s = ""
        throughput_median_mib_s = ""

        if size_bytes is not None:
            throughput_mean_mib_s = throughput_mib_s(size_bytes, mean_ns)
            throughput_median_mib_s = throughput_mib_s(size_bytes, median_ns)

        rows.append({
            "benchmark_path": benchmark_path,
            "size_bytes": size_bytes if size_bytes is not None else "",
            "mean_ns": mean_ns,
            "mean_ms": ns_to_ms(mean_ns),
            "mean_ci_lower_ns": mean_lower_ns,
            "mean_ci_upper_ns": mean_upper_ns,
            "median_ns": median_ns,
            "median_ms": ns_to_ms(median_ns),
            "median_ci_lower_ns": median_lower_ns,
            "median_ci_upper_ns": median_upper_ns,
            "std_dev_ns": std_dev_ns,
            "throughput_mean_mib_s": throughput_mean_mib_s,
            "throughput_median_mib_s": throughput_median_mib_s,
            "source_file": str(estimate_file),
        })

    with OUTPUT.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "benchmark_path",
                "size_bytes",
                "mean_ns",
                "mean_ms",
                "mean_ci_lower_ns",
                "mean_ci_upper_ns",
                "median_ns",
                "median_ms",
                "median_ci_lower_ns",
                "median_ci_upper_ns",
                "std_dev_ns",
                "throughput_mean_mib_s",
                "throughput_median_mib_s",
                "source_file",
            ],
        )
        writer.writeheader()
        writer.writerows(rows)

    print(f"Exported {len(rows)} rows to {OUTPUT}")


if __name__ == "__main__":
    main()
