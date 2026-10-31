#!/usr/bin/env python3
"""
Benchmark Results Visualization Script
Renders Compression Speed vs Ratio (Inverted X-Axis) and Decompression Speed Bar Chart.
Supports automatic execution fallback and full 5-domain suite invocation (--run-suite).
"""

import os
import sys
import subprocess
import argparse
import json
from pathlib import Path
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

def find_csv_file(explicit_path=None):
    if explicit_path and os.path.exists(explicit_path):
        return Path(explicit_path)
    candidates = [
        Path("benchmark_results.csv"),
        Path("../benchmark_results.csv"),
        Path("target/compression_speed_vs_ratio.csv"),
        Path("../target/compression_speed_vs_ratio.csv"),
    ]
    for c in candidates:
        if c.exists():
            return c
    return None

def trigger_benchmark_execution():
    """Runs the Rust benchmark suite to automatically generate benchmark_results.csv."""
    print("[*] benchmark_results.csv not found. Triggering automated Rust benchmark...")
    cmd = "cargo bench --bench benchmark --locked"
    print(f"[*] Executing: {cmd}")
    proc = subprocess.run(cmd, shell=True, check=False)
    if proc.returncode != 0:
        print(f"[!] Rust benchmark execution failed with exit code {proc.returncode}")
        return False
    return True

def trigger_full_suite():
    """Invokes the unified 5-domain research suite runner."""
    suite_script = Path(__file__).resolve().parent / "run_research_suite.py"
    if not suite_script.exists():
        print(f"[!] Suite runner script not found at {suite_script}")
        return False
    print(f"[*] Invoking full 5-domain research suite: {suite_script}")
    proc = subprocess.run([sys.executable, str(suite_script)], check=False)
    return proc.returncode == 0

def trigger_presentation_figures():
    """Reject static presentation figures that lack raw-measurement provenance."""
    print("[!] Presentation figures are disabled: no Criterion/raw-data provenance contract.")
    return False

def criterion_mean_ns(criterion_root, group, algorithm, level):
    """Read exactly one Criterion mean estimate for a benchmark identity."""
    expected = criterion_root / group / algorithm / f"level_{level}" / "new" / "estimates.json"
    candidates = [expected] if expected.exists() else list(
        criterion_root.glob(f"**/{group}/{algorithm}/level_{level}/new/estimates.json")
    )
    if len(candidates) != 1:
        raise ValueError(
            f"Criterion estimate missing or ambiguous for {group}/{algorithm}/level_{level}: {candidates}"
        )
    payload = json.loads(candidates[0].read_text(encoding="utf-8"))
    point = payload.get("mean", {}).get("point_estimate")
    if not isinstance(point, (int, float)) or point <= 0:
        raise ValueError(f"invalid Criterion mean estimate in {candidates[0]}")
    sample = json.loads((candidates[0].parent / "sample.json").read_text(encoding="utf-8"))
    samples = sample.get("times")
    if not isinstance(samples, list) or len(samples) < 2:
        raise ValueError(f"invalid Criterion sample evidence in {candidates[0].parent / 'sample.json'}")
    return float(point), candidates[0], len(samples)


def load_criterion_data(metadata_path, criterion_root):
    """Combine functional metadata with actual Criterion mean estimates only."""
    metadata = pd.read_csv(metadata_path)
    required = {
        "Algorithm", "Level", "Scope", "OriginalBytes", "CompressedBytes",
        "CompressionRatio", "SpaceSavingPct", "RoundTrip",
    }
    missing = required.difference(metadata.columns)
    if missing:
        raise ValueError(f"metadata missing required columns: {', '.join(sorted(missing))}")

    rows = []
    for row in metadata.to_dict("records"):
        if str(row["RoundTrip"]).strip() != "PASS":
            raise ValueError(f"functional round-trip did not pass: {row}")
        algorithm, level = str(row["Algorithm"]), int(row["Level"])
        comp_ns, comp_path, comp_samples = criterion_mean_ns(criterion_root, "Compression Speed", algorithm, level)
        decomp_ns, decomp_path, decomp_samples = criterion_mean_ns(criterion_root, "Decompression Speed", algorithm, level)
        if comp_samples != decomp_samples:
            raise ValueError(f"sample-count mismatch for {algorithm}/level_{level}")
        mib = float(row["OriginalBytes"]) / (1024 * 1024)
        rows.append({
            "Algorithm": algorithm,
            "Level": level,
            "Scope": str(row["Scope"]),
            "Speed": mib / (comp_ns / 1e9),
            "Ratio": float(row["CompressionRatio"]),
            "DecompSpeed": mib / (decomp_ns / 1e9),
            "OriginalBytes": int(row["OriginalBytes"]),
            "CompressedBytes": int(row["CompressedBytes"]),
            "SpaceSavingPct": float(row["SpaceSavingPct"]),
            "CompLatencyMs": comp_ns / 1e6,
            "DecompLatencyMs": decomp_ns / 1e6,
            "Samples": comp_samples,
            "CriterionCompEstimate": str(comp_path),
            "CriterionDecompEstimate": str(decomp_path),
        })
    return pd.DataFrame(rows)


def evidence_label(df):
    counts = sorted(set(int(value) for value in df["Samples"]))
    label = "Criterion mean estimate; n=" + "/".join(map(str, counts))
    if min(counts) < 30:
        label += " (exploratory; not a thesis-performance claim)"
    return label

def plot_speed_vs_ratio(df, output_path="compression_speed_vs_ratio.png"):
    fig, ax = plt.subplots(figsize=(8.5, 5.5), dpi=300)

    algorithms = df["Algorithm"].unique()
    styles = {
        "zstd_standard": {"color": "#1f77b4", "marker": "o", "label": "zstd_standard", "linestyle": "-"},
        "parallel_aes_gcm_siv": {"color": "#d62728", "marker": "s", "label": "parallel_aes_gcm_siv", "linestyle": "--"},
    }

    for algo in algorithms:
        sub = df[df["Algorithm"] == algo].sort_values("Level")
        style = styles.get(algo, {"color": "#2ca02c", "marker": "^", "label": algo, "linestyle": "-."})
        ax.plot(
            sub["Speed"],
            sub["Ratio"],
            marker=style["marker"],
            color=style["color"],
            linestyle=style["linestyle"],
            linewidth=2,
            markersize=8,
            label=style["label"]
        )
        for _, row in sub.iterrows():
            ax.annotate(
                f"L{int(row['Level'])}\n({row['Ratio']:.2f}x)",
                (row["Speed"], row["Ratio"]),
                textcoords="offset points",
                xytext=(0, 8),
                ha="center",
                fontsize=8,
                fontweight="normal"
            )

    ax.invert_xaxis()
    ax.set_title("Criterion Mean Throughput vs Compression Ratio", fontsize=13, fontweight="bold", pad=12)
    ax.set_xlabel("Throughput from Criterion mean estimate (MiB/s; inverted axis)", fontsize=11, fontweight="bold")
    ax.set_ylabel("Compression Ratio (Uncompressed / Compressed)", fontsize=11, fontweight="bold")
    ax.grid(True, linestyle="--", alpha=0.5)
    ax.legend(frameon=True, shadow=True, fontsize=10)
    fig.text(0.01, 0.01, evidence_label(df), fontsize=7.5)
    plt.tight_layout()
    plt.savefig(output_path)
    plt.close(fig)
    print(f"[✓] Line Chart generated: {output_path}")

def plot_decompression_speed(df, output_path="decompression_speed.png"):
    if "DecompSpeed" not in df.columns:
        print("[!] Column 'DecompSpeed' not found in dataset, skipping bar chart.")
        return

    fig, ax = plt.subplots(figsize=(8.5, 5.5), dpi=300)
    levels = sorted(df["Level"].unique())
    algorithms = sorted(df["Algorithm"].unique())

    import numpy as np
    x = np.arange(len(levels))
    width = 0.35

    colors = {
        "zstd_standard": "#1f77b4",
        "parallel_aes_gcm_siv": "#d62728",
    }

    for i, algo in enumerate(algorithms):
        sub = df[df["Algorithm"] == algo].sort_values("Level")
        speeds = [sub[sub["Level"] == lvl]["DecompSpeed"].values[0] if len(sub[sub["Level"] == lvl]) > 0 else 0 for lvl in levels]
        offset = (i - (len(algorithms) - 1) / 2) * width
        bars = ax.bar(
            x + offset,
            speeds,
            width,
            label=algo,
            color=colors.get(algo, "#7f7f7f"),
            edgecolor="black",
            linewidth=0.8,
            alpha=0.9
        )
        for bar in bars:
            height = bar.get_height()
            ax.annotate(
                f"{height:.1f}",
                xy=(bar.get_x() + bar.get_width() / 2, height),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8,
                fontweight="bold"
            )

    ax.set_title("Decompression Throughput from Criterion Mean Estimate", fontsize=13, fontweight="bold", pad=12)
    ax.set_xlabel("Compression Level", fontsize=11, fontweight="bold")
    ax.set_ylabel("Decompression Speed (MB/s)", fontsize=11, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels([f"Level {lvl}" for lvl in levels], fontsize=10)
    ax.grid(True, axis="y", linestyle="--", alpha=0.5)
    ax.legend(frameon=True, shadow=True, fontsize=10)
    fig.text(0.01, 0.01, evidence_label(df), fontsize=7.5)
    plt.tight_layout()
    plt.savefig(output_path)
    plt.close(fig)
    print(f"[✓] Bar Chart generated: {output_path}")

def plot_comprehensive_metrics(df, output_path="comprehensive_benchmark_metrics.png"):
    """Renders a 4-panel comprehensive metrics dashboard for Thesis Chapter 3."""
    fig, axes = plt.subplots(2, 2, figsize=(13, 9.5), dpi=300)
    levels = sorted(df["Level"].unique())
    algorithms = sorted(df["Algorithm"].unique())
    import numpy as np
    x = np.arange(len(levels))
    width = 0.35

    colors = {
        "zstd_standard": "#1f77b4",
        "parallel_aes_gcm_siv": "#d62728",
    }

    # Panel 1: Compression Speed (MB/s)
    ax1 = axes[0, 0]
    for i, algo in enumerate(algorithms):
        sub = df[df["Algorithm"] == algo].sort_values("Level")
        speeds = [sub[sub["Level"] == lvl]["Speed"].values[0] if len(sub[sub["Level"] == lvl]) > 0 else 0 for lvl in levels]
        ax1.plot(levels, speeds, marker="o" if algo == "zstd_standard" else "s", lw=2, color=colors.get(algo, "#7f7f7f"), label=algo)
        for lvl, spd in zip(levels, speeds):
            ax1.annotate(f"{spd:.1f}", (lvl, spd), textcoords="offset points", xytext=(0, 6), ha="center", fontsize=8)
    ax1.set_title("1. Kecepatan Kompresi (Compression Speed)", fontsize=11, fontweight="bold")
    ax1.set_xlabel("Compression Level")
    ax1.set_ylabel("Speed (MB/s)")
    ax1.grid(True, linestyle="--", alpha=0.5)
    ax1.legend(fontsize=8.5)

    # Panel 2: Compression Ratio (x)
    ax2 = axes[0, 1]
    for i, algo in enumerate(algorithms):
        sub = df[df["Algorithm"] == algo].sort_values("Level")
        ratios = [sub[sub["Level"] == lvl]["Ratio"].values[0] if len(sub[sub["Level"] == lvl]) > 0 else 0 for lvl in levels]
        ax2.plot(levels, ratios, marker="o" if algo == "zstd_standard" else "s", lw=2, color=colors.get(algo, "#7f7f7f"), label=algo)
        for lvl, rat in zip(levels, ratios):
            ax2.annotate(f"{rat:.2f}x", (lvl, rat), textcoords="offset points", xytext=(0, 6), ha="center", fontsize=8)
    ax2.set_title("2. Rasio Kompresi (Compression Ratio)", fontsize=11, fontweight="bold")
    ax2.set_xlabel("Compression Level")
    ax2.set_ylabel("Ratio (Uncompressed / Compressed)")
    ax2.grid(True, linestyle="--", alpha=0.5)
    ax2.legend(fontsize=8.5)

    # Panel 3: Decompression Speed (MB/s)
    ax3 = axes[1, 0]
    for i, algo in enumerate(algorithms):
        sub = df[df["Algorithm"] == algo].sort_values("Level")
        dspeeds = [sub[sub["Level"] == lvl]["DecompSpeed"].values[0] if "DecompSpeed" in sub and len(sub[sub["Level"] == lvl]) > 0 else 0 for lvl in levels]
        offset = (i - (len(algorithms) - 1) / 2) * width
        bars = ax3.bar(x + offset, dspeeds, width, label=algo, color=colors.get(algo, "#7f7f7f"), alpha=0.88, edgecolor="black", lw=0.7)
        for bar in bars:
            h = bar.get_height()
            ax3.annotate(f"{h:.1f}", (bar.get_x() + bar.get_width() / 2, h), textcoords="offset points", xytext=(0, 3), ha="center", fontsize=7.5)
    ax3.set_title("3. Kecepatan Dekompresi (Decompression Speed)", fontsize=11, fontweight="bold")
    ax3.set_xlabel("Compression Level")
    ax3.set_ylabel("Speed (MB/s)")
    ax3.set_xticks(x)
    ax3.set_xticklabels([f"Level {lvl}" for lvl in levels])
    ax3.grid(True, axis="y", linestyle="--", alpha=0.5)
    ax3.legend(fontsize=8.5)

    # Panel 4: Latensi Eksekusi (Compression & Decompression Latency)
    ax4 = axes[1, 1]
    sub_par = df[df["Algorithm"] == "parallel_aes_gcm_siv"].sort_values("Level")
    if "CompLatencyMs" in sub_par.columns and "DecompLatencyMs" in sub_par.columns:
        c_lat = [sub_par[sub_par["Level"] == lvl]["CompLatencyMs"].values[0] if len(sub_par[sub_par["Level"] == lvl]) > 0 else 0 for lvl in levels]
        d_lat = [sub_par[sub_par["Level"] == lvl]["DecompLatencyMs"].values[0] if len(sub_par[sub_par["Level"] == lvl]) > 0 else 0 for lvl in levels]
        ax4.plot(levels, c_lat, marker="^", color="#d62728", lw=2, label="Parallel Comp Latency (ms)")
        ax4.plot(levels, d_lat, marker="v", color="#2ca02c", lw=2, linestyle="--", label="Parallel Decomp Latency (ms)")
        for lvl, cl, dl in zip(levels, c_lat, d_lat):
            ax4.annotate(f"{cl:.1f}ms", (lvl, cl), textcoords="offset points", xytext=(0, 6), ha="center", fontsize=8)
            ax4.annotate(f"{dl:.1f}ms", (lvl, dl), textcoords="offset points", xytext=(0, -12), ha="center", fontsize=8)
    else:
        # Fallback to speed comparison
        ax4.text(0.5, 0.5, "Latency measurements recorded in benchmark_results.csv", ha="center", va="center", transform=ax4.transAxes)
    ax4.set_title("4. Latensi Pipeline Terpadu (Latency ms)", fontsize=11, fontweight="bold")
    ax4.set_xlabel("Compression Level")
    ax4.set_ylabel("Latency (ms)")
    ax4.grid(True, linestyle="--", alpha=0.5)
    ax4.legend(fontsize=8.5)

    fig.suptitle("Criterion Measurements: Zstd-only and Independent-Frames+AEAD (not direct arms)", fontsize=13, fontweight="bold", y=0.99)
    fig.text(0.01, 0.01, evidence_label(df), fontsize=7.5)
    plt.tight_layout()
    plt.savefig(output_path)
    plt.close(fig)
    print(f"[✓] Comprehensive Metrics Dashboard generated: {output_path}")

def main():
    parser = argparse.ArgumentParser(
        description="Render Chapter 3 academic benchmark visualization charts."
    )
    parser.add_argument(
        "csv_file",
        nargs="?",
        default=None,
        help="Path to benchmark_results.csv (optional, auto-detected if omitted)"
    )
    parser.add_argument(
        "--run-suite",
        action="store_true",
        help="Run the complete 5-domain research verification suite before plotting"
    )
    parser.add_argument(
        "--run-bench",
        action="store_true",
        help="Run the Rust compression & crypto benchmark to regenerate CSV before plotting"
    )
    parser.add_argument(
        "--figures",
        action="store_true",
        help="Rejected: presentation figures without raw-data provenance are disabled"
    )
    args = parser.parse_args()

    if args.run_suite:
        success = trigger_full_suite()
        if not success:
            sys.exit(1)
        # Note: run_research_suite.py already renders plots, but we can verify/re-plot if needed
        return

    if args.figures:
        trigger_presentation_figures()
        sys.exit(2)

    metadata_file = Path("target/benchmark_metadata.csv")

    if args.run_bench or not metadata_file.exists():
        if not trigger_benchmark_execution():
            sys.exit(1)
        metadata_file = Path("target/benchmark_metadata.csv")

    if not metadata_file.exists():
        print("[!] Missing target/benchmark_metadata.csv; run cargo bench first.")
        sys.exit(1)

    try:
        df = load_criterion_data(metadata_file, Path("target/criterion"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"[!] Refusing to plot without complete Criterion evidence: {exc}")
        sys.exit(1)
    print(f"[*] Reading functional metadata from: {metadata_file}")
    print("\n--- Benchmark Data Preview ---")
    print(df.to_string(index=False))
    print("------------------------------\n")

    plot_speed_vs_ratio(df, "compression_speed_vs_ratio.png")
    plot_decompression_speed(df, "decompression_speed.png")
    plot_comprehensive_metrics(df, "comprehensive_benchmark_metrics.png")

if __name__ == "__main__":
    main()
