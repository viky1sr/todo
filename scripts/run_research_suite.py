#!/usr/bin/env python3
"""
Unified 5-Domain Research Suite Runner & Automated Visualizer
Thesis: Parallel POLYVAL Composition on Zstandard Segments for AES-GCM-SIV

Executes all 5 empirical research testing domains in a single non-interactive workflow:
1. Tag Equivalence (Oracle Proof GF(2^128) bit-identical check)
2. Multi-Entropy & Segment Boundary (Incompressible & single-segment fallback)
3. Trade-Off Single vs Independent (Compression ratio vs latency)
4. Integrity & Anti-Tamper (Pre-auth verification & no plaintext release)
5. Benchmark Metrics (Speed, Ratio, DecompSpeed across levels 1, 3, 7, 11)
Followed by automated high-resolution chart rendering (Matplotlib).
"""

import os
import sys
import time
import subprocess
import argparse
from pathlib import Path

# ANSI colors for clear terminal presentation
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"


def run_command(cmd, desc, env=None, quiet=False):
    """Run a shell command, measure duration, and return status and output."""
    if not quiet:
        print(f"{CYAN}▶ Running:{RESET} {BOLD}{desc}{RESET}")
        print(f"  {CYAN}Command:{RESET} {cmd}")
    start_time = time.time()
    
    try:
        proc = subprocess.run(
            cmd,
            shell=True,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env or os.environ.copy()
        )
        duration = time.time() - start_time
        passed = (proc.returncode == 0)
        status_text = f"{GREEN}PASS{RESET}" if passed else f"{RED}FAIL (exit {proc.returncode}){RESET}"
        if not quiet:
            print(f"  {CYAN}Status :{RESET} {status_text} in {duration:.2f}s\n")
        return {
            "passed": passed,
            "duration": duration,
            "stdout": proc.stdout,
            "returncode": proc.returncode,
        }
    except Exception as e:
        duration = time.time() - start_time
        if not quiet:
            print(f"  {RED}Exception:{RESET} {e}\n")
        return {
            "passed": False,
            "duration": duration,
            "stdout": str(e),
            "returncode": -1,
        }


def main():
    parser = argparse.ArgumentParser(
        description="Unified 5-Domain Research Suite Runner for Thesis Chapter 3"
    )
    parser.add_argument(
        "--no-plot",
        action="store_true",
        help="Skip automatic generation of PNG plots after benchmark"
    )
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Run targeted quick tests instead of full randomized proofs"
    )
    parser.add_argument(
        "--matrix-only",
        action="store_true",
        help="Print only the verification matrix; skip PNG and presentation artifacts"
    )
    args = parser.parse_args()

    workspace_root = Path(__file__).resolve().parent.parent
    os.chdir(workspace_root)

    if not args.matrix_only:
        print(f"\n{BOLD}{'=' * 85}{RESET}")
        print(f"{BOLD}   THESIS RESEARCH BENCHMARK & 5-DOMAIN VERIFICATION SUITE{RESET}")
        print(f"{BOLD}   Parallel POLYVAL Composition on Zstandard Segments for AES-GCM-SIV{RESET}")
        print(f"{BOLD}{'=' * 85}{RESET}\n")

    domains = [
        {
            "id": 1,
            "name": "Tag Equivalence (Oracle Proof)",
            "invariant": "GF(2^128) Parallel == Sequential == Upstream RFC 8452",
            "cmd": "cargo test -p todo-crypto --test equivalence_proof --locked",
        },
        {
            "id": 2,
            "name": "Multi-Entropy & Segment Boundary",
            "invariant": "Incompressible multi-segment & parallel_not_exercised check",
            "cmd": "cargo test -p todo-zstd --test multi_segment_e2e --locked",
        },
        {
            "id": 3,
            "name": "Trade-Off Single vs Independent",
            "invariant": "SingleFrame (high ratio) vs IndependentFrames (parallel throughput)",
            "cmd": "cargo test -p todo-zstd --test pipeline_test test_single_frame_vs_independent --locked",
        },
        {
            "id": 4,
            "name": "Integrity & Pre-Auth Anti-Tamper",
            "invariant": "Reject ciphertext/AAD manipulation before decompression (no plaintext release)",
            "cmd": "cargo test -p todo-zstd --test pipeline_test test_tamper --locked",
        },
        {
            "id": 5,
            "name": "Benchmark Metrics & Speed-Ratio CSV",
            "invariant": "Compression & Decompression speed/ratio across levels 1, 3, 7, 11",
            "cmd": "cargo bench --bench benchmark --locked",
        },
    ]

    results = []
    total_start = time.time()

    for dom in domains:
        if not args.matrix_only:
            print(f"{BOLD}[Domain {dom['id']}/5] {dom['name']}{RESET}")
            print(f"  Invariant: {dom['invariant']}")
        res = run_command(
            dom["cmd"],
            f"Domain {dom['id']}: {dom['name']}",
            quiet=args.matrix_only,
        )
        res["id"] = dom["id"]
        res["name"] = dom["name"]
        res["invariant"] = dom["invariant"]
        results.append(res)
        if not res["passed"] and not args.matrix_only:
            print(f"{YELLOW}Warning: Domain {dom['id']} failed. Detailed output:{RESET}")
            print(res["stdout"][-1000:] if len(res["stdout"]) > 1000 else res["stdout"])

    total_duration = time.time() - total_start

    # Render Visualizations and Presentation Figures if not disabled
    plot_status = "SKIPPED"
    figures_status = "SKIPPED (no evidence-backed presentation figure generator)"
    if not args.no_plot and not args.matrix_only:
        plot_script = workspace_root / "scripts" / "plot_benchmark_results.py"
        csv_file = workspace_root / "benchmark_results.csv"
        if plot_script.exists() and csv_file.exists():
            print(f"{BOLD}[Visualizer] Rendering High-Resolution Benchmark Charts (Matplotlib)...{RESET}")
            plot_res = run_command(
                f"python3 {plot_script} {csv_file}",
                "Automated Benchmark PNG Plot Rendering"
            )
            plot_status = "PASS" if plot_res["passed"] else "FAIL"
        else:
            plot_status = "NOT FOUND"


    # Tabular Summary Report
    width = 130 if args.matrix_only else 95
    print(f"\n{BOLD}{'=' * width}{RESET}")
    if args.matrix_only:
        print(f"{BOLD}| Domain | Comparison / correctness oracle | Status | Time | Interpretation |{RESET}")
        print("|---:|---|---|---:|---|")
    else:
        print(f"{BOLD}{'DOMAIN':<10} | {'NAME':<34} | {'STATUS':<8} | {'TIME':<8} | {'INVARIANT / GOAL'}{RESET}")
        print(f"{'-' * 95}")

    all_passed = True
    for r in results:
        status_color = f"{GREEN}PASS{RESET}" if r["passed"] else f"{RED}FAIL{RESET}"
        if not r["passed"]:
            all_passed = False
        if args.matrix_only:
            status = "PASS" if r["passed"] else "FAIL"
            print(
                f"| {r['id']} | {r['name']} | {status} | {r['duration']:.2f}s | {r['invariant']} |"
            )
        else:
            print(
                f"Domain {r['id']:<3} | {r['name']:<34} | {status_color:<17} | {r['duration']:>5.2f}s  | {r['invariant']}"
            )

    if args.matrix_only:
        print(
            "| Note | `benchmark_results.csv` compares Zstd-only with compress+AEAD; it is not a valid serial-vs-parallel speedup result. | NOT COMPARABLE | - | Use `thesis_bench` JSONL + `summarize_bench.py` for a thesis claim. |"
        )
        print(f"{'=' * width}")
        return 0 if all_passed else 1

    print(f"{'-' * 95}")
    vis_color = f"{GREEN}PASS{RESET}" if plot_status == "PASS" else (f"{YELLOW}{plot_status}{RESET}")
    fig_color = f"{YELLOW}{figures_status}{RESET}"
    print(f"Visualizer | Speed vs Ratio & Decomp Plots      | {vis_color:<17} |        | High-DPI PNGs & CSV Export")
    print(f"Figures    | Presentation Artifacts (D1–D5)     | {fig_color:<17} |        | Disabled: no raw benchmark evidence")
    print(f"{BOLD}{'=' * 95}{RESET}")
    print(f"Total Suite Execution Time: {total_duration:.2f}s")

    if all_passed and plot_status in ("PASS", "SKIPPED"):
        print(f"\n{GREEN}{BOLD}✓ ALL 5 RESEARCH TESTING DOMAINS & VISUALIZATIONS COMPLETED SUCCESSFULLY!{RESET}")
        print(f"Artifacts generated:")
        print(f"  • benchmark_results.csv")
        if not args.no_plot:
            print(f"  • compression_speed_vs_ratio.png")
            print(f"  • decompression_speed.png")
            print(f"  • comprehensive_benchmark_metrics.png")
        print()
        sys.exit(0)
    else:
        print(f"\n{RED}{BOLD}✗ SOME DOMAINS OR VISUALIZATIONS FAILED. Please review the logs above.{RESET}\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
