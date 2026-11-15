#!/usr/bin/env python3
"""Run workspace checks, tests and every declared Criterion bench; make one honest report.

No measurements are synthesized. Each invocation gets a separate output directory and
only Criterion estimates changed by that invocation are copied into its report.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def command_text(parts: list[str]) -> str:
    import shlex
    return shlex.join(parts)


def simple_output(parts: list[str]) -> str:
    try:
        return subprocess.run(parts, cwd=ROOT, text=True, capture_output=True,
                              check=False, timeout=15).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return "unavailable"


def new_manifest(profile: str) -> dict:
    lock = ROOT / "Cargo.lock"
    return {
        "profile": profile,
        "started_utc": datetime.now(timezone.utc).isoformat(),
        "git_commit": simple_output(["git", "rev-parse", "HEAD"]),
        "git_status_initial": simple_output(["git", "status", "--short"]),
        "rustc": simple_output(["rustc", "--version"]),
        "cargo": simple_output(["cargo", "--version"]),
        "cpu_logical": os.cpu_count(),
        "cargo_lock_sha256": sha256(lock) if lock.exists() else None,
        "stages": [],
    }


def discover_benches() -> list[tuple[str, str, str]]:
    process = subprocess.run(["cargo", "metadata", "--no-deps", "--format-version", "1"],
                             cwd=ROOT, text=True, capture_output=True, check=False)
    if process.returncode:
        raise RuntimeError(f"cargo metadata failed: {process.stderr.strip()}")
    metadata = json.loads(process.stdout)
    members = set(metadata["workspace_members"])
    benches = []
    for package in metadata["packages"]:
        if package["id"] not in members:
            continue
        for target in package["targets"]:
            if "bench" in target["kind"]:
                slug = re.sub(r"[^a-zA-Z0-9_-]", "_", f"{package['name']}_{target['name']}")
                benches.append((slug, package["name"], target["name"]))
    if not benches:
        raise RuntimeError("Cargo metadata contains no workspace bench targets")
    return sorted(benches)


def changed_estimates(before: dict[Path, int], criterion: Path, dest: Path) -> list[str]:
    copied = []
    if not criterion.exists():
        return copied
    for source in criterion.glob("**/new/estimates.json"):
        if source.stat().st_mtime_ns == before.get(source):
            continue
        target = dest / source.relative_to(criterion)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        copied.append(str(target.relative_to(dest.parent.parent)))
    return sorted(copied)


def run_stage(manifest: dict, out: Path, name: str, parts: list[str],
              *, criterion: bool = False, required: Path | None = None) -> None:
    logs = out / "logs"
    logs.mkdir(exist_ok=True)
    log = logs / f"{name}.log"
    criterion_dir = ROOT / "target" / "criterion"
    before = {p: p.stat().st_mtime_ns for p in criterion_dir.glob("**/new/estimates.json")} if criterion_dir.exists() and criterion else {}
    print(f"[{name}] {command_text(parts)}", flush=True)
    began = time.monotonic()
    started_utc = datetime.now(timezone.utc).isoformat()
    try:
        with log.open("w", encoding="utf-8", errors="replace") as stream:
            process = subprocess.run(parts, cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT,
                                     check=False)
        exit_code = process.returncode
    except OSError as exc:
        log.write_text(f"could not start: {exc}\n", encoding="utf-8")
        exit_code = 127
    files = changed_estimates(before, criterion_dir, out / "criterion" / name) if criterion else []
    required_ok = required is None or (required.exists() and required.stat().st_size > 0)
    status = "PASS" if exit_code == 0 and (not criterion or files) and required_ok else "FAIL"
    stage = {
        "name": name, "command": parts, "started_utc": started_utc,
        "duration_s": round(time.monotonic() - began, 3), "exit_code": exit_code,
        "status": status, "log": str(log.relative_to(out)), "log_sha256": sha256(log),
        "criterion_estimates": files,
    }
    if criterion and exit_code == 0 and not files:
        stage["warning"] = "Criterion returned success but wrote no fresh estimates"
    if exit_code == 0 and not required_ok:
        stage["warning"] = f"required artifact missing or empty: {required}"
    if required_ok and required is not None:
        stage["artifact"] = str(required.relative_to(out))
        stage["artifact_sha256"] = sha256(required)
    manifest["stages"].append(stage)
    (out / "run.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"  {status} ({stage['duration_s']} s); log: {log}", flush=True)


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip():
            value = json.loads(line)
            if not isinstance(value, dict):
                raise ValueError(f"{path}:{number}: expected JSON object")
            rows.append(value)
    return rows


def md_escape(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def md_link(path: str, label: str | None = None) -> str:
    return f"[{md_escape(label or path)}]({path.replace(' ', '%20')})"


def table(headers: list[str], rows: list[list[object]]) -> list[str]:
    return ["| " + " | ".join(headers) + " |",
            "| " + " | ".join("---" for _ in headers) + " |"] + [
                "| " + " | ".join(md_escape(cell) for cell in row) + " |" for row in rows
            ]


def criterion_rows(out: Path, manifest: dict) -> list[list[object]]:
    rows = []
    for stage in manifest["stages"]:
        for relative in stage.get("criterion_estimates", []):
            file = out / relative
            try:
                estimates = json.loads(file.read_text(encoding="utf-8"))
                median = estimates["median"]["point_estimate"]
                ci = estimates["median"]["confidence_interval"]
                if not all(isinstance(x, (float, int)) and x >= 0 for x in
                           (median, ci["lower_bound"], ci["upper_bound"])):
                    raise ValueError("invalid median estimate")
                case = "/".join(file.relative_to(out / "criterion" / stage["name"]).parts[:-2])
                rows.append([stage["name"], case, f"{median / 1e6:.4f}",
                             f"{ci['lower_bound'] / 1e6:.4f}–{ci['upper_bound'] / 1e6:.4f}",
                             md_link(relative, "estimates.json"), sha256(file)[:12]])
            except (KeyError, ValueError, json.JSONDecodeError, OSError) as exc:
                rows.append([stage["name"], relative, "INVALID", md_escape(exc),
                             md_link(relative), "—"])
    return rows


def modes_rows(rows: list[dict]) -> list[list[object]]:
    groups = defaultdict(list)
    for row in rows:
        key = (row.get("bench_kind"), row.get("crypto_mode"), row.get("dataset"),
               row.get("original_bytes"))
        groups[key].append(row)
    result = []
    for (kind, mode, dataset, size), values in sorted(groups.items()):
        seal = [r["seal_ns"] for r in values if isinstance(r.get("seal_ns"), int)]
        opened = [r["open_ns"] for r in values if isinstance(r.get("open_ns"), int)]
        verified = bool(values) and all(r.get("roundtrip_verified") is True for r in values)
        result.append([kind, mode, dataset, size, len(values),
                       f"{statistics.median(seal) / 1e6:.4f}" if seal else "—",
                       f"{statistics.median(opened) / 1e6:.4f}" if opened else "—",
                       "PASS" if verified else "NOT VERIFIED",
                       "yes" if values and values[0].get("authenticated") else "no"])
    return result


def thesis_rows(rows: list[dict]) -> list[list[object]]:
    groups = defaultdict(lambda: defaultdict(list))
    for row in rows:
        if row.get("implementation") in ("sequential", "parallel") and isinstance(row.get("total_ns"), int):
            groups[(row.get("case_id"), row.get("bench_kind"))][row["implementation"]].append(row)
    output = []
    for (case, kind), arms in sorted(groups.items()):
        seq, par = arms["sequential"], arms["parallel"]
        seq_ms = statistics.median(r["total_ns"] for r in seq) / 1e6 if seq else None
        par_ms = statistics.median(r["total_ns"] for r in par) / 1e6 if par else None
        comparable = seq_ms is not None and par_ms is not None and par_ms > 0
        segments = max((r.get("executed_segments", r.get("segments", 0)) for r in par), default=0)
        output.append([case, kind, len(seq), len(par),
                       f"{seq_ms:.4f}" if seq_ms is not None else "—",
                       f"{par_ms:.4f}" if par_ms is not None else "—",
                       f"{seq_ms / par_ms:.3f}×" if comparable and segments > 1 else "—",
                       segments])
    return output


def render(out: Path, manifest: dict) -> Path:
    lines = ["# Laporan pengujian dan benchmark", "",
             "Semua angka di bawah berasal dari artefak run ini. Status FAIL tetap dicatat; "
             "hasil parsial tidak dianggap PASS. Median Criterion adalah estimasi Criterion, "
             "sedangkan median JSONL dihitung dari trial yang tersimpan.", "",
             "## Provenansi", "",
             f"- Mulai (UTC): `{manifest['started_utc']}`",
             f"- Profil runner: `{manifest['profile']}`",
             f"- Commit: `{manifest['git_commit']}`",
             f"- Rust: `{manifest['rustc']}`; Cargo: `{manifest['cargo']}`",
             f"- CPU logis: `{manifest['cpu_logical']}`; Cargo.lock SHA-256: `{manifest['cargo_lock_sha256']}`",
             f"- Perubahan awal Git: `{md_escape(manifest['git_status_initial'] or 'clean')}`", "",
             "## Status perintah", ""]
    stage_rows = [[s["name"], s["status"], s["exit_code"], s["duration_s"],
                   md_link(s["log"]) if s.get("log") else "—",
                   s["log_sha256"][:12] if s.get("log_sha256") else "—"]
                  for s in manifest["stages"]]
    lines += table(["Tahap", "Status", "Exit", "Detik", "Log", "SHA-256 log (12)"], stage_rows)
    lines += ["", "Perintah lengkap, waktu mulai, dan checksum tersedia di " + md_link("run.json") + ".", ""]
    for s in manifest["stages"]:
        lines += [f"- `{s['name']}`: `{command_text(s['command'])}`"]
    lines += ["", "## Hasil tes", ""]
    for stage in manifest["stages"]:
        if "test" not in stage["name"] and stage["name"] != "workspace_check":
            continue
        log = (out / stage["log"]).read_text(encoding="utf-8", errors="replace")
        summaries = re.findall(r"test result: (ok|FAILED)\.\s+(\d+) passed; (\d+) failed; (\d+) ignored", log)
        if summaries:
            passed = sum(int(x[1]) for x in summaries)
            failed = sum(int(x[2]) for x in summaries)
            ignored = sum(int(x[3]) for x in summaries)
            lines += [f"- `{stage['name']}`: {passed} passed, {failed} failed, {ignored} ignored "
                      f"across {len(summaries)} test binaries; stage **{stage['status']}**."]
        else:
            lines += [f"- `{stage['name']}`: no test summary in {md_link(stage['log'])}; "
                      f"stage **{stage['status']}**."]
    failed_stages = [s for s in manifest["stages"] if s["status"] == "FAIL"]
    if failed_stages:
        lines += ["", "## Kegagalan yang tercatat", ""]
        for stage in failed_stages:
            log = (out / stage["log"]).read_text(encoding="utf-8", errors="replace")
            details = [line.strip() for line in log.splitlines() if
                       "FAILED:" in line or "assertion failed:" in line or "error:" in line]
            lines += [f"- `{stage['name']}`: " +
                      ("; ".join(f"`{md_escape(x)}`" for x in details[-5:])
                       if details else f"lihat {md_link(stage['log'])}")]
    lines += ["", "## Trial lintas mode kripto", ""]
    modes_file = out / "crypto_modes.jsonl"
    try:
        modes = read_jsonl(modes_file)
        lines += [f"Sumber: {md_link('crypto_modes.jsonl')} (SHA-256 `{sha256(modes_file)}`; {len(modes)} baris). "
                  "`xchacha20` tidak terautentikasi. n<30 bersifat eksploratif. Waktu seal/open tidak mencakup penyimpanan IPFS.", ""]
        lines += table(["Skenario", "Mode", "Dataset", "Byte asli", "n", "Seal P50 ms", "Open P50 ms", "Roundtrip", "Autentikasi"], modes_rows(modes))
    except (OSError, ValueError, json.JSONDecodeError, TypeError) as exc:
        lines += [f"Tidak ada data valid: `{md_escape(exc)}`"]
    lines += ["", "## Trial tesis AES-GCM-SIV/POLYVAL", ""]
    thesis_file = out / "thesis.jsonl"
    try:
        thesis = read_jsonl(thesis_file)
        lines += [f"Sumber: {md_link('thesis.jsonl')} (SHA-256 `{sha256(thesis_file)}`; {len(thesis)} baris). "
                  "Speedup hanya ditampilkan saat jalur paralel benar-benar memakai >1 segmen. "
                  "Lihat `run.json` dan log untuk hasil oracle serta kegagalan.", ""]
        lines += table(["Kasus", "Skenario", "n seq", "n par", "Seq P50 ms", "Par P50 ms", "Speedup", "Segmen par"], thesis_rows(thesis))
    except (OSError, ValueError, json.JSONDecodeError, TypeError) as exc:
        lines += [f"Tidak ada data valid: `{md_escape(exc)}`"]
    lines += ["", "## Semua estimasi Criterion", ""]
    criterion = criterion_rows(out, manifest)
    if criterion:
        lines += table(["Target", "Kasus", "Median ms", "CI median ms", "Data", "SHA-256 (12)"], criterion)
    else:
        lines += ["Tidak ada estimasi Criterion baru dari run ini."]
    lines += ["", "## Coverage dan profil proses", ""]
    coverage_file = out / "coverage_crypto.json"
    if coverage_file.exists():
        try:
            totals = json.loads(coverage_file.read_text(encoding="utf-8"))["data"][0]["totals"]
            lines += [f"- `todo-crypto` tests: line coverage {totals['lines']['covered']}/{totals['lines']['count']} "
                      f"({totals['lines']['percent']:.2f}%), function coverage "
                      f"{totals['functions']['covered']}/{totals['functions']['count']} "
                      f"({totals['functions']['percent']:.2f}%). Source: "
                      f"{md_link('coverage_crypto.json')} (SHA-256 `{sha256(coverage_file)}`)."]
        except (KeyError, ValueError, json.JSONDecodeError, TypeError) as exc:
            lines += [f"- Coverage artifact invalid: `{md_escape(exc)}`."]
    else:
        lines += ["- Coverage: NOT RUN or failed; inspect the stage log."]
    profile_stage = next((s for s in manifest["stages"] if s["name"] == "profile_process"), None)
    if profile_stage:
        log = (out / profile_stage["log"]).read_text(encoding="utf-8", errors="replace")
        for label in ("Elapsed (wall clock) time", "User time (seconds)",
                      "System time (seconds)", "Maximum resident set size (kbytes)"):
            found = re.search(rf"^\s*{re.escape(label)}: (.+)$", log, re.MULTILINE)
            if found:
                lines += [f"- {label}: `{found.group(1)}` (entire runner process, including its JSONL write)."]
        lines += [f"- Process profile source: {md_link(profile_stage['log'])}; hardware counters were not collected."]
    lines += ["", "## Batas interpretasi", "",
              "- `mock` IPFS tidak mengukur jaringan. Benchmark di sini tidak mengukur penyimpanan live.",
              "- Protokol kripto berbeda memiliki format, overhead, dan tingkat autentikasi berbeda; tag tidak dibandingkan lintas mode.",
              "- STREAM membentuk pesan AEAD per chunk; AES-GCM-SIV whole-message tidak memiliki lengan STREAM dalam implementasi ini.",
              "- Pengukuran quick memakai sedikit sampel. Jangan mengutipnya sebagai hasil akhir tesis.", ""]
    report = out / "REPORT.md"
    report.write_text("\n".join(lines), encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quick", action="store_true", help="short exploratory run; still attempts every bench target")
    parser.add_argument("--output-dir", type=Path, help="new run directory (default results/run_<UTC time>)")
    parser.add_argument("--report-only", type=Path, help="regenerate REPORT.md from an existing run.json")
    parser.add_argument("--rerun-tests", type=Path, help="append a fresh workspace test stage to an existing run")
    args = parser.parse_args()
    if args.rerun_tests:
        out = args.rerun_tests.resolve()
        manifest = json.loads((out / "run.json").read_text(encoding="utf-8"))
        suffix = 1 + sum(s["name"].startswith("workspace_tests_rerun") for s in manifest["stages"])
        run_stage(manifest, out, f"workspace_tests_rerun_{suffix}",
                  ["cargo", "test", "--workspace", "--locked"])
        print(render(out, manifest))
        return 1 if manifest["stages"][-1]["status"] == "FAIL" else 0
    if args.report_only:
        out = args.report_only.resolve()
        manifest = json.loads((out / "run.json").read_text(encoding="utf-8"))
        print(render(out, manifest))
        return 0
    out = (args.output_dir or ROOT / "results" / f"run_{datetime.now(timezone.utc):%Y%m%d_%H%M%S}").resolve()
    if out.exists():
        parser.error(f"output directory exists: {out}")
    out.mkdir(parents=True)
    profile = "quick" if args.quick else "full"
    manifest = new_manifest(profile)
    (out / "run.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    run_stage(manifest, out, "preflight", ["bash", "scripts/check_workspace.sh", "--root", ".", "--mode", "preflight"])
    run_stage(manifest, out, "workspace_check", ["bash", "scripts/check_workspace.sh", "--root", ".", "--mode", "check"])
    run_stage(manifest, out, "workspace_tests", ["cargo", "test", "--workspace", "--locked"])
    if not args.quick:
        run_stage(manifest, out, "release_tests", ["cargo", "test", "--workspace", "--release", "--locked"])
    if shutil.which("cargo-llvm-cov"):
        run_stage(manifest, out, "coverage_crypto",
                  ["cargo", "llvm-cov", "--package", "todo-crypto", "--tests", "--json",
                   "--output-path", str(out / "coverage_crypto.json")],
                  required=out / "coverage_crypto.json")
    else:
        manifest["stages"].append({"name": "coverage_crypto", "status": "NOT RUN",
                                   "reason": "cargo-llvm-cov unavailable", "command": [],
                                   "exit_code": None, "duration_s": 0, "log": None,
                                   "log_sha256": None, "criterion_estimates": []})
        (out / "run.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    thesis = ["cargo", "run", "--release", "--locked", "--bin", "thesis_bench", "--",
              "--profile", profile, "--out", str(out / "thesis.jsonl")]
    if args.quick:
        thesis += ["--trials", "3", "--warmup", "1", "--sizes", "256K,1M",
                   "--datasets", "random,repetitive", "--threads", "max",
                   "--segments", "adaptive,64K"]
    run_stage(manifest, out, "thesis_trials", thesis, required=out / "thesis.jsonl")
    modes = ["cargo", "run", "--release", "--locked", "--bin", "crypto_modes_bench", "--"]
    if args.quick:
        modes.append("--quick")
    modes += ["--out", str(out / "crypto_modes.jsonl")]
    run_stage(manifest, out, "crypto_modes_trials", modes, required=out / "crypto_modes.jsonl")
    if Path("/usr/bin/time").exists() and (ROOT / "target/release/crypto_modes_bench").exists():
        profile_cmd = ["/usr/bin/time", "-v", str(ROOT / "target/release/crypto_modes_bench")]
        if args.quick:
            profile_cmd.append("--quick")
        profile_cmd += ["--out", str(out / "profile_modes.jsonl")]
        run_stage(manifest, out, "profile_process", profile_cmd,
                  required=out / "profile_modes.jsonl")
    for name, package, bench in discover_benches():
        cmd = ["cargo", "bench", "--locked", "-p", package, "--bench", bench, "--"]
        if args.quick:
            cmd += ["--sample-size", "10", "--measurement-time", "0.1",
                    "--warm-up-time", "0.1", "--noplot"]
        run_stage(manifest, out, name, cmd, criterion=True)
    manifest["finished_utc"] = datetime.now(timezone.utc).isoformat()
    (out / "run.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    report = render(out, manifest)
    print(f"Report: {report}")
    return 1 if any(s["status"] == "FAIL" for s in manifest["stages"]) else 0


if __name__ == "__main__":
    sys.exit(main())
