//! Lightweight wall-clock measurements for the evaluation binary and REST endpoint.
//!
//! These are quick, indicative numbers. Thesis results should come from the criterion
//! benchmarks (`cargo bench -p todo-crypto`) built with the release profile, together
//! with the [`EnvironmentInfo`] of the machine.

use crate::error::CryptoError;
use crate::polyval_par::{DEFAULT_POLYVAL_SEGMENT_SIZE, polyval_parallel, validate_segment_size};
use crate::polyval_seq::polyval_sequential;
use serde::{Deserialize, Serialize};
use std::time::Instant;

fn default_case_id() -> String {
    "polyval-bench".to_string()
}

fn default_bench_kind() -> String {
    "polyval-only".to_string()
}

fn default_segments() -> usize {
    1
}

fn default_threads() -> usize {
    rayon::current_num_threads()
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{:02x}", b);
    }
    s
}

pub fn format_size_short(bytes: usize) -> String {
    if bytes >= 1024 * 1024 && bytes.is_multiple_of(1024 * 1024) {
        format!("{}m", bytes / (1024 * 1024))
    } else if bytes >= 1024 && bytes.is_multiple_of(1024) {
        format!("{}k", bytes / 1024)
    } else if bytes >= 1024 * 1024 {
        format!("{:.1}m", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1}k", bytes as f64 / 1024.0)
    } else {
        format!("{}b", bytes)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkResult {
    #[serde(default = "default_case_id")]
    pub case_id: String,
    #[serde(default = "default_bench_kind")]
    pub bench_kind: String,
    pub payload_size_bytes: usize,
    pub payload_size_label: String,
    pub segment_size_bytes: usize,
    #[serde(default = "default_segments")]
    pub segments: usize,
    #[serde(default = "default_threads")]
    pub threads: usize,
    pub rayon_threads: usize,
    pub iterations: usize,
    pub seq_latency_avg_micros: f64,
    pub par_latency_avg_micros: f64,
    pub seq_throughput_mib_s: f64,
    pub par_throughput_mib_s: f64,
    /// `T_seq / T_par`.
    pub speedup_ratio: f64,
    /// `speedup / rayon_threads`.
    pub parallel_efficiency: f64,
    pub tag_equivalence_passed: bool,
    #[serde(default)]
    pub single_segment_fallback: bool,
    #[serde(default)]
    pub tag_hex: String,
}

/// Request configuration for running parameterized benchmark suites.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BenchmarkRequest {
    #[serde(default)]
    pub payload_sizes: Option<Vec<usize>>,
    #[serde(default)]
    pub segment_size: Option<usize>,
    #[serde(default)]
    pub iterations: Option<usize>,
    #[serde(default)]
    pub threads: Option<usize>,
    #[serde(default)]
    pub include_crypto_modes: Option<bool>,
}

/// Complete benchmark suite response including hardware environment fingerprint and measurements.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkSuiteResponse {
    pub environment: EnvironmentInfo,
    pub results: Vec<BenchmarkResult>,
}

/// Machine and build information to report alongside measurements.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvironmentInfo {
    pub os: String,
    pub arch: String,
    pub logical_cpus: usize,
    pub rayon_threads: usize,
    /// Relevant CPU features detected at runtime (e.g. `pclmulqdq`, `aes`).
    pub cpu_features: Vec<String>,
    pub rustc_version: String,
    pub build_profile: String,
}

impl EnvironmentInfo {
    pub fn detect() -> Self {
        Self {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            logical_cpus: std::thread::available_parallelism().map_or(1, |n| n.get()),
            rayon_threads: rayon::current_num_threads(),
            cpu_features: detect_cpu_features(),
            rustc_version: env!("TODO_CRYPTO_RUSTC_VERSION").to_string(),
            build_profile: if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            }
            .to_string(),
        }
    }
}

fn detect_cpu_features() -> Vec<String> {
    #[allow(unused_mut)]
    let mut features = Vec::new();
    #[cfg(target_arch = "x86_64")]
    {
        for (name, on) in [
            (
                "pclmulqdq",
                std::arch::is_x86_feature_detected!("pclmulqdq"),
            ),
            ("aes", std::arch::is_x86_feature_detected!("aes")),
            ("avx2", std::arch::is_x86_feature_detected!("avx2")),
            (
                "vpclmulqdq",
                std::arch::is_x86_feature_detected!("vpclmulqdq"),
            ),
            ("vaes", std::arch::is_x86_feature_detected!("vaes")),
        ] {
            if on {
                features.push(name.to_string());
            }
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // On aarch64 the Rust `aes` feature covers both AES and PMULL instructions.
        if std::arch::is_aarch64_feature_detected!("aes") {
            features.push("aes+pmull".to_string());
        }
    }
    features
}

/// Average sequential vs. parallel POLYVAL latency over `iterations` runs (after one
/// warm-up run each).
pub fn benchmark_polyval(
    data: &[u8],
    segment_size: usize,
    iterations: usize,
) -> Result<BenchmarkResult, CryptoError> {
    validate_segment_size(segment_size)?;
    let h_key = [0x3du8; 16];
    let iters = iterations.max(1);

    let _ = polyval_sequential(&h_key, data);
    let _ = polyval_parallel(&h_key, data, segment_size)?;

    let start = Instant::now();
    let mut seq_tag = [0u8; 16];
    for _ in 0..iters {
        seq_tag = polyval_sequential(std::hint::black_box(&h_key), std::hint::black_box(data));
    }
    let seq_elapsed = start.elapsed();

    let start = Instant::now();
    let mut par_tag = [0u8; 16];
    for _ in 0..iters {
        par_tag = polyval_parallel(
            std::hint::black_box(&h_key),
            std::hint::black_box(data),
            segment_size,
        )?;
    }
    let par_elapsed = start.elapsed();

    let seq_secs = seq_elapsed.as_secs_f64() / iters as f64;
    let par_secs = par_elapsed.as_secs_f64() / iters as f64;
    let mib = data.len() as f64 / (1024.0 * 1024.0);
    let speedup = if par_secs > 0.0 {
        seq_secs / par_secs
    } else {
        1.0
    };
    let threads = rayon::current_num_threads();
    let segments = if data.is_empty() {
        1
    } else {
        data.len().div_ceil(segment_size)
    };
    let single_segment_fallback = segments <= 1;

    let label = if data.len() >= 1024 * 1024 {
        format!("{:.1} MiB", mib)
    } else {
        format!("{:.1} KiB", data.len() as f64 / 1024.0)
    };

    let case_id = format!(
        "polyval-{}-seg{}",
        format_size_short(data.len()),
        format_size_short(segment_size)
    );

    Ok(BenchmarkResult {
        case_id,
        bench_kind: "polyval-only".to_string(),
        payload_size_bytes: data.len(),
        payload_size_label: label,
        segment_size_bytes: segment_size,
        segments,
        threads,
        rayon_threads: threads,
        iterations: iters,
        seq_latency_avg_micros: seq_secs * 1e6,
        par_latency_avg_micros: par_secs * 1e6,
        seq_throughput_mib_s: if seq_secs > 0.0 { mib / seq_secs } else { 0.0 },
        par_throughput_mib_s: if par_secs > 0.0 { mib / par_secs } else { 0.0 },
        speedup_ratio: speedup,
        parallel_efficiency: speedup / threads.max(1) as f64,
        tag_equivalence_passed: seq_tag == par_tag,
        single_segment_fallback,
        tag_hex: encode_hex(&par_tag),
    })
}

/// Run comparative benchmarks against AES-GCM-SIV modes and upstream oracle baseline.
pub fn benchmark_crypto_modes(
    data: &[u8],
    segment_size: usize,
    iterations: usize,
) -> Result<Vec<BenchmarkResult>, CryptoError> {
    validate_segment_size(segment_size)?;
    let iters = iterations.max(1);
    let key = [0x42u8; 32];
    let nonce = [0x24u8; 12];
    let aad = b"thesis-chapter3-evaluation";
    let threads = rayon::current_num_threads();
    let mib = data.len() as f64 / (1024.0 * 1024.0);
    let segments = if data.is_empty() {
        1
    } else {
        data.len().div_ceil(segment_size)
    };
    let single_segment_fallback = segments <= 1;
    let label = if data.len() >= 1024 * 1024 {
        format!("{:.1} MiB", mib)
    } else {
        format!("{:.1} KiB", data.len() as f64 / 1024.0)
    };

    let mut results = Vec::new();

    // 1. AES-GCM-SIV (Full Cipher: Sequential vs Parallel POLYVAL)
    let _ = crate::aes_gcm_siv_par::aes_gcm_siv_encrypt_sequential(&key, &nonce, aad, data)?;
    let _ = crate::aes_gcm_siv_par::aes_gcm_siv_encrypt_parallel(
        &key,
        &nonce,
        aad,
        data,
        segment_size,
    )?;

    let start = Instant::now();
    let mut seq_out = crate::aes_gcm_siv_par::AesGcmSivOutput {
        ciphertext: Vec::new(),
        tag: [0u8; 16],
    };
    for _ in 0..iters {
        seq_out = crate::aes_gcm_siv_par::aes_gcm_siv_encrypt_sequential(
            std::hint::black_box(&key),
            std::hint::black_box(&nonce),
            std::hint::black_box(aad),
            std::hint::black_box(data),
        )?;
    }
    let seq_elapsed = start.elapsed();

    let start = Instant::now();
    let mut par_out = crate::aes_gcm_siv_par::AesGcmSivOutput {
        ciphertext: Vec::new(),
        tag: [0u8; 16],
    };
    for _ in 0..iters {
        par_out = crate::aes_gcm_siv_par::aes_gcm_siv_encrypt_parallel(
            std::hint::black_box(&key),
            std::hint::black_box(&nonce),
            std::hint::black_box(aad),
            std::hint::black_box(data),
            segment_size,
        )?;
    }
    let par_elapsed = start.elapsed();

    let seq_secs = seq_elapsed.as_secs_f64() / iters as f64;
    let par_secs = par_elapsed.as_secs_f64() / iters as f64;
    let speedup = if par_secs > 0.0 {
        seq_secs / par_secs
    } else {
        1.0
    };
    let tag = &par_out.tag;

    results.push(BenchmarkResult {
        case_id: format!(
            "aes-gcm-siv-{}-seg{}",
            format_size_short(data.len()),
            format_size_short(segment_size)
        ),
        bench_kind: "aes-gcm-siv-full".to_string(),
        payload_size_bytes: data.len(),
        payload_size_label: label.clone(),
        segment_size_bytes: segment_size,
        segments,
        threads,
        rayon_threads: threads,
        iterations: iters,
        seq_latency_avg_micros: seq_secs * 1e6,
        par_latency_avg_micros: par_secs * 1e6,
        seq_throughput_mib_s: if seq_secs > 0.0 { mib / seq_secs } else { 0.0 },
        par_throughput_mib_s: if par_secs > 0.0 { mib / par_secs } else { 0.0 },
        speedup_ratio: speedup,
        parallel_efficiency: speedup / threads.max(1) as f64,
        tag_equivalence_passed: seq_out == par_out,
        single_segment_fallback,
        tag_hex: encode_hex(tag),
    });

    // 2. Upstream AES-GCM-SIV Oracle Baseline
    let _ = crate::oracle::aes_gcm_siv_encrypt_upstream(&key, &nonce, aad, data)?;
    let start = Instant::now();
    let mut up_out = crate::aes_gcm_siv_par::AesGcmSivOutput {
        ciphertext: Vec::new(),
        tag: [0u8; 16],
    };
    for _ in 0..iters {
        up_out = crate::oracle::aes_gcm_siv_encrypt_upstream(
            std::hint::black_box(&key),
            std::hint::black_box(&nonce),
            std::hint::black_box(aad),
            std::hint::black_box(data),
        )?;
    }
    let up_elapsed = start.elapsed();
    let up_secs = up_elapsed.as_secs_f64() / iters as f64;
    let up_speedup = if up_secs > 0.0 {
        seq_secs / up_secs
    } else {
        1.0
    };
    let up_tag = &up_out.tag;

    results.push(BenchmarkResult {
        case_id: format!("upstream-aes-gcm-siv-{}", format_size_short(data.len())),
        bench_kind: "baseline-upstream-siv".to_string(),
        payload_size_bytes: data.len(),
        payload_size_label: label,
        segment_size_bytes: segment_size,
        segments: 1,
        threads: 1,
        rayon_threads: threads,
        iterations: iters,
        seq_latency_avg_micros: seq_secs * 1e6,
        par_latency_avg_micros: up_secs * 1e6,
        seq_throughput_mib_s: if seq_secs > 0.0 { mib / seq_secs } else { 0.0 },
        par_throughput_mib_s: if up_secs > 0.0 { mib / up_secs } else { 0.0 },
        speedup_ratio: up_speedup,
        parallel_efficiency: up_speedup,
        tag_equivalence_passed: seq_out == up_out,
        single_segment_fallback: true,
        tag_hex: encode_hex(up_tag),
    });

    Ok(results)
}

/// Execute custom parameterized benchmark suite with safe boundaries and optional comparison arms.
pub fn run_custom_suite(req: &BenchmarkRequest) -> Result<BenchmarkSuiteResponse, CryptoError> {
    let segment_size = req.segment_size.unwrap_or(DEFAULT_POLYVAL_SEGMENT_SIZE);
    validate_segment_size(segment_size)?;

    let iterations = req.iterations.unwrap_or(5).clamp(1, 10);
    let default_sizes = vec![
        64 * 1024,
        256 * 1024,
        1024 * 1024,
        4 * 1024 * 1024,
        16 * 1024 * 1024,
    ];
    let payload_sizes = req.payload_sizes.as_ref().unwrap_or(&default_sizes);
    let bounded_sizes: Vec<usize> = payload_sizes
        .iter()
        .take(10)
        .map(|&s| s.min(16 * 1024 * 1024))
        .collect();

    let mut results = Vec::new();
    for &size in &bounded_sizes {
        let data: Vec<u8> = (0..size).map(|i| (i * 47 % 256) as u8).collect();
        let res = benchmark_polyval(&data, segment_size, iterations)?;
        results.push(res);

        if req.include_crypto_modes.unwrap_or(false) {
            let mode_results = benchmark_crypto_modes(&data, segment_size, iterations)?;
            results.extend(mode_results);
        }
    }

    Ok(BenchmarkSuiteResponse {
        environment: EnvironmentInfo::detect(),
        results,
    })
}

/// Run [`benchmark_polyval`] over 64 KiB, 256 KiB, 1 MiB, 4 MiB and 16 MiB payloads.
pub fn run_standard_suite(segment_size: usize) -> Result<Vec<BenchmarkResult>, CryptoError> {
    let req = BenchmarkRequest {
        segment_size: Some(segment_size),
        iterations: Some(5),
        ..Default::default()
    };
    let suite = run_custom_suite(&req)?;
    Ok(suite.results)
}

/// Run the full benchmark suite and return both environment information and result rows.
pub fn run_full_benchmark_suite(
    segment_size: usize,
) -> Result<BenchmarkSuiteResponse, CryptoError> {
    let req = BenchmarkRequest {
        segment_size: Some(segment_size),
        iterations: Some(5),
        ..Default::default()
    };
    run_custom_suite(&req)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_benchmark_metrics_calculation() {
        let data = vec![0x55u8; 128 * 1024]; // 128 KiB
        let res = benchmark_polyval(&data, 64 * 1024, 2).unwrap();
        assert_eq!(res.payload_size_bytes, 128 * 1024);
        assert_eq!(res.segment_size_bytes, 64 * 1024);
        assert_eq!(res.segments, 2);
        assert!(!res.single_segment_fallback);
        assert!(res.tag_equivalence_passed);
        assert!(!res.tag_hex.is_empty());
        assert!(res.speedup_ratio > 0.0);
        assert!(res.parallel_efficiency > 0.0);
        assert!(res.seq_throughput_mib_s > 0.0);
        assert!(res.par_throughput_mib_s > 0.0);
    }

    #[test]
    fn test_single_segment_fallback_flag() {
        let data = vec![0xaau8; 32 * 1024]; // 32 KiB with 64 KiB segment
        let res = benchmark_polyval(&data, 64 * 1024, 1).unwrap();
        assert_eq!(res.segments, 1);
        assert!(res.single_segment_fallback);
        assert!(res.tag_equivalence_passed);
    }

    #[test]
    fn test_environment_info_detection() {
        let env = EnvironmentInfo::detect();
        assert!(!env.os.is_empty());
        assert!(!env.arch.is_empty());
        assert!(env.logical_cpus >= 1);
        assert!(env.rayon_threads >= 1);
        assert!(!env.rustc_version.is_empty());
        assert!(!env.build_profile.is_empty());
    }

    #[test]
    fn test_custom_suite_parameterized() {
        let req = BenchmarkRequest {
            payload_sizes: Some(vec![64 * 1024, 128 * 1024]),
            segment_size: Some(32 * 1024),
            iterations: Some(2),
            threads: None,
            include_crypto_modes: Some(true),
        };
        let suite = run_custom_suite(&req).unwrap();
        assert_eq!(suite.environment.os, std::env::consts::OS);
        // Each size produces 1 polyval + 2 mode comparisons = 3 items -> total 6 items
        assert_eq!(suite.results.len(), 6);
        for item in &suite.results {
            assert!(item.tag_equivalence_passed);
            assert!(!item.tag_hex.is_empty());
        }
    }
}
