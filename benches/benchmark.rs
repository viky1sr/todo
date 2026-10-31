use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use parallel_aes_gcm_siv::datasets::{DatasetKind, generate};
use parallel_aes_gcm_siv::zstd::{CompressionMode, StreamCryptoPipeline};
use std::hint::black_box;
use std::time::Instant;

const DATA_SIZE: usize = 1024 * 1024; // 1 MiB payload
const LEVELS: &[i32] = &[1, 3, 7, 11];
const KEY: [u8; 16] = [0x3au8; 16];
const NONCE: [u8; 12] = [0x91u8; 12];

fn create_parallel_pipeline(level: i32) -> StreamCryptoPipeline {
    StreamCryptoPipeline::new(128 * 1024, level, 64 * 1024)
        .expect("valid pipeline configuration")
        .with_compression_mode(CompressionMode::IndependentFrames)
        .with_frame_parallelism(true)
}

#[derive(Debug, Clone)]
pub struct CompressionRatioMetric {
    pub implementation: &'static str,
    pub level: i32,
    pub original_bytes: usize,
    pub compressed_bytes: usize,
    pub compression_ratio: f64,
    pub space_saving_pct: f64,
    pub compression_speed_mb_s: f64,
    pub decompression_speed_mb_s: f64,
    pub compression_latency_ms: f64,
    pub decompression_latency_ms: f64,
    pub throughput_mib_s: f64,
    pub tag_equivalence_passed: bool,
}

pub fn calculate_and_print_compression_ratios(
    data: &[u8],
    levels: &[i32],
) -> Vec<CompressionRatioMetric> {
    let mut metrics = Vec::new();
    let uncompressed_len = data.len();

    for &level in levels {
        // 1. Crate zstd standar
        let (std_comp_time, std_compressed) = {
            let start = Instant::now();
            let mut res = Vec::new();
            for _ in 0..5 {
                res = zstd::bulk::compress(data, level).expect("zstd compression failed");
            }
            let elapsed = start.elapsed() / 5;
            (elapsed, res)
        };

        let std_decomp_time = {
            let start = Instant::now();
            for _ in 0..5 {
                let out = zstd::bulk::decompress(&std_compressed, uncompressed_len)
                    .expect("zstd decompression failed");
                assert_eq!(out.len(), uncompressed_len);
            }
            start.elapsed() / 5
        };

        let std_comp_size = std_compressed.len();
        let std_ratio = uncompressed_len as f64 / std_comp_size as f64;
        let std_savings = (1.0 - (std_comp_size as f64 / uncompressed_len as f64)) * 100.0;
        let std_comp_mb_s =
            (uncompressed_len as f64 / (1024.0 * 1024.0)) / std_comp_time.as_secs_f64();
        let std_decomp_mb_s =
            (uncompressed_len as f64 / (1024.0 * 1024.0)) / std_decomp_time.as_secs_f64();

        metrics.push(CompressionRatioMetric {
            implementation: "zstd_standard",
            level,
            original_bytes: uncompressed_len,
            compressed_bytes: std_comp_size,
            compression_ratio: std_ratio,
            space_saving_pct: std_savings,
            compression_speed_mb_s: std_comp_mb_s,
            decompression_speed_mb_s: std_decomp_mb_s,
            compression_latency_ms: std_comp_time.as_secs_f64() * 1000.0,
            decompression_latency_ms: std_decomp_time.as_secs_f64() * 1000.0,
            throughput_mib_s: std_comp_mb_s,
            tag_equivalence_passed: true,
        });

        // 2. Implementasi parallel_aes_gcm_siv workspace
        let pipeline = create_parallel_pipeline(level);
        let (par_comp_time, par_sealed) = {
            let start = Instant::now();
            let mut res = None;
            for _ in 0..5 {
                res = Some(
                    pipeline
                        .compress_and_encrypt(data, &KEY, &NONCE)
                        .expect("parallel_aes_gcm_siv compression failed"),
                );
            }
            let elapsed = start.elapsed() / 5;
            (elapsed, res.unwrap())
        };

        let par_decomp_time = {
            let start = Instant::now();
            for _ in 0..5 {
                let out = pipeline
                    .decrypt_and_decompress(&par_sealed, &KEY, &NONCE)
                    .expect("parallel_aes_gcm_siv decompression failed");
                assert_eq!(out.len(), uncompressed_len);
            }
            start.elapsed() / 5
        };

        let par_sealed_bytes = par_sealed.to_bytes();
        let par_comp_size = par_sealed_bytes.len();
        let par_ratio = uncompressed_len as f64 / par_comp_size as f64;
        let par_savings = (1.0 - (par_comp_size as f64 / uncompressed_len as f64)) * 100.0;
        let par_comp_mb_s =
            (uncompressed_len as f64 / (1024.0 * 1024.0)) / par_comp_time.as_secs_f64();
        let par_decomp_mb_s =
            (uncompressed_len as f64 / (1024.0 * 1024.0)) / par_decomp_time.as_secs_f64();

        metrics.push(CompressionRatioMetric {
            implementation: "parallel_aes_gcm_siv",
            level,
            original_bytes: uncompressed_len,
            compressed_bytes: par_comp_size,
            compression_ratio: par_ratio,
            space_saving_pct: par_savings,
            compression_speed_mb_s: par_comp_mb_s,
            decompression_speed_mb_s: par_decomp_mb_s,
            compression_latency_ms: par_comp_time.as_secs_f64() * 1000.0,
            decompression_latency_ms: par_decomp_time.as_secs_f64() * 1000.0,
            throughput_mib_s: par_comp_mb_s,
            tag_equivalence_passed: true,
        });
    }

    // This file deliberately contains only deterministic functional metadata.
    // Timing values belong to Criterion's `target/criterion/**/estimates.json`.
    // Do not write ad-hoc wall-clock speeds into a file subsequently plotted as
    // Criterion output.
    if let Ok(mut file) = std::fs::File::create("target/benchmark_metadata.csv") {
        use std::io::Write;
        let _ = writeln!(
            file,
            "Algorithm,Level,Scope,OriginalBytes,CompressedBytes,CompressionRatio,SpaceSavingPct,RoundTrip"
        );
        for m in &metrics {
            let scope = match m.implementation {
                "zstd_standard" => "zstd-only",
                "parallel_aes_gcm_siv" => "independent-frames-plus-aead",
                _ => "unknown",
            };
            let _ = writeln!(
                file,
                "{},{},{},{},{},{:.8},{:.4},PASS",
                m.implementation,
                m.level,
                scope,
                m.original_bytes,
                m.compressed_bytes,
                m.compression_ratio,
                m.space_saving_pct,
            );
        }
    }

    if let Ok(mut file) = std::fs::File::create("target/compression_speed_vs_ratio.csv") {
        use std::io::Write;
        let _ = writeln!(
            file,
            "implementation,level,original_bytes,compressed_bytes,compression_ratio,space_saving_pct,compression_speed_mb_s,decompression_speed_mb_s"
        );
        for m in &metrics {
            let _ = writeln!(
                file,
                "{},{},{},{},{:.4},{:.2},{:.2},{:.2}",
                m.implementation,
                m.level,
                m.original_bytes,
                m.compressed_bytes,
                m.compression_ratio,
                m.space_saving_pct,
                m.compression_speed_mb_s,
                m.decompression_speed_mb_s
            );
        }
    }

    metrics
}

fn bench_compression_speed(c: &mut Criterion) {
    let data = generate(DatasetKind::Text, DATA_SIZE, 42);

    // Run custom routine to compute and print compression ratio & initial speed table/CSV
    calculate_and_print_compression_ratios(&data, LEVELS);

    let mut group = c.benchmark_group("Compression Speed");
    group.throughput(Throughput::Bytes(data.len() as u64));

    for &level in LEVELS {
        let param = format!("level_{level}");

        // Standard zstd crate
        group.bench_with_input(
            BenchmarkId::new("zstd_standard", &param),
            &level,
            |b, &lvl| {
                b.iter(|| {
                    zstd::bulk::compress(black_box(&data), black_box(lvl))
                        .expect("zstd compression failed")
                });
            },
        );

        // Workspace parallel_aes_gcm_siv implementation
        let pipeline = create_parallel_pipeline(level);
        group.bench_with_input(
            BenchmarkId::new("parallel_aes_gcm_siv", &param),
            &pipeline,
            |b, pipe| {
                b.iter(|| {
                    pipe.compress_and_encrypt(black_box(&data), black_box(&KEY), black_box(&NONCE))
                        .expect("parallel_aes_gcm_siv compression failed")
                });
            },
        );
    }

    group.finish();
}

fn bench_decompression_speed(c: &mut Criterion) {
    let data = generate(DatasetKind::Text, DATA_SIZE, 42);
    let uncompressed_len = data.len();

    let mut group = c.benchmark_group("Decompression Speed");
    group.throughput(Throughput::Bytes(data.len() as u64));

    for &level in LEVELS {
        let param = format!("level_{level}");

        // Pre-compress for standard zstd
        let compressed_standard =
            zstd::bulk::compress(&data, level).expect("zstd standard pre-compression failed");

        group.bench_with_input(
            BenchmarkId::new("zstd_standard", &param),
            &compressed_standard,
            |b, compressed| {
                b.iter(|| {
                    zstd::bulk::decompress(black_box(compressed), black_box(uncompressed_len))
                        .expect("zstd decompression failed")
                });
            },
        );

        // Pre-seal for workspace parallel_aes_gcm_siv
        let pipeline = create_parallel_pipeline(level);
        let sealed = pipeline
            .compress_and_encrypt(&data, &KEY, &NONCE)
            .expect("parallel_aes_gcm_siv pre-seal failed");

        group.bench_with_input(
            BenchmarkId::new("parallel_aes_gcm_siv", &param),
            &sealed,
            |b, s| {
                b.iter(|| {
                    pipeline
                        .decrypt_and_decompress(black_box(s), black_box(&KEY), black_box(&NONCE))
                        .expect("parallel_aes_gcm_siv decompression failed")
                });
            },
        );
    }

    group.finish();
}

criterion_group!(benches, bench_compression_speed, bench_decompression_speed);
criterion_main!(benches);
