//! Benchmark and metrics evaluation suite for pipeline size, ratios, stage time breakdown,
//! and memory footprint across all cryptographic modes.
//! Run with: `cargo bench -p todo-zstd --bench pipeline_metrics_benchmark`.
//!
//! Groups:
//! - `metrics/seal_breakdown`: Unified compression and seal time comparison across pure Zstd
//!   and all 6 cryptographic modes (whole-message).
//! - `metrics/open_breakdown`: Unified decompression and open time comparison across pure Zstd
//!   and all 6 cryptographic modes (whole-message).
//! - `metrics/stream_seal_breakdown`: Unified STREAM chunked seal breakdown (sequential vs Rayon parallel)
//!   compared with pure Zstd compression baseline.
//! - `metrics/stream_open_breakdown`: Unified STREAM chunked open breakdown (sequential vs Rayon parallel)
//!   compared with pure Zstd decompression baseline.

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use std::hint::black_box;
use todo_crypto::{CryptoMode, DEFAULT_POLYVAL_SEGMENT_SIZE, EnvironmentInfo};
use todo_zstd::{DEFAULT_COMPRESSION_LEVEL, SegmentationStrategy, StreamCryptoPipeline};

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;
const KEY: [u8; 32] = [0x3au8; 32];
const NONCE: [u8; 12] = [0x91u8; 12];
const STREAM_CHUNK: usize = 64 * KIB;
const PAYLOAD_SIZES: [usize; 3] = [64 * KIB, MIB, 16 * MIB];

/// Structured mixed-entropy payload ensuring realistic Zstandard compression behaviour.
fn payload(size: usize) -> Vec<u8> {
    (0..size)
        .map(|i| {
            if i % 7 == 0 {
                (i * 17 % 251) as u8
            } else {
                b'a' + ((i / 3) % 26) as u8
            }
        })
        .collect()
}

fn other_modes() -> impl Iterator<Item = CryptoMode> {
    CryptoMode::ALL
        .into_iter()
        .filter(|m| *m != CryptoMode::AesGcmSiv)
}

fn stream_modes() -> impl Iterator<Item = CryptoMode> {
    CryptoMode::ALL
        .into_iter()
        .filter(|m| *m != CryptoMode::AesGcmSiv)
}

/// Print comprehensive analytical metrics table for size, ratios, and tag overhead.
fn report_size_and_ratio_metrics() {
    eprintln!(
        "\n========================================================================================="
    );
    eprintln!(
        "                  PIPELINE RESOURCE, SIZE & COMPRESSION RATIO METRICS                    "
    );
    eprintln!(
        "========================================================================================="
    );
    eprintln!(
        "{:<12} | {:<30} | {:<12} | {:<12} | {:<12} | {:<8} | {:<8}",
        "Payload Size",
        "Pipeline / Crypto Mode",
        "Compressed",
        "Ciphertext",
        "Tag Bytes",
        "Ratio",
        "Space Saved"
    );
    eprintln!(
        "-----------------------------------------------------------------------------------------"
    );

    for &size in &PAYLOAD_SIZES {
        let data = payload(size);
        let compressed =
            zstd::bulk::compress(&data, DEFAULT_COMPRESSION_LEVEL).expect("compression failed");
        let compressed_len = compressed.len();
        let ratio = compressed_len as f64 / size as f64;
        let space_saved = (1.0 - ratio) * 100.0;

        let size_label = if size >= MIB {
            format!("{} MiB", size / MIB)
        } else {
            format!("{} KiB", size / KIB)
        };

        // Whole-message mode metrics
        for mode in CryptoMode::ALL {
            let pipe = StreamCryptoPipeline::single_frame(DEFAULT_COMPRESSION_LEVEL)
                .with_crypto_mode(mode);
            let sealed = pipe
                .compress_and_encrypt(&data, &KEY, &NONCE)
                .expect("seal failed");

            eprintln!(
                "{:<12} | {:<30} | {:>10} B | {:>10} B | {:>8} B | {:>6.2}% | {:>6.2}%",
                size_label,
                format!("{} (whole)", mode.label()),
                compressed_len,
                sealed.ciphertext.len(),
                sealed.tag.len(),
                ratio * 100.0,
                space_saved
            );
        }

        // STREAM-chunked mode metrics
        for mode in stream_modes() {
            let pipe = StreamCryptoPipeline::single_frame(DEFAULT_COMPRESSION_LEVEL)
                .with_crypto_mode(mode)
                .with_stream_chunking(Some(STREAM_CHUNK))
                .expect("valid stream chunking");
            let sealed = pipe
                .compress_and_encrypt(&data, &KEY, &NONCE)
                .expect("stream seal failed");

            eprintln!(
                "{:<12} | {:<30} | {:>10} B | {:>10} B | {:>8} B | {:>6.2}% | {:>6.2}%",
                size_label,
                format!("{} (STREAM 64k)", mode.label()),
                compressed_len,
                sealed.ciphertext.len(),
                sealed.tag.len(),
                (sealed.ciphertext.len() as f64 / size as f64) * 100.0,
                (1.0 - sealed.ciphertext.len() as f64 / size as f64) * 100.0
            );
        }
        eprintln!(
            "-----------------------------------------------------------------------------------------"
        );
    }
    eprintln!();
}

fn bench_pipeline_metrics(c: &mut Criterion) {
    eprintln!("Environment: {:?}", EnvironmentInfo::detect());
    report_size_and_ratio_metrics();

    // 1. Unified Seal Breakdown Group
    let mut seal_group = c.benchmark_group("metrics/seal_breakdown");
    for &size in &PAYLOAD_SIZES {
        let data = payload(size);
        seal_group.throughput(Throughput::Bytes(size as u64));

        // Baseline: Pure Zstd compression
        seal_group.bench_with_input(
            BenchmarkId::new("0_zstd_compress_only", size),
            &data,
            |b, d| {
                b.iter(|| zstd::bulk::compress(black_box(d), DEFAULT_COMPRESSION_LEVEL).unwrap());
            },
        );

        // AES-GCM-SIV: Sequential
        let aes_seq_pipe = StreamCryptoPipeline::single_frame(DEFAULT_COMPRESSION_LEVEL)
            .with_crypto_mode(CryptoMode::AesGcmSiv)
            .with_segmentation(SegmentationStrategy::Sequential)
            .expect("valid pipeline");
        let s_seq = aes_seq_pipe
            .compress_and_encrypt(&data, &KEY, &NONCE)
            .unwrap();
        let o_seq = aes_seq_pipe
            .decrypt_and_decompress(&s_seq, &KEY, &NONCE)
            .unwrap();
        assert_eq!(o_seq, data);

        seal_group.bench_with_input(BenchmarkId::new("aes_gcm_siv/seq", size), &data, |b, d| {
            b.iter(|| {
                aes_seq_pipe
                    .compress_and_encrypt(black_box(d), black_box(&KEY), black_box(&NONCE))
                    .unwrap()
            });
        });

        // AES-GCM-SIV: Segment-parallel 64k POLYVAL
        let aes_par_pipe = StreamCryptoPipeline::single_frame(DEFAULT_COMPRESSION_LEVEL)
            .with_crypto_mode(CryptoMode::AesGcmSiv)
            .with_segmentation(SegmentationStrategy::Fixed(DEFAULT_POLYVAL_SEGMENT_SIZE))
            .expect("valid pipeline");
        let s_par = aes_par_pipe
            .compress_and_encrypt(&data, &KEY, &NONCE)
            .unwrap();
        assert_eq!(s_seq.ciphertext, s_par.ciphertext);
        assert_eq!(s_seq.tag, s_par.tag);
        let o_par = aes_par_pipe
            .decrypt_and_decompress(&s_par, &KEY, &NONCE)
            .unwrap();
        assert_eq!(o_par, data);

        seal_group.bench_with_input(
            BenchmarkId::new("aes_gcm_siv/parallel_64k", size),
            &data,
            |b, d| {
                b.iter(|| {
                    aes_par_pipe
                        .compress_and_encrypt(black_box(d), black_box(&KEY), black_box(&NONCE))
                        .unwrap()
                });
            },
        );

        // Alternative ciphers
        for mode in other_modes() {
            let pipe = StreamCryptoPipeline::single_frame(DEFAULT_COMPRESSION_LEVEL)
                .with_crypto_mode(mode);
            let sealed = pipe.compress_and_encrypt(&data, &KEY, &NONCE).unwrap();
            let opened = pipe.decrypt_and_decompress(&sealed, &KEY, &NONCE).unwrap();
            assert_eq!(opened, data, "{mode}: roundtrip mismatch");

            seal_group.bench_with_input(BenchmarkId::new(mode.label(), size), &data, |b, d| {
                b.iter(|| {
                    pipe.compress_and_encrypt(black_box(d), black_box(&KEY), black_box(&NONCE))
                        .unwrap()
                });
            });
        }
    }
    seal_group.finish();

    // 2. Unified Open Breakdown Group
    let mut open_group = c.benchmark_group("metrics/open_breakdown");
    for &size in &PAYLOAD_SIZES {
        let data = payload(size);
        open_group.throughput(Throughput::Bytes(size as u64));

        let compressed = zstd::bulk::compress(&data, DEFAULT_COMPRESSION_LEVEL).unwrap();

        // Baseline: Pure Zstd decompression
        open_group.bench_with_input(
            BenchmarkId::new("0_zstd_decompress_only", size),
            &compressed,
            |b, comp| {
                b.iter(|| zstd::bulk::decompress(black_box(comp), size + 1024).unwrap());
            },
        );

        // AES-GCM-SIV: Sequential
        let aes_seq_pipe = StreamCryptoPipeline::single_frame(DEFAULT_COMPRESSION_LEVEL)
            .with_crypto_mode(CryptoMode::AesGcmSiv)
            .with_segmentation(SegmentationStrategy::Sequential)
            .expect("valid pipeline");
        let s_seq = aes_seq_pipe
            .compress_and_encrypt(&data, &KEY, &NONCE)
            .unwrap();
        let o_seq = aes_seq_pipe
            .decrypt_and_decompress(&s_seq, &KEY, &NONCE)
            .unwrap();
        assert_eq!(o_seq, data);

        open_group.bench_with_input(BenchmarkId::new("aes_gcm_siv/seq", size), &s_seq, |b, s| {
            b.iter(|| {
                aes_seq_pipe
                    .decrypt_and_decompress(black_box(s), black_box(&KEY), black_box(&NONCE))
                    .unwrap()
            });
        });

        // AES-GCM-SIV: Segment-parallel 64k POLYVAL
        let aes_par_pipe = StreamCryptoPipeline::single_frame(DEFAULT_COMPRESSION_LEVEL)
            .with_crypto_mode(CryptoMode::AesGcmSiv)
            .with_segmentation(SegmentationStrategy::Fixed(DEFAULT_POLYVAL_SEGMENT_SIZE))
            .expect("valid pipeline");
        let s_par = aes_par_pipe
            .compress_and_encrypt(&data, &KEY, &NONCE)
            .unwrap();
        let o_par = aes_par_pipe
            .decrypt_and_decompress(&s_par, &KEY, &NONCE)
            .unwrap();
        assert_eq!(o_par, data);

        open_group.bench_with_input(
            BenchmarkId::new("aes_gcm_siv/parallel_64k", size),
            &s_par,
            |b, s| {
                b.iter(|| {
                    aes_par_pipe
                        .decrypt_and_decompress(black_box(s), black_box(&KEY), black_box(&NONCE))
                        .unwrap()
                });
            },
        );

        // Alternative ciphers
        for mode in other_modes() {
            let pipe = StreamCryptoPipeline::single_frame(DEFAULT_COMPRESSION_LEVEL)
                .with_crypto_mode(mode);
            let sealed = pipe.compress_and_encrypt(&data, &KEY, &NONCE).unwrap();
            let opened = pipe.decrypt_and_decompress(&sealed, &KEY, &NONCE).unwrap();
            assert_eq!(opened, data, "{mode}: roundtrip mismatch");

            open_group.bench_with_input(BenchmarkId::new(mode.label(), size), &sealed, |b, s| {
                b.iter(|| {
                    pipe.decrypt_and_decompress(black_box(s), black_box(&KEY), black_box(&NONCE))
                        .unwrap()
                });
            });
        }
    }
    open_group.finish();

    // 3. Unified STREAM Seal Breakdown Group
    let mut stream_seal_group = c.benchmark_group("metrics/stream_seal_breakdown");
    for &size in &PAYLOAD_SIZES {
        let data = payload(size);
        stream_seal_group.throughput(Throughput::Bytes(size as u64));

        // Baseline: Pure Zstd compression
        stream_seal_group.bench_with_input(
            BenchmarkId::new("0_zstd_compress_only", size),
            &data,
            |b, d| {
                b.iter(|| zstd::bulk::compress(black_box(d), DEFAULT_COMPRESSION_LEVEL).unwrap());
            },
        );

        for mode in stream_modes() {
            let seq_pipe = StreamCryptoPipeline::single_frame(DEFAULT_COMPRESSION_LEVEL)
                .with_crypto_mode(mode)
                .with_stream_chunking(Some(STREAM_CHUNK))
                .expect("valid stream chunking")
                .with_segmentation(SegmentationStrategy::Sequential)
                .expect("valid segmentation");

            let par_pipe = StreamCryptoPipeline::single_frame(DEFAULT_COMPRESSION_LEVEL)
                .with_crypto_mode(mode)
                .with_stream_chunking(Some(STREAM_CHUNK))
                .expect("valid stream chunking")
                .with_segmentation(SegmentationStrategy::Fixed(STREAM_CHUNK))
                .expect("valid segmentation");

            let seq_sealed = seq_pipe.compress_and_encrypt(&data, &KEY, &NONCE).unwrap();
            let par_sealed = par_pipe.compress_and_encrypt(&data, &KEY, &NONCE).unwrap();
            assert_eq!(seq_sealed.ciphertext, par_sealed.ciphertext);
            assert_eq!(seq_sealed.tag, par_sealed.tag);

            let opened = seq_pipe
                .decrypt_and_decompress(&seq_sealed, &KEY, &NONCE)
                .unwrap();
            assert_eq!(opened, data);

            stream_seal_group.bench_with_input(
                BenchmarkId::new(format!("{}/seq", mode.label()), size),
                &data,
                |b, d| {
                    b.iter(|| {
                        seq_pipe
                            .compress_and_encrypt(black_box(d), black_box(&KEY), black_box(&NONCE))
                            .unwrap()
                    });
                },
            );

            stream_seal_group.bench_with_input(
                BenchmarkId::new(format!("{}/parallel_rayon", mode.label()), size),
                &data,
                |b, d| {
                    b.iter(|| {
                        par_pipe
                            .compress_and_encrypt(black_box(d), black_box(&KEY), black_box(&NONCE))
                            .unwrap()
                    });
                },
            );
        }
    }
    stream_seal_group.finish();

    // 4. Unified STREAM Open Breakdown Group
    let mut stream_open_group = c.benchmark_group("metrics/stream_open_breakdown");
    for &size in &PAYLOAD_SIZES {
        let data = payload(size);
        stream_open_group.throughput(Throughput::Bytes(size as u64));

        let compressed = zstd::bulk::compress(&data, DEFAULT_COMPRESSION_LEVEL).unwrap();

        // Baseline: Pure Zstd decompression
        stream_open_group.bench_with_input(
            BenchmarkId::new("0_zstd_decompress_only", size),
            &compressed,
            |b, comp| {
                b.iter(|| zstd::bulk::decompress(black_box(comp), size + 1024).unwrap());
            },
        );

        for mode in stream_modes() {
            let seq_pipe = StreamCryptoPipeline::single_frame(DEFAULT_COMPRESSION_LEVEL)
                .with_crypto_mode(mode)
                .with_stream_chunking(Some(STREAM_CHUNK))
                .expect("valid stream chunking")
                .with_segmentation(SegmentationStrategy::Sequential)
                .expect("valid segmentation");

            let par_pipe = StreamCryptoPipeline::single_frame(DEFAULT_COMPRESSION_LEVEL)
                .with_crypto_mode(mode)
                .with_stream_chunking(Some(STREAM_CHUNK))
                .expect("valid stream chunking")
                .with_segmentation(SegmentationStrategy::Fixed(STREAM_CHUNK))
                .expect("valid segmentation");

            let seq_sealed = seq_pipe.compress_and_encrypt(&data, &KEY, &NONCE).unwrap();
            let par_sealed = par_pipe.compress_and_encrypt(&data, &KEY, &NONCE).unwrap();

            let o1 = seq_pipe
                .decrypt_and_decompress(&seq_sealed, &KEY, &NONCE)
                .unwrap();
            let o2 = par_pipe
                .decrypt_and_decompress(&par_sealed, &KEY, &NONCE)
                .unwrap();
            assert_eq!(o1, data);
            assert_eq!(o2, data);

            stream_open_group.bench_with_input(
                BenchmarkId::new(format!("{}/seq", mode.label()), size),
                &seq_sealed,
                |b, s| {
                    b.iter(|| {
                        seq_pipe
                            .decrypt_and_decompress(
                                black_box(s),
                                black_box(&KEY),
                                black_box(&NONCE),
                            )
                            .unwrap()
                    });
                },
            );

            stream_open_group.bench_with_input(
                BenchmarkId::new(format!("{}/parallel_rayon", mode.label()), size),
                &par_sealed,
                |b, s| {
                    b.iter(|| {
                        par_pipe
                            .decrypt_and_decompress(
                                black_box(s),
                                black_box(&KEY),
                                black_box(&NONCE),
                            )
                            .unwrap()
                    });
                },
            );
        }
    }
    stream_open_group.finish();
}

criterion_group!(benches, bench_pipeline_metrics);
criterion_main!(benches);
