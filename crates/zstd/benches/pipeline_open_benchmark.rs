//! Benchmark suite for Verify + Decrypt + Decompress pipeline operations.
//! Run with: `cargo bench -p todo-zstd --bench pipeline_open_benchmark`.
//!
//! Groups:
//! - `open/single_frame/aes_gcm_siv`: AES-GCM-SIV sequential vs segment-parallel (64 KiB) POLYVAL.
//! - `open/single_frame/ciphers`: Alternative AEAD and stream ciphers under SingleFrame Zstd.
//! - `open/independent_frames/aes_gcm_siv`: AES-GCM-SIV sequential vs segment-parallel under IndependentFrames Zstd.
//! - `open/independent_frames/ciphers`: Alternative AEAD and stream ciphers under IndependentFrames Zstd.

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use std::hint::black_box;
use todo_crypto::{CryptoMode, DEFAULT_POLYVAL_SEGMENT_SIZE, EnvironmentInfo};
use todo_zstd::{
    CompressionMode, DEFAULT_COMPRESSION_LEVEL, DEFAULT_SEGMENT_SIZE, SegmentationStrategy,
    StreamCryptoPipeline,
};

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;
const KEY: [u8; 32] = [0x3au8; 32];
const NONCE: [u8; 12] = [0x91u8; 12];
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

fn bench_pipeline_open(c: &mut Criterion) {
    eprintln!("Environment: {:?}", EnvironmentInfo::detect());

    // 1. SingleFrame - AES-GCM-SIV (Sequential vs Parallel-64k)
    let mut group_sf_aes = c.benchmark_group("open/single_frame/aes_gcm_siv");
    for &size in &PAYLOAD_SIZES {
        let data = payload(size);
        group_sf_aes.throughput(Throughput::Bytes(size as u64));

        let seq_pipe = StreamCryptoPipeline::single_frame(DEFAULT_COMPRESSION_LEVEL)
            .with_crypto_mode(CryptoMode::AesGcmSiv)
            .with_segmentation(SegmentationStrategy::Sequential)
            .expect("valid pipeline");
        let par_pipe = StreamCryptoPipeline::single_frame(DEFAULT_COMPRESSION_LEVEL)
            .with_crypto_mode(CryptoMode::AesGcmSiv)
            .with_segmentation(SegmentationStrategy::Fixed(DEFAULT_POLYVAL_SEGMENT_SIZE))
            .expect("valid pipeline");

        let sealed_seq = seq_pipe.compress_and_encrypt(&data, &KEY, &NONCE).unwrap();
        let sealed_par = par_pipe.compress_and_encrypt(&data, &KEY, &NONCE).unwrap();

        // Pre-flight assertion
        let o1 = seq_pipe
            .decrypt_and_decompress(&sealed_seq, &KEY, &NONCE)
            .unwrap();
        let o2 = par_pipe
            .decrypt_and_decompress(&sealed_par, &KEY, &NONCE)
            .unwrap();
        assert_eq!(o1, data);
        assert_eq!(o2, data);

        group_sf_aes.bench_with_input(BenchmarkId::new("sequential", size), &sealed_seq, |b, s| {
            b.iter(|| {
                seq_pipe
                    .decrypt_and_decompress(black_box(s), black_box(&KEY), black_box(&NONCE))
                    .unwrap()
            });
        });
        group_sf_aes.bench_with_input(
            BenchmarkId::new("parallel-64k", size),
            &sealed_par,
            |b, s| {
                b.iter(|| {
                    par_pipe
                        .decrypt_and_decompress(black_box(s), black_box(&KEY), black_box(&NONCE))
                        .unwrap()
                });
            },
        );
    }
    group_sf_aes.finish();

    // 2. SingleFrame - Alternative Ciphers
    let mut group_sf_ciphers = c.benchmark_group("open/single_frame/ciphers");
    for &size in &PAYLOAD_SIZES {
        let data = payload(size);
        group_sf_ciphers.throughput(Throughput::Bytes(size as u64));

        for mode in other_modes() {
            let pipe = StreamCryptoPipeline::single_frame(DEFAULT_COMPRESSION_LEVEL)
                .with_crypto_mode(mode);
            let sealed = pipe.compress_and_encrypt(&data, &KEY, &NONCE).unwrap();
            let opened = pipe.decrypt_and_decompress(&sealed, &KEY, &NONCE).unwrap();
            assert_eq!(opened, data, "{mode}: roundtrip mismatch");

            group_sf_ciphers.bench_with_input(
                BenchmarkId::new(mode.label(), size),
                &sealed,
                |b, s| {
                    b.iter(|| {
                        pipe.decrypt_and_decompress(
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
    group_sf_ciphers.finish();

    // 3. IndependentFrames - AES-GCM-SIV (Sequential vs Parallel-64k)
    let mut group_if_aes = c.benchmark_group("open/independent_frames/aes_gcm_siv");
    for &size in &PAYLOAD_SIZES {
        let data = payload(size);
        group_if_aes.throughput(Throughput::Bytes(size as u64));

        let seq_pipe = StreamCryptoPipeline::new(
            DEFAULT_SEGMENT_SIZE,
            DEFAULT_COMPRESSION_LEVEL,
            DEFAULT_POLYVAL_SEGMENT_SIZE,
        )
        .unwrap()
        .with_compression_mode(CompressionMode::IndependentFrames)
        .with_crypto_mode(CryptoMode::AesGcmSiv)
        .with_segmentation(SegmentationStrategy::Sequential)
        .unwrap();

        let par_pipe = StreamCryptoPipeline::new(
            DEFAULT_SEGMENT_SIZE,
            DEFAULT_COMPRESSION_LEVEL,
            DEFAULT_POLYVAL_SEGMENT_SIZE,
        )
        .unwrap()
        .with_compression_mode(CompressionMode::IndependentFrames)
        .with_crypto_mode(CryptoMode::AesGcmSiv)
        .with_segmentation(SegmentationStrategy::Fixed(DEFAULT_POLYVAL_SEGMENT_SIZE))
        .unwrap();

        let sealed_seq = seq_pipe.compress_and_encrypt(&data, &KEY, &NONCE).unwrap();
        let sealed_par = par_pipe.compress_and_encrypt(&data, &KEY, &NONCE).unwrap();

        let o1 = seq_pipe
            .decrypt_and_decompress(&sealed_seq, &KEY, &NONCE)
            .unwrap();
        let o2 = par_pipe
            .decrypt_and_decompress(&sealed_par, &KEY, &NONCE)
            .unwrap();
        assert_eq!(o1, data);
        assert_eq!(o2, data);

        group_if_aes.bench_with_input(BenchmarkId::new("sequential", size), &sealed_seq, |b, s| {
            b.iter(|| {
                seq_pipe
                    .decrypt_and_decompress(black_box(s), black_box(&KEY), black_box(&NONCE))
                    .unwrap()
            });
        });
        group_if_aes.bench_with_input(
            BenchmarkId::new("parallel-64k", size),
            &sealed_par,
            |b, s| {
                b.iter(|| {
                    par_pipe
                        .decrypt_and_decompress(black_box(s), black_box(&KEY), black_box(&NONCE))
                        .unwrap()
                });
            },
        );
    }
    group_if_aes.finish();

    // 4. IndependentFrames - Alternative Ciphers
    let mut group_if_ciphers = c.benchmark_group("open/independent_frames/ciphers");
    for &size in &PAYLOAD_SIZES {
        let data = payload(size);
        group_if_ciphers.throughput(Throughput::Bytes(size as u64));

        for mode in other_modes() {
            let pipe = StreamCryptoPipeline::new(
                DEFAULT_SEGMENT_SIZE,
                DEFAULT_COMPRESSION_LEVEL,
                DEFAULT_POLYVAL_SEGMENT_SIZE,
            )
            .unwrap()
            .with_compression_mode(CompressionMode::IndependentFrames)
            .with_crypto_mode(mode);

            let sealed = pipe.compress_and_encrypt(&data, &KEY, &NONCE).unwrap();
            let opened = pipe.decrypt_and_decompress(&sealed, &KEY, &NONCE).unwrap();
            assert_eq!(opened, data, "{mode}: roundtrip mismatch");

            group_if_ciphers.bench_with_input(
                BenchmarkId::new(mode.label(), size),
                &sealed,
                |b, s| {
                    b.iter(|| {
                        pipe.decrypt_and_decompress(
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
    group_if_ciphers.finish();
}

criterion_group!(benches, bench_pipeline_open);
criterion_main!(benches);
