//! Benchmark suite for STREAM-chunked pipeline operations with Rayon CPU parallelism.
//! Run with: `cargo bench -p todo-zstd --bench pipeline_stream_benchmark`.
//!
//! Groups:
//! - `stream/seal/<cipher>`: Sequential vs Rayon-parallel STREAM chunked compression + encryption.
//! - `stream/open/<cipher>`: Sequential vs Rayon-parallel STREAM chunked decryption + decompression.

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use std::hint::black_box;
use todo_crypto::{CryptoMode, EnvironmentInfo};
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

fn stream_modes() -> impl Iterator<Item = CryptoMode> {
    CryptoMode::ALL
        .into_iter()
        .filter(|m| *m != CryptoMode::AesGcmSiv)
}

fn bench_pipeline_stream(c: &mut Criterion) {
    eprintln!("Environment: {:?}", EnvironmentInfo::detect());

    for mode in stream_modes() {
        // Seal benchmark for this cipher mode (sequential vs parallel)
        let mut seal_group = c.benchmark_group(format!("stream/seal/{}", mode.label()));
        for &size in &PAYLOAD_SIZES {
            let data = payload(size);
            seal_group.throughput(Throughput::Bytes(size as u64));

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

            seal_group.bench_with_input(BenchmarkId::new("sequential", size), &data, |b, d| {
                b.iter(|| {
                    seq_pipe
                        .compress_and_encrypt(black_box(d), black_box(&KEY), black_box(&NONCE))
                        .unwrap()
                });
            });
            seal_group.bench_with_input(BenchmarkId::new("parallel-rayon", size), &data, |b, d| {
                b.iter(|| {
                    par_pipe
                        .compress_and_encrypt(black_box(d), black_box(&KEY), black_box(&NONCE))
                        .unwrap()
                });
            });
        }
        seal_group.finish();

        // Open benchmark for this cipher mode (sequential vs parallel)
        let mut open_group = c.benchmark_group(format!("stream/open/{}", mode.label()));
        for &size in &PAYLOAD_SIZES {
            let data = payload(size);
            open_group.throughput(Throughput::Bytes(size as u64));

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

            let sealed = par_pipe.compress_and_encrypt(&data, &KEY, &NONCE).unwrap();
            let opened = par_pipe
                .decrypt_and_decompress(&sealed, &KEY, &NONCE)
                .unwrap();
            assert_eq!(opened, data);

            open_group.bench_with_input(BenchmarkId::new("sequential", size), &sealed, |b, s| {
                b.iter(|| {
                    seq_pipe
                        .decrypt_and_decompress(black_box(s), black_box(&KEY), black_box(&NONCE))
                        .unwrap()
                });
            });
            open_group.bench_with_input(
                BenchmarkId::new("parallel-rayon", size),
                &sealed,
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
        open_group.finish();
    }
}

criterion_group!(benches, bench_pipeline_stream);
criterion_main!(benches);
