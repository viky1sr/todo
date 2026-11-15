//! Per-trial comparison of every selectable crypto mode on fixed synthetic datasets.
//! `--quick` is an exploratory smoke run; the default matrix uses 30 trials.

use parallel_aes_gcm_siv::datasets::{DatasetKind, generate};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::hint::black_box;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::time::Instant;
use todo_crypto::{
    CryptoMode, FallbackReason, SegmentPlan, aes_gcm_siv_encrypt_upstream, crypto_mode,
};
use todo_zstd::StreamCryptoPipeline;

type Error = Box<dyn std::error::Error + Send + Sync>;
const KEY: [u8; 32] = [0x3a; 32]; // Public synthetic benchmark material only.
const AAD: &[u8] = b"todo/crypto-modes-bench/v1";
const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;
const STREAM_CHUNK: usize = 64 * KIB;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hash(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn nonce(counter: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[..4].copy_from_slice(b"BEN1");
    out[4..].copy_from_slice(&counter.to_le_bytes());
    out
}

fn measured_crypto(
    data: &[u8],
    mode: CryptoMode,
    n: &[u8; 12],
    trial: usize,
    case: &str,
) -> Result<serde_json::Value, Error> {
    let plan = if mode == CryptoMode::AesGcmSiv {
        SegmentPlan::fixed(data.len(), STREAM_CHUNK)
    } else {
        SegmentPlan::Sequential {
            reason: FallbackReason::NotApplicable,
        }
    };
    let t = Instant::now();
    let sealed = crypto_mode::seal(mode, &KEY, n, AAD, black_box(data), &plan)?;
    let seal_ns = t.elapsed().as_nanos();
    let t = Instant::now();
    let opened = crypto_mode::open(mode, &KEY, n, AAD, &sealed.ciphertext, &sealed.tag, &plan)?;
    let open_ns = t.elapsed().as_nanos();
    if opened != data {
        return Err("crypto-only roundtrip mismatch".into());
    }
    if mode == CryptoMode::AesGcmSiv {
        let reference = aes_gcm_siv_encrypt_upstream(&KEY, n, AAD, data)?;
        if sealed.ciphertext != reference.ciphertext || sealed.tag != reference.tag {
            return Err("AES-GCM-SIV differs from upstream oracle".into());
        }
    }
    Ok(json!({
        "case_id": case, "bench_kind": "crypto-only", "crypto_mode": mode,
        "trial": trial, "compressed_bytes": data.len(),
        "ciphertext_bytes": sealed.ciphertext.len(), "tag_bytes": sealed.tag.len(),
        "ciphertext_sha256": hash(&sealed.ciphertext),
        "seal_ns": seal_ns, "open_ns": open_ns,
        "authenticated": mode.is_authenticated(), "roundtrip_verified": true,
        "upstream_oracle_verified": mode == CryptoMode::AesGcmSiv,
    }))
}

fn measured_pipeline(
    data: &[u8],
    mode: CryptoMode,
    n: &[u8; 12],
    trial: usize,
    case: &str,
    stream: bool,
) -> Result<serde_json::Value, Error> {
    let mut pipe = StreamCryptoPipeline::single_frame(3).with_crypto_mode(mode);
    if stream {
        pipe = pipe.with_stream_chunking(Some(STREAM_CHUNK))?;
    }
    let t = Instant::now();
    let sealed = pipe.compress_and_encrypt(black_box(data), &KEY, n)?;
    let seal_ns = t.elapsed().as_nanos();
    let t = Instant::now();
    let opened = pipe.decrypt_and_decompress(&sealed, &KEY, n)?;
    let open_ns = t.elapsed().as_nanos();
    if opened != data {
        return Err("pipeline roundtrip mismatch".into());
    }
    let compressed_bytes: u64 = sealed.segments.iter().map(|s| s.compressed_size).sum();
    let chunks = sealed.aead_chunks()?;
    Ok(json!({
        "case_id": case,
        "bench_kind": if stream { "stream-end-to-end" } else { "end-to-end" },
        "crypto_mode": mode, "trial": trial,
        "original_bytes": data.len(), "compressed_bytes": compressed_bytes,
        "ciphertext_bytes": sealed.ciphertext.len(), "tag_bytes": sealed.tag.len(),
        "ciphertext_sha256": hash(&sealed.ciphertext),
        "seal_ns": seal_ns, "open_ns": open_ns,
        "zstd_mode": "single-frame", "zstd_level": 3,
        "aead_chunks": chunks, "stream_chunk_size": sealed.stream_chunk_size,
        "stream_parallel_exercised": stream && chunks > 1,
        "authenticated": mode.is_authenticated(), "roundtrip_verified": true,
    }))
}

fn main() -> Result<(), Error> {
    let mut quick = false;
    let mut out = PathBuf::from("/tmp/crypto_modes_bench.jsonl");
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--quick" => quick = true,
            "--out" => out = PathBuf::from(args.next().ok_or("--out requires a path")?),
            _ => return Err(format!("unknown argument: {arg}").into()),
        }
    }
    let sizes: &[usize] = if quick {
        &[64 * KIB, MIB]
    } else {
        &[256 * KIB, MIB, 4 * MIB, 16 * MIB]
    };
    let datasets: &[DatasetKind] = if quick {
        &[DatasetKind::Random, DatasetKind::Repetitive]
    } else {
        &DatasetKind::ALL
    };
    let trials: usize = if quick { 3 } else { 30 };
    let warmups: usize = if quick { 1 } else { 2 };
    let mut writer = BufWriter::new(File::create(&out)?);
    let mut counter = 0u64;
    let mut rows = 0usize;
    for &dataset in datasets {
        for &size in sizes {
            let data = generate(dataset, size, 0x5eed);
            let compressed = zstd::bulk::compress(&data, 3)?;
            let dataset_sha256 = hash(&data);
            for mode in CryptoMode::ALL {
                for trial in 0..(warmups + trials) {
                    let recorded = trial >= warmups;
                    let trial_id = trial.saturating_sub(warmups) + 1;
                    for kind in ["crypto-only", "end-to-end", "stream-end-to-end"] {
                        if kind == "stream-end-to-end" && mode == CryptoMode::AesGcmSiv {
                            continue;
                        }
                        counter += 1;
                        let n = nonce(counter);
                        let case = format!("{}-{}-{}", dataset.name(), size, mode.label());
                        let mut row = if kind == "crypto-only" {
                            measured_crypto(&compressed, mode, &n, trial_id, &case)?
                        } else {
                            measured_pipeline(
                                &data,
                                mode,
                                &n,
                                trial_id,
                                &case,
                                kind == "stream-end-to-end",
                            )?
                        };
                        if recorded {
                            row["dataset"] = json!(dataset.name());
                            row["dataset_sha256"] = json!(dataset_sha256);
                            row["original_bytes"] = json!(size);
                            row["warmup_trials"] = json!(warmups);
                            row["quick_exploratory"] = json!(quick);
                            writeln!(writer, "{row}")?;
                            rows += 1;
                        }
                    }
                }
            }
        }
    }
    writer.flush()?;
    eprintln!("wrote {rows} measured rows to {}", out.display());
    Ok(())
}
