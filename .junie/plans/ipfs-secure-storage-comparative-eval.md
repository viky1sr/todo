---
sessionId: session-261020-081720-dh8y
---

# Requirements

### Overview & Goals
The objective is to optimize the performance and utility of secure distributed storage on IPFS by providing a rigorous comparative evaluation framework and high-throughput pipeline combining compression algorithms (e.g., Zstandard single-frame and independent-frame modes, Deflate/Gzip baselines) with authenticated encryption schemes (parallel AES-GCM-SIV, XChaCha20-Poly1305, Ascon-AEAD128, AEGIS-256, and Cascade constructions).

From a utilitarian system perspective, every computational cycle and network byte directly impacts total system throughput, storage resource utilization, latency, and cryptographic security margins. This system delivers maximal utility by identifying optimal Pareto-efficient operating points (balancing compression ratio, encryption throughput, memory footprint, and tamper resistance) for distributed content-addressed storage.

### Scope
- **In Scope:**
  - Correction of package metadata in `Cargo.toml`.
  - Formalizing and benchmarking the multi-algorithm comparative evaluation matrix across compression codecs and AEAD primitives.
  - Evaluating parallel POLYVAL segment reduction in AES-GCM-SIV against sequential execution and alternative modern AEAD primitives across varying dataset entropy and segment sizes.
  - Tight integration with IPFS DAG block chunking, manifest generation, replica audit, and decentralized storage retrieval.
  - Reproducible benchmark harness generating structured JSONL results, provenance metadata, and Pareto frontier analyses.
  - REST API and Web observability dashboards for running and visualizing comparative evaluations.
- **Out of Scope:**
  - Replacing AES-GCM-SIV as the primary thesis research subject (other ciphers remain comparative baselines).
  - Production deployment of unauthenticated encryption (XChaCha20 without MAC remains strictly a zero-overhead comparison baseline).
  - Modifying RFC 8452 or RFC 8878 wire semantics.

### User Stories
- **As a Distributed Storage Architect**, I want to evaluate empirical trade-offs between compression ratio and AEAD encryption latency so that I can configure the most cost-effective and secure pipeline for our IPFS storage cluster.
- **As a Security & Cryptographic Engineer**, I want mathematical assurance and differential test verification that parallelized POLYVAL produces byte-identical ciphertext and tags to standard RFC 8452 AES-GCM-SIV, ensuring zero degradation of confidentiality or integrity.
- **As a Thesis Researcher**, I want automated, reproducible benchmark scripts capturing hardware counters, execution timings, and statistical distributions across varied dataset entropies and thread counts to publish verifiable empirical findings.

### Functional Requirements
- **FR1 (Algorithm Matrix):** Support selectable compression modes (Zstd single-frame, Zstd multi-frame, Gzip/Deflate) and selectable AEAD modes (`aes-gcm-siv`, `xchacha20-poly1305`, `ascon-aead128`, `aegis-256`, `cascade-xchacha20poly1305-aegis256`, `xchacha20`).
- **FR2 (Parallel Segmented AEAD & STREAM):** Execute parallel POLYVAL reduction for AES-GCM-SIV whole-message mode and parallel STREAM chunk sealing for non-AES modes.
- **FR3 (IPFS Object Storage):** Ingest raw payloads, compress, authenticate/encrypt, partition into IPFS DAG raw blocks with multihash CIDs, build root manifests, and support trustless gateway retrieval.
- **FR4 (Integrity & Security Invariants):** Enforce strict AEAD tag verification before releasing any decompressed plaintext; reject tampered blocks, truncated streams, or mismatched metadata.
- **FR5 (Evaluation & Analytics):** Provide automated benchmark runners (`thesis_bench`), JSONL export with cryptographic checksums, and statistical summarization.

### Non-Functional Requirements
- **Performance:** Minimize memory allocations during pipeline execution; achieve linear scaling in POLYVAL computation across Rayon thread pools for large payloads (>1 MiB).
- **Correctness & Interoperability:** 100% bit-identical ciphertext and tag match against RFC 8452 test vectors and upstream RustCrypto `aes-gcm-siv`.
- **Resource Safety:** Enforce bounded decompression buffers to prevent decompression bomb denial-of-service; zeroize sensitive key material in memory upon drop.

# Technical Design

### Current Implementation
The repository is organized as a high-performance Cargo workspace (Rust 2024, resolver 3):
- `crates/crypto` (`todo-crypto`): Implements sequential and segment-parallel POLYVAL in `GF(2^128)`, AES-GCM-SIV synthetic IV construction, and comparative wrappers for `xchacha20poly1305`, `ascon-aead`, `aegis`, and stream chunking.
- `crates/zstd` (`todo-zstd`): Implements RFC 8878 Zstandard compression in single-frame (stateful stream) and independent-frames modes, along with the `StreamCryptoPipeline` orchestrator.
- `crates/ipfs` (`todo-ipfs`): Handles CIDv1 generation, DAG-JSON manifest creation, chunked raw block storage, and backend adapters (in-memory mock and live Kubo RPC / Trustless Gateway).
- `crates/rest` (`todo-rest`) & `crates/web` (`todo-web`): Expose HTTP/REST endpoints and Askama-based UI for processing, downloading, and verifying pipelines.
- `src/bin/thesis_bench.rs` & `scripts/`: Benchmark runners generating structured JSONL metrics.

### Key Decisions
1. **Separation of Concerns between Compression and Cryptography:** Compression frames and AEAD authentication boundaries are decoupled. Zstandard produces a unified compressed stream, which is then authenticated as a single AES-GCM-SIV message (or partitioned into authenticated STREAM chunks for comparative non-AES ciphers).
2. **Deterministic Parallel POLYVAL Reduction:** Multi-core POLYVAL computes local segment polynomial hashes in Rayon worker threads, then reduces them using precomputed field powers $H^k$ in strict sequential order. This guarantees exact bit-for-bit equivalence with RFC 8452 while delivering multi-threaded speedups on large data.
3. **Decoupled Backend Architecture:** The IPFS layer operates strictly on ciphertext blocks, ensuring zero plaintext exposure to untrusted distributed storage nodes. Verification occurs at retrieval prior to decompression.
4. **Reproducible Multi-Metric Evaluation:** Benchmark metrics capture stage-specific timings (`compression_ns`, `polyval_ns`, `ctr_ns`, `storage_put_ns`, `verify_ns`) alongside system metrics (peak RSS, throughput MB/s, compression ratio, speedup efficiency) to prevent conflating crypto speedup with end-to-end I/O.

### Architecture Diagram
```mermaid
graph TD
    A[Raw Input Data] --> B[Compression Layer: Zstd / Deflate]
    B -->|Compressed Stream| C[AEAD Pipeline: AES-GCM-SIV / ChaCha / Ascon / AEGIS]
    C -->|Segment Parallel POLYVAL| D[Synthetic Tag Generation]
    C -->|AES-CTR Streaming| E[Ciphertext + Tag]
    D --> E
    E --> F[IPFS DAG Block Chunker]
    F -->|Raw Blocks + CIDs| G[IPFS Object Manifest]
    G --> H[Storage: Kubo RPC / Memory / Gateway]
    
    H -->|Fetch Blocks| I[Integrity Re-hash & Multihash Check]
    I --> J[AEAD Tag Verification]
    J -->|Verified Ciphertext| K[Decompression Engine]
    K --> L[Restored Plaintext]
```

### Proposed Changes
- **Metadata Update (`Cargo.toml`):** Update `description` to correct typographical errors and accurately describe the comparative evaluation system.
- **Comparative Pipeline Enhancement (`crates/zstd/src/pipeline.rs`, `crates/crypto/src/crypto_mode.rs`):** Enhance pipeline telemetry and configuration presets to facilitate automated comparative sweeps across all supported cipher and compression combinations.
- **Storage & DAG Chunking Optimization (`crates/ipfs/src/`):** Streamline block assembly and manifest generation to eliminate unnecessary buffer cloning during high-volume object publication and retrieval.
- **Benchmark Suite Extension (`src/bin/thesis_bench.rs`, `scripts/summarize_bench.py`):** Add automated comparative matrix benchmarks evaluating all combinations of datasets (repetitive, text, binary, pseudorandom), compression levels, and AEAD algorithms under controlled thread allocations.
- **API & Observability Integration (`crates/rest/src/`, `crates/web/src/`):** Expose benchmark results and comparative metric visualizations in the web console.

### Data Models / Contracts
```rust
/// Configuration for comparative evaluation runs
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComparativeEvalConfig {
    pub dataset_kind: DatasetKind,
    pub payload_size: usize,
    pub compression_mode: CompressionMode,
    pub compression_level: i32,
    pub crypto_mode: CryptoMode,
    pub polyval_segment_size: usize,
    pub thread_count: usize,
    pub ipfs_backend: BackendKind,
}

/// Comprehensive benchmark record for comparative analysis
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComparativeMetricRecord {
    pub case_id: String,
    pub compression_mode: String,
    pub crypto_mode: String,
    pub original_bytes: usize,
    pub compressed_bytes: usize,
    pub compression_ratio: f64,
    pub compression_ns: u64,
    pub polyval_ns: u64,
    pub encrypt_ns: u64,
    pub ipfs_put_ns: u64,
    pub ipfs_get_ns: u64,
    pub verify_ns: u64,
    pub decompress_ns: u64,
    pub total_e2e_ns: u64,
    pub throughput_mb_s: f64,
    pub peak_rss_bytes: usize,
    pub is_verified: bool,
    pub ciphertext_sha256: String,
}
```

### File Structure
- `Cargo.toml`: Package description and workspace dependency configurations.
- `crates/crypto/src/`:
  - `crypto_mode.rs`: AEAD comparative primitives and STREAM chunking.
  - `polyval_par.rs`, `polyval_seq.rs`, `gf128.rs`: Field arithmetic and parallel reduction.
  - `adaptive.rs`, `tag_equivalence.rs`: Differential testing and segmentation policy.
- `crates/zstd/src/`:
  - `pipeline.rs`: Unified compress-then-encrypt pipeline.
  - `compressor.rs`, `segment.rs`: Zstandard frame generation.
- `crates/ipfs/src/`:
  - `block.rs`, `cid.rs`, `manifest.rs`, `object.rs`: DAG chunking, CIDs, and manifest store.
  - `kubo.rs`, `memory.rs`, `gateway.rs`, `replica.rs`: IPFS backends and replication repair.
- `crates/rest/src/`: REST endpoints and streaming upload/download handlers.
- `crates/web/src/`: Web dashboard and Askama visual analytics templates.
- `src/bin/thesis_bench.rs`: Thesis comparative evaluation benchmark binary.
- `scripts/summarize_bench.py`: Statistical summary and Pareto analysis generator.

### Risks & Mitigations
- **Risk:** Compression side-channels (CRIME/BREACH) leaking plaintext length via compressed ciphertext sizes.
  - *Mitigation:* Document explicitly in protocol specifications; require authenticated AAD metadata and advise against compressing mixed-trust payloads with secret data.
- **Risk:** Premature plaintext release before tag verification during streaming downloads.
  - *Mitigation:* Buffer entire AEAD messages or STREAM chunks and mandate constant-time tag verification prior to invoking decompression.
- **Risk:** Parallelization overhead exceeding benefits on small or highly compressible payloads (<64 KiB).
  - *Mitigation:* Utilize `SegmentationPolicy::Adaptive` with automatic sequential fallback when compressed bytes are below the multi-core threshold.

# Testing

### Validation Approach
Verification follows a strict multi-layer strategy combining formal algebraic checks, differential testing against upstream reference implementations, property-based boundary testing, and end-to-end integration tests.

### Key Scenarios
1. **RFC 8452 Differential Equivalence:**
   - Execute test vectors across varying payload lengths (0 B, 1 B, 15 B, 16 B, 17 B, 64 KiB, 1 MiB, 4 MiB).
   - Verify that segment-parallel POLYVAL yields identical synthetic tags and ciphertext to serial upstream `aes-gcm-siv`.
2. **Compression + AEAD Cross-Matrix Matrix Verification:**
   - Execute roundtrip compress -> encrypt -> store IPFS -> retrieve IPFS -> verify tag -> decompress across all combinations:
     - `CompressionMode::{SingleFrame, IndependentFrames}` x `CryptoMode::{AesGcmSiv, XChaCha20Poly1305, AsconAead128, Aegis256, Cascade}`.
   - Assert restored plaintext is byte-identical to source.
3. **Tamper & Integrity Protection:**
   - Mutate single ciphertext bits, alter AAD metadata, truncate STREAM chunks, swap chunk ordering, or modify IPFS block multihashes.
   - Verify that tag verification fails immediately with zero plaintext leaked.
4. **Comparative Performance & Pareto Frontier:**
   - Run `thesis_bench` with `--profile quick` and full sweeps across thread counts (1, 2, 4, 8, 12).
   - Ensure benchmark outputs valid JSONL logs, passes all correctness gates, and generates Pareto trade-off summaries.

### Edge Cases
- Payloads resulting in exactly 1 POLYVAL segment (verifying proper tagging as `parallel_not_exercised` without false speedup claims).
- Unaligned payload boundaries straddling 16-byte block boundaries.
- Decompression bomb attempts exceeding configured size limits.
- IPFS network timeouts and replica repair fallback.

### Test Changes
- Retain and run all existing unit and differential tests in `crates/crypto/tests/`, `crates/zstd/tests/`, `crates/ipfs/tests/`, and `crates/rest/tests/`.
- Validate workspace build with:
  - `cargo fmt --all -- --check`
  - `cargo check --workspace --all-targets`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace`

# Delivery Steps

### ✓ Step 1: Unify comparative compression and AEAD pipeline abstraction
Package manifest and pipeline abstraction layer are aligned for comparative evaluation across compression and cipher algorithms.

- Fix typo in `Cargo.toml` package description (`performance optimization of secure distributed storage through comparative evaluation of compression and authenticated encryption algorithms on IPFS`).
- Audit and refine the unified comparative pipeline interface in `crates/zstd/src/pipeline.rs` and `crates/crypto/src/crypto_mode.rs` to support systematic parameter sweeps (compression codec/level x cipher mode x chunk size).
- Ensure strict adherence to RFC 8452 and RFC 8878 invariants: constant-time tag verification, distinct format versions (v1 for AES-GCM-SIV, v2 for multi-mode, v3 for STREAM), and domain-separated key derivations.
- Add unit tests verifying end-to-end roundtrip equivalence and tamper rejection across all algorithm combinations.

### ✓ Step 2: Expand multi-dimensional comparative benchmark suite
The benchmark harness executes reproducible, multi-dimensional comparative evaluations measuring throughput, compression ratio, and CPU utilization across distributed storage profiles.

- Enhance `src/bin/thesis_bench.rs` and `crates/crypto/benches/` to include comprehensive sweeps across dataset entropy classes (repetitive, structured JSON, binary, pseudo-random), compression configurations (Zstd single-frame, Zstd independent-frames, Deflate/Gzip), and AEAD ciphers (AES-GCM-SIV, XChaCha20-Poly1305, Ascon-AEAD128, AEGIS-256, Cascade).
- Implement paired sample execution with randomized arm order, CPU affinity tracking, and warmup runs to eliminate cache and thermal confounders.
- Produce structured JSONL output with SHA-256 provenance hashes, timing breakdowns (`compression_ns`, `polyval_ns`, `encrypt_total_ns`, `storage_put_ns`, `storage_get_ns`, `verify_ns`), peak RSS, and tag verification flags.
- Update `scripts/summarize_bench.py` and evaluation parsers to compute speedup distributions, Pareto frontier (throughput vs compression ratio vs latency), and Amdahl efficiency bounds.

### ✓ Step 3: Optimize IPFS DAG block storage and retrieval pipeline
The IPFS content-addressed storage layer minimizes I/O latency and memory overhead for encrypted, compressed DAG blocks.

- Optimize block chunking and DAG manifest construction in `crates/ipfs/src/object.rs` and `crates/ipfs/src/manifest.rs` to align with pipeline segment boundaries (64 KiB, 256 KiB, 1 MiB).
- Implement zero-copy buffer handoff where possible between the encryption pipeline and IPFS block stores (`crates/ipfs/src/block.rs`, `crates/ipfs/src/memory.rs`, and `crates/ipfs/src/kubo.rs`).
- Strengthen CIDv1 multihash verification and trustless gateway retrieval pipelines with bounded stream buffering to prevent decompression bomb vulnerabilities and memory exhaustion.
- Implement comparative storage benchmarks measuring PUT/GET latency, block serialization overhead, and replica audit/repair performance across mock and live Kubo nodes.

### ✓ Step 4: Integrate comparative evaluation into REST API and Web dashboard
System operators and researchers can configure comparative evaluation parameters and inspect interactive Pareto trade-off visualizations.

- Extend REST API endpoints in `crates/rest/src/lib.rs`, `crates/rest/src/upload.rs`, and `crates/rest/src/download.rs` to accept comparative algorithm flags and return detailed timing breakdowns and verification metadata.
- Enhance Web UI pages in `crates/web/src/pages/` and askama templates with an interactive Comparative Evaluation dashboard displaying real-time metrics (throughput, compression ratio, storage footprint, authentication overhead).
- Add integration tests in `crates/rest/tests/` and `crates/web/tests/` validating end-to-end upload, DAG publication, retrieval, verification, and benchmark execution.