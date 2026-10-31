---
sessionId: session-261020-102454-1g16
---

# Requirements

### Overview & Goals
Consolidate and unify the pipeline breakdown metrics (`metrics/seal_breakdown`, `metrics/open_breakdown`, `metrics/stream_seal_breakdown`, `metrics/stream_open_breakdown`) in `pipeline_metrics_benchmark` across all cryptographic modes (`CryptoMode::ALL`) and both Whole-Message and STREAM chunked operations, allowing direct cross-cipher comparison against standalone Zstandard compression and decompression baselines.

### Scope
- **In Scope:**
  - Update `crates/zstd/benches/pipeline_metrics_benchmark.rs` to group all crypto modes together under consolidated breakdown benchmark groups:
    - `metrics/seal_breakdown`: Direct comparison between standalone `zstd_compress_only`, AES-GCM-SIV (sequential & parallel-64k), and all alternative AEAD/stream ciphers (`XChaCha20`, `XChaCha20Poly1305`, `AsconAead128`, `Aegis256`, `CascadeXChaCha20Poly1305Aegis256`).
    - `metrics/open_breakdown`: Direct comparison between standalone `zstd_decompress_only`, AES-GCM-SIV (sequential & parallel-64k), and all alternative AEAD/stream ciphers for verification + decryption + decompression.
    - `metrics/stream_seal_breakdown`: Stage breakdown for STREAM chunked compression and encryption across all streaming ciphers (sequential vs. Rayon parallel).
    - `metrics/stream_open_breakdown`: Stage breakdown for STREAM chunked decryption and decompression across all streaming ciphers (sequential vs. Rayon parallel).
  - Update `report_size_and_ratio_metrics()` to report complete size, overhead, tag size, compression ratio, and space savings across both whole-message and stream-chunked modes for all 6 ciphers.
  - Ensure pre-flight bit-exact assertions and roundtrip verifications run before timing loops.
- **Out of Scope:**
  - Modifying internal cryptographic algorithms in `todo-crypto` or modifying the core pipeline execution in `todo-zstd`.

### User Stories
- **As a research engineer**, I want unified breakdown benchmark groups for compression/seal and decompression/open across all ciphers so that I can directly compare the exact computational overhead and time contribution of each cryptographic cipher against pure Zstandard.
- **As an evaluator**, I want unified comparison of whole-message seal vs. STREAM chunked seal and whole-message open vs. STREAM chunked open across all crypto modes in analytical metric charts.

### Functional Requirements
- **Unified Seal Breakdown Group (`metrics/seal_breakdown`):**
  - Benchmarks standalone Zstd compression (`0_zstd_compress_only`) as the baseline.
  - Benchmarks each cipher mode (`aes_gcm_siv/seq`, `aes_gcm_siv/parallel_64k`, `xchacha20`, `xchacha20-poly1305`, `ascon-aead128`, `aegis-256`, `cascade-xchacha20poly1305-aegis256`) under the same group and payload sizes (64 KiB, 1 MiB, 16 MiB).
- **Unified Open Breakdown Group (`metrics/open_breakdown`):**
  - Benchmarks standalone Zstd decompression (`0_zstd_decompress_only`) as the baseline.
  - Benchmarks each cipher mode under the same group and payload sizes.
- **Unified STREAM Breakdown Groups (`metrics/stream_seal_breakdown` & `metrics/stream_open_breakdown`):**
  - Benchmarks STREAM chunked compression + encryption and decryption + decompression across all ciphers for sequential and Rayon CPU multi-threading.
- **Analytical Metrics Reporting:**
  - Comprehensive printed summary tables detailing payload size, cipher mode, compressed size, ciphertext size, tag overhead, compression ratio (%), and space saved (%).

# Technical Design

### Current Implementation
- `crates/zstd/benches/pipeline_metrics_benchmark.rs` previously split groups per-cipher (`metrics/seal_breakdown/<cipher>` and `metrics/open_breakdown/<cipher>`), which produced isolated per-cipher charts rather than a single unified comparative chart showing all ciphers side-by-side with standalone Zstd.
- `StreamCryptoPipeline` provides `compress_and_encrypt_with_metrics` and `decrypt_and_decompress_with_metrics` returning detailed stage durations (`compression_time_us`, `encryption_time_us`, `decryption_time_us`, `decompression_time_us`).

### Key Decisions
- **Consolidated Comparative Grouping:**
  - *Decision:* Unify `metrics/seal_breakdown` and `metrics/open_breakdown` so that for each payload size, Criterion compares `0_zstd_compress_only` (or `0_zstd_decompress_only`) against all 6 ciphers in a single comparative graph.
  - *Rationale:* Directly satisfies the requirement to compare compress vs seal and decompress vs open across all cryptographic modes in one unified benchmark view.
- **Dedicated STREAM Breakdown Groups:**
  - *Decision:* Add `metrics/stream_seal_breakdown` and `metrics/stream_open_breakdown` to evaluate STREAM chunking overhead (sequential vs. Rayon parallel) alongside whole-message seal/open.
  - *Rationale:* Parallels the seal vs stream_seal and open vs stream_open structure requested by the user.

### Architecture Diagram
```mermaid
graph TD
    subgraph Benchmark Groups in pipeline_metrics_benchmark
        G1[metrics/seal_breakdown<br/>Zstd Compress vs All 6 Ciphers Seal]
        G2[metrics/open_breakdown<br/>Zstd Decompress vs All 6 Ciphers Open]
        G3[metrics/stream_seal_breakdown<br/>STREAM Chunked Compress + Seal]
        G4[metrics/stream_open_breakdown<br/>STREAM Chunked Open + Decompress]
    end

    subgraph Evaluated Modes
        ZSTD[Standalone Zstd Baseline]
        AES[AES-GCM-SIV Seq & Par-64k]
        STREAM_CIPHERS[XChaCha20 / Poly1305 / Ascon / Aegis / Cascade]
    end

    G1 --> ZSTD
    G1 --> AES
    G1 --> STREAM_CIPHERS

    G2 --> ZSTD
    G2 --> AES
    G2 --> STREAM_CIPHERS

    G3 --> STREAM_CIPHERS
    G4 --> STREAM_CIPHERS
```

### File Structure
- `crates/zstd/benches/pipeline_metrics_benchmark.rs` — Updated to consolidate metrics breakdown benchmark groups across all crypto modes for seal, open, stream seal, and stream open.

### Risks
- Benchmark execution time across 16 MiB payloads for all combinations in combined groups could take longer during full timing runs.
  - *Mitigation:* Pre-flight verification assertions guarantee correctness instantly, and Criterion sample sizes/warmup are kept calibrated for statistical efficiency.

# Testing

### Validation Approach
- Execute `cargo bench -p todo-zstd --bench pipeline_metrics_benchmark -- --test` to confirm that all combined breakdown benchmark arms and pre-flight roundtrip assertions execute successfully without failure.
- Run workspace validation (`cargo check --workspace --all-targets`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test -p todo-zstd`) to verify zero warnings or regressions.

### Key Scenarios
- **Combined Seal Breakdown:** Verify `metrics/seal_breakdown` correctly runs `0_zstd_compress_only` alongside all 6 crypto modes across 64 KiB, 1 MiB, and 16 MiB.
- **Combined Open Breakdown:** Verify `metrics/open_breakdown` correctly runs `0_zstd_decompress_only` alongside all 6 crypto modes across 64 KiB, 1 MiB, and 16 MiB.
- **STREAM Breakdown Groups:** Verify `metrics/stream_seal_breakdown` and `metrics/stream_open_breakdown` execute for all streaming ciphers in sequential and Rayon parallel configurations.
- **Metrics Table:** Verify `report_size_and_ratio_metrics()` accurately outputs size, overhead, and ratio tables for all modes.

### Test Changes
- Benchmark verification command: `cargo bench -p todo-zstd --bench pipeline_metrics_benchmark -- --test`.