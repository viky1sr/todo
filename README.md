# Parallel AES-GCM-SIV, Zstd, dan pilihan mode kripto

Workspace Rust ini meneliti komposisi POLYVAL paralel untuk satu pesan AES-GCM-SIV dan membandingkan protokol kripto lain pada pipeline Zstd. Batas segmen POLYVAL, frame Zstd, dan pesan AEAD berbeda. Kesetaraan bit dengan RFC 8452/upstream hanya berlaku untuk AES-GCM-SIV whole-message; tag antarprotokol tidak dibandingkan.

## REST API dan penelusuran CID

Halaman `/explore` memuat protokol dari `GET /api/v1/crypto-modes` dan mengirim pilihan ke `POST /api/v1/ipfs/publish`. Semua mode tersedia: `aes-gcm-siv`, `xchacha20`, `xchacha20-poly1305`, `ascon-aead128`, `aegis-256`, dan `cascade-xchacha20poly1305-aegis256`. Format satu pesan atau STREAM chunk 64 KiB dapat dipilih untuk mode non-AES. **XChaCha20 murni tidak terautentikasi**; UI tidak menyebut hasilnya sebagai tag valid.

Form **Cari CID & telusuri ciphertext** memanggil `POST /api/v1/ipfs/inspect` dengan `{"root_cid":"..."}`. REST mengambil ulang objek dari backend dan memeriksa CID blok, lalu mengembalikan backend, mode, versi format, ukuran ciphertext, SHA-256 ciphertext, cuplikan hex 64 byte pertama, dan tag hex. `authentication_verified: false` berarti inspeksi belum membuktikan tag AEAD. Form **Ambil & dekripsi** memakai `POST /api/v1/ipfs/fetch` dengan CID, kunci, nonce, dan mode yang diharapkan; pada mode AEAD, plaintext baru dirilis setelah verifikasi tag dan dekompresi.

Backend `mock` menyimpan blok nyata di memori proses, **bukan di jaringan IPFS**. Backend Kubo/gateway memerlukan konfigurasi dan pengujian live terpisah. API riset menerima kunci dari klien; gunakan hanya untuk data uji. Vault berkas besar tetap memakai AES-GCM-SIV server-side sebagai alur tersendiri.

## Benchmark

Target yang sudah ada: `cargo bench -p todo-crypto --bench polyval_benchmark`, `cargo bench -p todo-crypto --bench crypto_modes_benchmark`, serta `cargo bench -p todo-zstd --bench pipeline_seal_benchmark`, `pipeline_open_benchmark`, `pipeline_stream_benchmark`, dan `pipeline_metrics_benchmark`. `src/bin/thesis_bench.rs` mengukur skenario tesis AES-GCM-SIV/POLYVAL.

Tambahan [`crypto_modes_bench.rs`](src/bin/crypto_modes_bench.rs) mengisi celah trial mentah lintas **semua** mode dan kelas entropi. Skenarionya `crypto-only` (byte Zstd dibekukan), `end-to-end` (Zstd satu frame + enkripsi + dekripsi + dekompresi), dan `stream-end-to-end` (chunk 64 KiB untuk non-AES). Tiap trial memakai nonce baru, mencatat waktu seal/open, ukuran, hash ciphertext, jumlah chunk, hash dataset, dan roundtrip. AES-GCM-SIV crypto-only dibandingkan byte demi byte dengan upstream sebelum baris hasil disimpan. XChaCha20 diberi `authenticated: false`.

```bash
cargo run --release --bin crypto_modes_bench -- --quick --out results/crypto_modes_quick.jsonl
cargo run --release --bin crypto_modes_bench -- --out results/crypto_modes_full.jsonl
```

`--quick`: 64 KiB dan 1 MiB, dataset `random`/`repetitive`, 1 warmup + 3 trial per kasus; **eksploratif**. Default penuh: 256 KiB, 1/4/16 MiB, kelima dataset (`random`, `text`, `json`, `mixed`, `repetitive`), 2 warmup + 30 trial. Default penuh belum dijalankan. JSONL lintas mode memiliki skema sendiri; `scripts/summarize_bench.py` mengharapkan pasangan sequential/parallel AES/POLYVAL dan tidak berlaku di sini. Ekspor dashboard sekarang hanya memakai ringkasan REST; tombol CSV angka tetap dan JSONL trial sintetis sudah dihapus.

## Hasil terukur dalam sesi ini

Perintah: `cargo run --release --bin crypto_modes_bench --offline -- --quick --out /tmp/crypto_modes_quick.jsonl`. Artefak disalin tanpa perubahan ke [`results/crypto_modes_quick.jsonl`](results/crypto_modes_quick.jsonl), SHA-256 `0077598dcf216cdedfeabc948c06defd79fda9377d47efb31cdf967e20b11ebb`. Commit dasar `6afd544`, `rustc 1.99.1`, 12 CPU logis, Zstd level 3, seed `0x5eed`, kunci publik sintetis dan AAD tetap. Ada 204 baris terukur: 68 kombinasi kasus × 3 trial. Semua roundtrip lulus; 12 baris AES crypto-only lulus pembandingan upstream. Pada 1 MiB acak, STREAM menghasilkan 17 chunk. Input sangat kompresibel menghasilkan satu chunk, sehingga jalur paralel tidak terlatih.

Median **seal** untuk input 1 MiB acak, dalam ms (n=3; angka eksploratif, bukan klaim speedup tesis):

| Mode | Crypto-only | End-to-end | STREAM end-to-end |
|---|---:|---:|---:|
| AES-GCM-SIV | 0.426 | 1.061 | tidak berlaku |
| AEGIS-256 | 0.140 | 0.325 | 0.277 |
| Ascon-AEAD128 | 2.788 | 2.204 | 0.922 |
| XChaCha20-Poly1305 | 1.439 | 1.652 | 0.821 |
| Cascade XChaCha20-Poly1305 + AEGIS-256 | 0.855 | 0.998 | 0.605 |
| XChaCha20 (tanpa autentikasi) | 0.424 | 0.622 | 0.486 |

Profil proses: `/usr/bin/time -v target/release/crypto_modes_bench --quick --out /tmp/crypto_modes_profile.jsonl` melaporkan wall 0,18 s, user 0,22 s, system 0,04 s, dan puncak RSS 10.092 KiB. Ini profil keseluruhan matriks cepat, bukan tiap fungsi. `perf stat -e task-clock,cycles,instructions ...` **gagal**, juga di luar sandbox, karena `perf_event_paranoid=4`; tidak ada angka siklus/instruksi.

Coverage: `cargo llvm-cov --package todo-crypto --tests --json --output-path /tmp/todo_crypto_coverage_all_tests.json --offline` **PASS**; 91,02% baris (1.967/2.161), 87,10% fungsi (162/186), dan 91,00% region. Cakupan ini hanya crate `todo-crypto` dengan unit dan integration test, bukan seluruh workspace atau IPFS live.

## Validasi dan batasan

- `bash scripts/check_workspace.sh --root . --mode preflight`: **PASS**.
- `cargo test -p todo-rest --test server_e2e_test --offline` di luar sandbox: **PASS**. Uji HTTP mempublikasikan, mencari CID, dan memulihkan data pada backend mock untuk semua mode; bukti AES dibandingkan dengan pipeline terpisah.
- `cargo check -p todo-web --bin todo-web --offline`, `cargo check --bin crypto_modes_bench --offline`, `node --check crates/web/static/app.js`, `git diff --check`: **PASS**.
- `bash scripts/check_workspace.sh --root . --mode check`: **FAIL** pada `cargo fmt --all -- --check` karena format benchmark Zstd lain yang tidak disentuh dalam pekerjaan ini. Langkah skrip berikutnya tidak berjalan. File Rust yang diubah diperiksa dengan `rustfmt --edition 2024 --check` secara terpisah.
- `cargo test --workspace --release` dan default benchmark 30 trial: **NOT RUN**. Sampel cepat belum cukup untuk menyimpulkan keunggulan algoritma atau speedup end-to-end.

## Runner semua tes dan benchmark

`python3 scripts/run_all_benchmarks.py --quick` menjalankan preflight, pemeriksaan workspace, tes workspace, coverage `todo-crypto`, trial tesis, trial semua mode kripto, profil proses, dan **semua target Criterion yang ditemukan dari Cargo metadata**. Untuk matriks penuh (termasuk tes release dan trial 30 sampel), jalankan `python3 scripts/run_all_benchmarks.py`. Setiap run membuat direktori baru di `results/run_<UTC>/` yang berisi `REPORT.md` sebagai satu dokumen hasil, `run.json`, JSONL mentah, coverage JSON, log per tahap, dan estimasi Criterion yang berubah pada run itu. Kegagalan satu tahap dicatat dan tidak menghentikan tahap lain; exit code runner tetap nonnol jika ada kegagalan.

Run cepat yang dieksekusi dalam sesi ini: [laporan gabungan](results/run_20261115_055524/REPORT.md). Ketujuh target Criterion **PASS** dan menghasilkan 421 estimasi baru. Tes workspace pertama gagal karena ekspektasi UI lama; setelah tes diperbarui, rerun `cargo test --workspace --locked` **PASS** (245 passed, 0 failed, 9 ignored). Gerbang format workspace tetap **FAIL** pada file benchmark Zstd yang belum diformat. Coverage `todo-crypto` dan kedua trial JSONL **PASS**. Hasil cepat memakai 3 trial per kasus dan pengaturan Criterion minimum, sehingga hanya eksploratif.

Untuk memperbarui dokumen dari artefak yang sama tanpa menjalankan ulang benchmark: `python3 scripts/run_all_benchmarks.py --report-only results/run_20261115_055524`. Untuk menambahkan rerun tes setelah perbaikan: `python3 scripts/run_all_benchmarks.py --rerun-tests results/run_20261115_055524`.
