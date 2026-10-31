---
sessionId: session-261019-114625-pexi
---

# Requirements

### Overview & Goals
Rencana ini bertujuan untuk menyediakan set visualisasi grafis dan diagram akademik beresolusi tinggi (300 DPI) untuk **seluruh 5 domain pengujian riset tesis (Domain 1 hingga Domain 5)** agar siap digunakan secara langsung dalam slide presentasi sidang tesis, naskah Bab 3, dan dashboard web riset.
Eksekusi pengujian suite riset akan secara otomatis menghasilkan artefak visual representatif untuk masing-masing domain:
1. **Domain 1 (Ekuivalensi Tag / Oracle Proof)**: Visualisasi pembuktian matematis $GF(2^{128})$ Horner tree reduction, matriks verifikasi kesetaraan bit-identical paralel $\equiv$ sekuensial $\equiv$ RFC 8452 upstream.
2. **Domain 2 (Multi-Entropy & Segment Boundary)**: Visualisasi partisi segmen pada data multi-entropi, kurva ukuran terkompresi vs ambang segmen, dan mekanisme pengaktifan status `parallel_not_exercised` (single-segment fallback).
3. **Domain 3 (Trade-Off Single vs Independent Frames)**: Grafik komparasi trade-off fundamental antara *Single-Frame* (rasio kompresi maksimal, kompresi serial) vs *Independent-Frames* (throughput kompresi paralel, penalti ukuran header).
4. **Domain 4 (Integritas & Anti-Tamper Pre-Auth)**: Diagram model keamanan AEAD *no plaintext release*, alur deteksi manipulasi ciphertext/AAD sebelum tahap dekompresi Zstd.
5. **Domain 5 (Benchmark Metrik Kompresi & Kripto)**: Grafik garis *Compression Speed vs Ratio* (sumbu X terbalik) dan diagram batang *Decompression Speed* pada level 1, 3, 7, 11.
6. **Master Overview (5-Domain Summary Infographic)**: Infografik ringkasan kelulusan kelima domain riset beserta metrik eksekusi untuk slide utama presentasi.

### Scope
#### In Scope
- **Pembangkitan Visualisasi Presentasi Domain 1–5 (`scripts/generate_presentation_figures.py` & `scripts/plot_benchmark_results.py`)**:
  - `presentation_domain1_equivalence.png`: Diagram ekuivalensi tag $GF(2^{128})$ dan matriks pembuktian oracle.
  - `presentation_domain2_entropy_boundary.png`: Visualisasi segmentasi multi-entropi dan fallback 1 segmen.
  - `presentation_domain3_tradeoff.png`: Grafik komparasi trade-off rasio vs throughput (Single vs Independent).
  - `presentation_domain4_preauth_integrity.png`: Diagram alur verifikasi pre-auth AEAD dan penolakan dekripsi data rusak.
  - `presentation_domain5_metrics.png` / `compression_speed_vs_ratio.png` & `decompression_speed.png`: Grafik metrik performa empiris Bab 3.
  - `presentation_5domains_master_summary.png`: Infografik konsolidasi ringkasan eksekutif kelima domain riset.
- **Otomasi Terpadu CLI Runner (`scripts/run_research_suite.py`)**:
  - Menjalankan 5 domain pengujian dan langsung mengekspor seluruh gambar presentasi dalam satu kali jalan non-interaktif.
- **Galeri Aset Presentasi Web Dashboard (`crates/web`)**:
  - Menambahkan galeri visual dan tautan unduhan artefak gambar beresolusi tinggi pada `/research/benchmark`.

#### Out of Scope
- Mengubah algoritma kriptografi atau format biner ciphertext yang telah terverifikasi.
- Mengubah struktur database atau protokol IPFS yang ada.

### User Stories
- **Sebagai Peneliti / Mahasiswa Tesis**: Saya ingin mengeksekusi runner riset dan langsung memperoleh gambar/diagram visual berstandar publikasi (300 DPI) untuk seluruh 5 domain pengujian agar dapat disematkan langsung ke slide presentasi sidang tesis dan naskah Bab 3.
- **Sebagai Dosen Penguji**: Saya ingin melihat bukti visual komparatif yang jelas dan terstruktur untuk setiap domain pengujian (oracle proof, boundary condition, architectural trade-off, pre-auth security, dan empirical benchmark).
- **Sebagai Pengguna Web Dashboard**: Saya ingin melihat dan mengunduh paket gambar presentasi lengkap dari antarmuka web riset dalam 1 klik.

### Functional Requirements
- **FR1 (Domain 1 Presentation Figure)**: Menghasilkan gambar representatif ekuivalensi polinomial $GF(2^{128})$ dan kesesuaian tag paralel vs sekuensial vs RFC 8452.
- **FR2 (Domain 2 Presentation Figure)**: Menghasilkan gambar pemetaan ukuran segmen Zstd dan trigger status `parallel_not_exercised` pada payload kompresibel.
- **FR3 (Domain 3 Presentation Figure)**: Menghasilkan grafik komparasi trade-off rasio kompresi vs kecepatan/latensi (Single-Frame vs Independent-Frames).
- **FR4 (Domain 4 Presentation Figure)**: Menghasilkan diagram alur penolakan manipulasi AAD/Ciphertext sebelum dekompresi (*pre-auth integrity guard*).
- **FR5 (Domain 5 Presentation Figures & Master Summary)**: Menghasilkan grafik empiris Bab 3 (Speed vs Ratio, Decomp Speed) dan infografik ringkasan 5 domain terpadu.
- **FR6 (Unified CLI & Web Asset Availability)**: Seluruh gambar tergenerasi otomatis melalui `scripts/run_research_suite.py` dan dapat diunduh via web dashboard `/research/benchmark`.

### Non-Functional Requirements
- **Publication & Presentation Quality**: Resolusi minimum 300 DPI, tipografi jelas, kontras warna optimal, dan tata letak proporsional untuk slide 16:9 / 4:3.
- **Deterministic & Non-Interactive Execution**: Pembangkitan gambar berjalan otomatis tanpa memerlukan intervensi manual.
- **Strict Content Security Policy (CSP)**: Tampilan web galeri tidak menggunakan inline styles atau inline scripts.

# Technical Design

### Current Implementation
- `scripts/run_research_suite.py`: Menjalankan 5 domain pengujian riset di terminal dan memanggil perenderan grafik Domain 5 (`compression_speed_vs_ratio.png` dan `decompression_speed.png`).
- `scripts/plot_benchmark_results.py`: Membaca `benchmark_results.csv` dan merender grafik metrik kompresi Bab 3.
- `crates/crypto/tests/equivalence_proof.rs`: Suite verifikasi ekuivalensi tag $GF(2^{128})$.
- `crates/zstd/tests/multi_segment_e2e.rs`: Suite pengujian segmentasi multi-entropi dan fallback segmen tunggal.
- `crates/zstd/tests/pipeline_test.rs`: Suite pengujian trade-off single vs independent dan pre-auth tamper.
- `crates/web/templates/research/benchmark.html`: Halaman analitik riset web console.

### Key Decisions
- **Modul Visualisasi Akademik Terpadu (`scripts/generate_presentation_figures.py` / `scripts/plot_benchmark_results.py`)**:
  - Mengembangkan generator visual berbasis `matplotlib` yang merender diagram dan grafik representatif untuk seluruh domain 1–5:
    1. `presentation_domain1_equivalence.png`: Skema pohon reduksi paralel $GF(2^{128})$ dengan status verifikasi 100% bit-identical pada 6 variasi ukuran payload.
    2. `presentation_domain2_entropy_boundary.png`: Diagram partisi segmen pada data acak (multi-segmen) vs data kompresibel (single-segment fallback / `parallel_not_exercised`).
    3. `presentation_domain3_tradeoff.png`: Grafik batang & garis komparatif rasio kompresi vs waktu kompresi untuk *Single-Frame* vs *Independent-Frames*.
    4. `presentation_domain4_preauth_integrity.png`: Diagram alur pengamanan AEAD: verifikasi tag ciphertext sebelum streaming dekompresi (*no plaintext release*).
    5. `presentation_domain5_metrics.png`: Grafik komposit *Speed vs Ratio* (sumbu X terbalik) dan *Decompression Speed* pada level 1, 3, 7, 11.
    6. `presentation_5domains_master_summary.png`: Infografik dashboard eksekutif yang merangkum kelima domain uji, waktu eksekusi, dan status PASS.
- **Integrasi Single-Command Execution**:
  - `python3 scripts/run_research_suite.py` mengeksekusi kelima domain pengujian Rust, mengekspor `benchmark_results.csv`, dan secara otomatis merender seluruh set gambar presentasi.
- **Penyajian di Web Dashboard Riset**:
  - Menambahkan panel galeri visual dan tombol unduh paket gambar presentasi pada `/research/benchmark`.

### Architecture Diagram
```mermaid
graph TD
    CLI[CLI: python3 scripts/run_research_suite.py] --> Engine[5-Domain Test Suite Runner]
    
    Engine --> D1[Domain 1: Tag Equivalence Oracle]
    Engine --> D2[Domain 2: Multi-Entropy & Boundary]
    Engine --> D3[Domain 3: Single vs Independent Trade-Off]
    Engine --> D4[Domain 4: Pre-Auth Anti-Tamper Security]
    Engine --> D5[Domain 5: Benchmark Metrik Level 1,3,7,11]
    
    D1 & D2 & D3 & D4 & D5 --> Visualizer[Presentation Figure Generator: matplotlib]
    
    Visualizer --> Fig1[presentation_domain1_equivalence.png]
    Visualizer --> Fig2[presentation_domain2_entropy_boundary.png]
    Visualizer --> Fig3[presentation_domain3_tradeoff.png]
    Visualizer --> Fig4[presentation_domain4_preauth_integrity.png]
    Visualizer --> Fig5[compression_speed_vs_ratio.png & decompression_speed.png]
    Visualizer --> FigMaster[presentation_5domains_master_summary.png]
    
    Fig1 & Fig2 & Fig3 & Fig4 & Fig5 & FigMaster --> WebGallery[Web Dashboard Gallery: /research/benchmark]
    Fig1 & Fig2 & Fig3 & Fig4 & Fig5 & FigMaster --> ThesisSlides[Thesis Presentation Slide Deck & Bab 3]
```

### File Structure
- `scripts/generate_presentation_figures.py`: Skrip mandiri generator gambar visual dan diagram presentasi untuk Domain 1, 2, 3, 4, 5, dan Master Summary.
- `scripts/plot_benchmark_results.py`: Skrip visualisasi metrik Bab 3 yang mendukung pemanggilan generator gambar presentasi lengkap.
- `scripts/run_research_suite.py`: Runner terpadu 5 domain yang otomatis mengeksekusi pengujian dan merender seluruh gambar presentasi.
- `crates/web/templates/research/benchmark.html`: Template antarmuka riset dengan panel galeri gambar presentasi Domain 1–5.
- `crates/web/static/app.css`: Styling tata letak galeri gambar dan kartu presentasi.

### Risks
- **Ketergantungan Font & Layout Matplotlib**: Tata letak teks pada diagram visual dapat terpotong jika ukuran font tidak proporsional. Dimitigasi dengan pengaturan `figsize`, `tight_layout`, dan font sans-serif baku yang kompatibel di semua sistem operasi.
- **Waktu Eksekusi Rendering**: Pembangkitan 6 gambar beresolusi tinggi (300 DPI) membutuhkan waktu sekitar 2–3 detik. Dimitigasi dengan optimasi vektorisasi dan penyimpanan non-GUI (`matplotlib.use('Agg')`).

# Testing

### Validation Approach
Validasi dilakukan dengan mengeksekusi runner terpadu di terminal dan memeriksa bahwa seluruh 5 domain pengujian berstatus PASS serta semua 6 berkas gambar presentasi tergenerasi dengan ukuran, resolusi (300 DPI), dan konten visual yang valid.

### Key Scenarios
- **Skenario 1 (Pembangkitan Gambar Presentasi via CLI)**:
  - Jalankan `python3 scripts/run_research_suite.py` atau `python3 scripts/generate_presentation_figures.py`.
  - Verifikasi bahwa seluruh berkas gambar presentasi terbuat di root direktori / direktori target:
    - `presentation_domain1_equivalence.png`
    - `presentation_domain2_entropy_boundary.png`
    - `presentation_domain3_tradeoff.png`
    - `presentation_domain4_preauth_integrity.png`
    - `compression_speed_vs_ratio.png`
    - `decompression_speed.png`
    - `presentation_5domains_master_summary.png`
- **Skenario 2 (Integritas Visual & Dimensi Gambar)**:
  - Verifikasi berkas gambar memiliki format PNG valid, non-kosong (> 50 KB), dan dapat dibuka tanpa distorsi.
- **Skenario 3 (Tampilan Web Console Riset & Unduhan Aset)**:
  - Jalankan server web `cargo test -p todo-web` dan periksa template `/research/benchmark` memuat galeri aset presentasi tanpa error CSP.

### Test Changes
- **Presentation Generator (`scripts/generate_presentation_figures.py`)**:
  - Menguji fungsi rendering per domain dan verifikasi ketersediaan artefak keluaran.
- **Suite Runner (`scripts/run_research_suite.py`)**:
  - Menguji integrasi otomatis eksekusi pengujian dan pemanggilan visualizer.

# Delivery Steps

### ✓ Step 1: Implement Academic Presentation Figure Generator for Domains 1–5
Mengembangkan skrip generator visualisasi `scripts/generate_presentation_figures.py` untuk merender gambar presentasi ilmiah beresolusi tinggi (300 DPI) untuk seluruh 5 domain riset dan infografik ringkasan master.

- Buat modul rendering diagram untuk Domain 1: Ekuivalensi Polinomial $GF(2^{128})$ & Matriks Oracle RFC 8452.
- Buat modul rendering visual untuk Domain 2: Multi-Entropy Segment Partitioning & Single-Segment Fallback Trigger.
- Buat modul rendering komparatif untuk Domain 3: Trade-Off Single-Frame vs Independent-Frames (Rasio vs Throughput).
- Buat modul rendering arsitektur untuk Domain 4: Pre-Auth AEAD Integrity & No-Plaintext-Release Security Model.
- Buat modul infografik konsolidasi untuk Master Summary: Dashboard Evaluasi 5 Domain Riset Tesis.

### ✓ Step 2: Integrate Presentation Figure Generation into Unified Suite Runner
Menghubungkan generator gambar presentasi ke dalam `scripts/run_research_suite.py` dan `scripts/plot_benchmark_results.py` agar seluruh gambar tergenerasi otomatis dalam 1 kali eksekusi terminal.

- Perbarui `scripts/run_research_suite.py` agar secara otomatis memicu pembuatan seluruh gambar presentasi Domain 1–5 setelah pengujian Rust selesai.
- Perbarui `scripts/plot_benchmark_results.py` untuk mendukung argumen `--figures` atau eksekusi komprehensif saat visualisasi diminta.
- Cetak daftar artefak gambar presentasi yang berhasil dibuat di ringkasan akhir terminal.

### ✓ Step 3: Update Web Research Dashboard with Presentation Asset Gallery and Verify Workspace
Memperbarui antarmuka web riset `todo-web` untuk menampilkan galeri gambar presentasi Domain 1–5 dan memverifikasi integritas seluruh ruang kerja.

- Perbarui template `crates/web/templates/research/benchmark.html` dan `crates/web/static/app.css` untuk menyediakan galeri visual dan tautan unduhan berkas gambar presentasi.
- Jalankan verifikasi lengkap `cargo test -p todo-web` dan `bash scripts/check_workspace.sh --root . --mode check` untuk memastikan seluruh invariant, pengujian, dan formatting berada dalam kondisi bersih.