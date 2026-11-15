# Melihat CID dan objek `todo-web` pada private IPFS swarm

Dokumen ini untuk lingkungan development dengan RuKubo private swarm lokal. IPFS adalah
content-addressed storage, bukan blockchain. Root CID mengidentifikasi manifest objek
terenkripsi; CID bukan nama file dan bukan plaintext.

## Batas komponen

`todo-web` memakai Kubo RPC node pertama pada `127.0.0.1:5001`. Objek unggahan berjalan
sebagai berikut:

```text
file browser
  -> todo-web /api/v1/objects/upload
  -> Zstd + satu pesan AES-GCM-SIV
  -> raw IPFS blocks + DAG-JSON manifest
  -> recursive pin pada Kubo
  -> root CID dikembalikan ke Vault
```

Hanya ciphertext dan manifest yang masuk IPFS. Jangan mencoba mengambil block IPFS atau
gateway untuk memperoleh file asli: file asli hanya boleh diunduh melalui `/vault`, yang
memverifikasi tag AEAD sebelum mengirim plaintext.

## Lima node lokal development

Mulai swarm dari root workspace:

```bash
cargo run -p rukubo -- dev-swarm run
```

Mode ini membuat lima repo Kubo terpisah di sibling `rukubo-dev-swarm` dari repo RuKubo
utama (atau `TODO_RUKUBO_DEV_SWARM_DIR` bila disetel). Seluruh node memakai satu
`swarm.key` privat.

| Node | RPC | Gateway | P2P listener |
|---|---|---|---|
| 1 | `127.0.0.1:5001` | `127.0.0.1:8080` | `127.0.0.1:4001` |
| 2 | `127.0.0.1:5002` | `127.0.0.1:8081` | `127.0.0.1:4002` |
| 3 | `127.0.0.1:5003` | `127.0.0.1:8082` | `127.0.0.1:4003` |
| 4 | `127.0.0.1:5004` | `127.0.0.1:8083` | `127.0.0.1:4004` |
| 5 | `127.0.0.1:5005` | `127.0.0.1:8084` | `127.0.0.1:4005` |

Lihat status atau hentikan swarm:

```bash
cargo run -p rukubo -- dev-swarm status
cargo run -p rukubo -- dev-swarm stop
```

Port RPC (`5001`–`5005`) dan gateway adalah loopback-only. Jangan mengekspos RPC ke
jaringan. `todo-web` hanya memakai node 1 (`5001`); node 2–5 digunakan untuk uji P2P dan
replika development.

## Mengambil root CID dari upload

Setelah unggah berhasil, halaman `/vault` menampilkan `Root CID`. Salin nilai itu segera.
Respons API `POST /api/v1/objects/upload` juga berisi `ipfs_cid` dan `backend`.

Pastikan backend bernilai `kubo`, bukan `mock`. `mock` hanya hidup di memori proses dan
bukan node IPFS nyata.

Jika akun + PostgreSQL object catalog aktif, `/vault` menampilkan daftar objek milik sesi
yang sedang login. Jika katalog tidak aktif, daftar CID hanya disimpan dalam memori tab dan
hilang saat halaman dimuat ulang. UI sengaja **tidak** menampilkan seluruh pinset Kubo,
agar satu pengguna tidak dapat menelusuri CID milik pengguna lain.

## Memeriksa objek tanpa membuka plaintext

Ganti `<ROOT_CID>` dengan CID dari hasil upload.

```bash
# Semua root yang dipin pada node 1.
/usr/local/bin/ipfs --api /ip4/127.0.0.1/tcp/5001 pin ls --type recursive

# Manifest DAG-JSON: object_id dan daftar CID block ciphertext.
/usr/local/bin/ipfs --api /ip4/127.0.0.1/tcp/5001 dag get <ROOT_CID>

# Semua link block di bawah root manifest.
/usr/local/bin/ipfs --api /ip4/127.0.0.1/tcp/5001 refs -r <ROOT_CID>
```

Gateway node 1 dapat dipakai untuk melihat manifest:

```text
http://127.0.0.1:8080/ipfs/<ROOT_CID>
```

Output tersebut adalah manifest dan ciphertext, bukan berkas upload asli. Gunakan tombol
**Unduh** pada `/vault` untuk pengambilan file asli setelah autentikasi dan verifikasi tag.

## Mengapa tidak muncul di sidebar Kubo “Files”

Sidebar **Files** pada Kubo WebUI adalah MFS/UnixFS. `todo-web` menyimpan raw IPFS blocks
dan manifest DAG-JSON, bukan UnixFS dan bukan MFS. Karena itu file tidak akan muncul pada
sidebar tersebut, walaupun root CID sudah di-pin secara benar.

Memasukkan plaintext ke MFS agar terlihat sebagai file akan merusak batas kerahasiaan.
Apabila diperlukan untuk observabilitas development, buat proyeksi MFS yang berisi pointer
manifest/CID saja, bukan plaintext atau key.

## Memeriksa koneksi P2P dan port sementara

```bash
/usr/local/bin/ipfs --api /ip4/127.0.0.1/tcp/5001 swarm peers -v
sudo ss -ltnp | grep -E ':(400[1-5]|500[1-5])'
```

`swarm peers -v` dapat menampilkan port seperti `51666` atau `51684`. Itu adalah port sumber
sementara untuk koneksi TCP masuk, bukan listener Kubo baru. Perintah `ss -l` hanya menampilkan
listener; untuk melihat koneksi established gunakan:

```bash
sudo ss -tnp | grep -E '51666|51684'
```

Jumlah entri peer bukan jumlah node unik: satu peer dapat mempunyai koneksi masuk dan keluar.

## Uji retrieval P2P lintas node

Untuk membuktikan node lain dapat mengambil root yang sudah dipin pada node 1, jalankan:

```bash
/usr/local/bin/ipfs --api /ip4/127.0.0.1/tcp/5002 dag get <ROOT_CID>
```

Ini membuktikan retrieval via swarm, tetapi belum membuat replika persisten. Untuk pin
persisten pada node development lain, node tersebut perlu melakukan `pin add <ROOT_CID>`.
Jangan menganggap cache hasil retrieval sebagai replika yang aman dari garbage collection.

## Audit lokasi block pada setiap node

Saat ini `/vault` tidak mempunyai halaman peta block/replica. Kubo WebUI juga tidak
menyajikan placement map untuk format manifest aplikasi ini. Gunakan RPC lokal berikut.

1. Ambil daftar CID block dari manifest dengan `dag get <ROOT_CID>`.
2. Untuk setiap CID block, jalankan pemeriksaan `block/stat` pada tiap RPC node:

```bash
curl -sS -X POST \
  'http://127.0.0.1:5001/api/v0/block/stat?arg=<BLOCK_CID>&offline=true'
curl -sS -X POST \
  'http://127.0.0.1:5002/api/v0/block/stat?arg=<BLOCK_CID>&offline=true'
```

Ulangi untuk port `5003`, `5004`, dan `5005`. Respons JSON berisi ukuran block bila
block ada di blockstore lokal node tersebut. Error `not found` berarti node itu tidak
menyimpan block lokal. `offline=true` penting: tanpa itu node dapat mengambil block dari
peer dan hasilnya bukan audit lokasi lokal yang murni.

Untuk melihat apakah sebuah node mempertahankan keseluruhan objek secara persisten, cek
root manifestnya, bukan hanya cache salah satu block:

```bash
/usr/local/bin/ipfs --api /ip4/127.0.0.1/tcp/5002 pin ls <ROOT_CID>
```

Output `recursive` berarti node tersebut mempertahankan manifest dan seluruh block yang
ditautkan. Bila belum dipin, buat replika development secara eksplisit:

```bash
/usr/local/bin/ipfs --api /ip4/127.0.0.1/tcp/5002 pin add <ROOT_CID>
```

Jangan gunakan `ipfs files ls` sebagai audit block: MFS/UnixFS berbeda dari raw blocks
dan DAG-JSON manifest yang dipakai `todo-web`.
