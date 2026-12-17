# Backend IDPS Nyata — Konsol IDPS Bea Cukai Langsa

Backend PHP yang **benar-benar memblokir** SQL Injection dan Brute Force di server. Tidak ada simulasi:
semua angka dan log di dashboard berasal dari database.

## Cara kerja
Setiap request melewati `idps_guard()` **sebelum** kode aplikasi berjalan:
1. IP sedang diblokir? → 403
2. Melebihi rate limit (120 req/menit/IP)? → 429
3. Payload cocok signature SQLi (setelah normalisasi urldecode/komentar/huruf besar-kecil)? → 403 + log + blokir IP otomatis pada pelanggaran ke-5 dalam 10 menit
4. Login: 5 gagal / 5 menit (per IP atau per akun) → kunci 15 menit, **walau password berikutnya benar**; exponential backoff mulai gagal ke-3.

Semua berjalan otomatis; penyerang tidak perlu "diketik" siapa pun.

## Menjalankan (MySQL, untuk hosting)
```bash
mysql -u root -p -e "CREATE DATABASE idps CHARACTER SET utf8mb4"
mysql -u root -p idps < schema.mysql.sql
export IDPS_DB_DRIVER=mysql IDPS_DB_NAME=idps IDPS_DB_USER=root IDPS_DB_PASS=rahasia
php bin/seed.php            # cetak password acak SEKALI; catat
php -S 127.0.0.1:8000 -t public
```
Uji cepat tanpa MySQL: `IDPS_DB_DRIVER=sqlite php bin/seed.php admin12345 oper12345` lalu jalankan server yang sama.
Produksi: pakai Apache/Nginx + PHP-FPM + HTTPS, bukan `php -S`.

## Sambung ke React
Salin `frontend/idpsApi.js` ke `src/`, set `VITE_API_BASE`. Ganti data dummy dengan `polling()`, login dengan `login()`,
tombol "Pulihkan" dengan `pulihkan(id, alasan)`, dan "Picu Simulasi" dengan `ujiSerangan()` (request nyata).
Origin yang diizinkan: `IDPS_ALLOWED_ORIGINS` (default `http://localhost:5173`).

## Melindungi aplikasi PHP lain (web Bea Cukai)
Di `php.ini`/pool FPM: `auto_prepend_file=/path/idps-backend/lib/guard_prepend.php`. Semua request ke aplikasi itu ikut disaring.

## Pengujian
```bash
php -S 127.0.0.1:8000 -t public &
bash tests/attack_test.sh
```
Hasil terverifikasi: 4 jenis payload SQLi → 403; password berisi `' OR 1=1 --` tidak salah-blokir; brute force terkunci pada gagal ke-5 dan password benar tetap ditolak (423); tanpa sesi 401; Origin asing 403; hanya admin yang bisa memulihkan (dengan alasan, tercatat di audit).
Darurat terkunci sendiri: `php bin/unblock.php --all`.

## Batasan (jujur, untuk laporan)
- Ini IDPS **level aplikasi**: menjaga pintu masuk (login/input) lewat HTTP. Bukan pengganti Snort/Suricata, WAF, atau firewall jaringan.
- Signature bisa dilewati teknik baru; tetap wajib prepared statement di aplikasi.
- Halaman Kebijakan Firewall adalah catatan kebijakan; penegakan port butuh ufw/iptables di server.
- Penguncian akun bisa disalahgunakan untuk mengunci akun orang lain (DoS); mitigasi: lock per IP + admin bisa memulihkan.
- Label UI: "DPI Engine" → "Signature Engine"; "Enkripsi SHA-256" → "Hashing bcrypt".
- Di belakang proxy/Cloudflare set `IDPS_TRUSTED_PROXIES`, kalau tidak semua IP terbaca sama.
