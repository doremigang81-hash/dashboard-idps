<?php
declare(strict_types=1);

/**
 * Konfigurasi IDPS. Semua nilai bisa di-override lewat environment variable
 * (berguna di server / saat pengujian), tanpa mengubah kode.
 */
function config(): array
{
    static $c = null;
    if ($c !== null) {
        return $c;
    }
    $env = static fn(string $k, $default) => getenv($k) !== false ? getenv($k) : $default;

    $c = [
        'db' => [
            'driver'      => (string) $env('IDPS_DB_DRIVER', 'mysql'),      // mysql | sqlite
            'host'        => (string) $env('IDPS_DB_HOST', '127.0.0.1'),
            'name'        => (string) $env('IDPS_DB_NAME', 'idps'),
            'user'        => (string) $env('IDPS_DB_USER', 'root'),
            'pass'        => (string) $env('IDPS_DB_PASS', ''),
            'sqlite_path' => (string) $env('IDPS_SQLITE_PATH', __DIR__ . '/../idps.sqlite'),
        ],

        // Origin dashboard React yang boleh memanggil API (CORS + perlindungan CSRF)
        'allowed_origins' => array_filter(explode(',', (string) $env(
            'IDPS_ALLOWED_ORIGINS',
            'http://localhost:5173,http://127.0.0.1:5173'
        ))),

        'timezone' => (string) $env('IDPS_TIMEZONE', 'Asia/Jakarta'),

        // IP yang tidak pernah diperiksa/diblokir (kosongkan di produksi kecuali perlu)
        'whitelist_ips' => array_filter(explode(',', (string) $env('IDPS_WHITELIST', ''))),

        // Isi dengan IP reverse proxy kamu bila ada (Nginx/Cloudflare). Kalau kosong,
        // header X-Forwarded-For DIABAIKAN supaya penyerang tidak bisa memalsukan IP.
        'trusted_proxies' => array_filter(explode(',', (string) $env('IDPS_TRUSTED_PROXIES', ''))),

        // Field yang tidak diperiksa signature SQLi (kata sandi memang boleh berisi tanda kutip,
        // dan tidak pernah dirangkai ke SQL karena kita pakai prepared statement + hash).
        'skip_fields' => ['password', 'pass', 'passwd', 'pwd', 'kata_sandi', 'sandi',
                          'current_password', 'new_password', 'confirm_password'],

        // --- Deteksi SQL Injection ---
        'violation_threshold' => (int) $env('IDPS_VIOLATION_THRESHOLD', 5),   // payload berbahaya...
        'violation_window'    => (int) $env('IDPS_VIOLATION_WINDOW', 600),    // ...dalam 10 menit
        'block_duration'      => (int) $env('IDPS_BLOCK_DURATION', 900),      // => IP diblokir 15 menit

        // --- Brute force ---
        'login_max_fail'    => (int) $env('IDPS_LOGIN_MAX_FAIL', 5),
        'login_window'      => (int) $env('IDPS_LOGIN_WINDOW', 300),          // hitung gagal dalam 5 menit
        'lockout_duration'  => (int) $env('IDPS_LOCKOUT_DURATION', 900),      // kunci 15 menit
        'progressive_delay' => (bool) (int) $env('IDPS_PROGRESSIVE_DELAY', 1),// exponential backoff

        // --- Rate limiting umum (semua endpoint) ---
        'rate_max'    => (int) $env('IDPS_RATE_MAX', 120),                    // request
        'rate_window' => (int) $env('IDPS_RATE_WINDOW', 60),                  // per menit per IP

        // --- Sesi ---
        'session_idle' => (int) $env('IDPS_SESSION_IDLE', 1800),              // 30 menit tidak aktif => logout
    ];
    return $c;
}

function cfg(string $key)
{
    return config()[$key];
}
