<?php
declare(strict_types=1);
require __DIR__ . '/../../lib/bootstrap.php';   // guard SQLi + rate limit sudah jalan di sini

require_method('POST');
$in = json_body();

$username = trim((string) ($in['username'] ?? ''));
$password = (string) ($in['password'] ?? '');
$ip       = client_ip();

// Allowlist format: username yang tidak sesuai ditolak tanpa menyentuh database.
if (!preg_match('/^[A-Za-z0-9._-]{3,50}$/', $username) || $password === '' || strlen($password) > 200) {
    json_out(['error' => 'INVALID_INPUT', 'message' => 'Format nama pengguna atau kata sandi tidak valid.'], 422);
}
$uname = strtolower($username);

// --- Cek kunci (akun / IP khusus login) ---
$lock = active_block('account', $uname) ?? active_block('ip', $ip, 'login');
if ($lock !== null) {
    json_out([
        'error'       => 'ACCOUNT_LOCKED',
        'message'     => 'IP/Akun Anda dikunci sementara akibat Brute Force. Batas toleransi habis!',
        'retry_after' => (int) $lock['expires_at'] - time(),
    ], 423, ['Retry-After' => (string) max(1, (int) $lock['expires_at'] - time())]);
}

// --- Exponential backoff: makin sering gagal, makin lama harus menunggu ---
[$ipFails, $lastFail] = failures_by_ip($ip);
if (cfg('progressive_delay') && $ipFails >= 3) {
    $delay = (int) min(2 ** ($ipFails - 2), 30);
    $wait  = $lastFail + $delay - time();
    if ($wait > 0) {
        json_out(['error' => 'TOO_FAST', 'message' => "Terlalu cepat. Tunggu $wait detik sebelum mencoba lagi.", 'retry_after' => $wait],
                 429, ['Retry-After' => (string) $wait]);
    }
}

// --- Verifikasi kredensial (prepared statement + password_verify) ---
$st = db()->prepare('SELECT * FROM users WHERE username = ? LIMIT 1');
$st->execute([$uname]);
$user = $st->fetch();

// Hash palsu supaya waktu respons sama untuk username yang tidak ada (cegah user enumeration).
static $dummy = '$2y$12$abcdefghijklmnopqrstuuYhFvH3m6S0mYlYQ3l3m8s9w0qJ3q1uO';
$ok = password_verify($password, $user['password_hash'] ?? $dummy)
      && $user !== false && ($user['status'] ?? '') === 'aktif';

record_attempt($ip, $uname, $ok);

if ($ok) {
    clear_failures($ip, $uname);
    start_session();
    session_regenerate_id(true);                       // cegah session fixation
    $_SESSION = [
        'uid' => (int) $user['id'], 'username' => $user['username'],
        'full_name' => $user['full_name'], 'role' => $user['role'], 'last_seen' => time(),
    ];
    audit_log($user['full_name'], 'Akses otorisasi diberikan di bawah sesi token.');
    json_out(['ok' => true, 'user' => [
        'username' => $user['username'], 'full_name' => $user['full_name'], 'role' => $user['role'],
    ]]);
}

// --- Gagal: evaluasi kunci ---
$retry = evaluate_lockout($ip, $uname);
if ($retry !== null) {
    json_out([
        'error'       => 'ACCOUNT_LOCKED',
        'message'     => 'IP/Akun Anda dikunci sementara akibat Brute Force. Batas toleransi habis!',
        'retry_after' => $retry,
    ], 423, ['Retry-After' => (string) $retry]);
}

$left = max(0, cfg('login_max_fail') - failures_by_user($uname));
json_out(['error' => 'INVALID_CREDENTIALS', 'message' => 'Nama pengguna atau kata sandi salah.', 'attempts_left' => $left], 401);
