<?php
declare(strict_types=1);

function is_https(): bool
{
    return !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
}

function wants_json(): bool
{
    $accept = $_SERVER['HTTP_ACCEPT'] ?? '';
    $ctype  = $_SERVER['CONTENT_TYPE'] ?? '';
    return str_contains($accept, 'json') || str_contains($ctype, 'json')
        || (($_SERVER['HTTP_X_REQUESTED_WITH'] ?? '') !== '');
}

function json_out(array $data, int $code = 200, array $headers = []): never
{
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    foreach ($headers as $k => $v) {
        header("$k: $v");
    }
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

/** Jawaban penolakan: JSON untuk API, halaman sederhana untuk request browser biasa. */
function deny(int $code, string $errCode, string $message, ?int $retryAfter = null): never
{
    $headers = [];
    if ($retryAfter !== null && $retryAfter > 0) {
        $headers['Retry-After'] = (string) $retryAfter;
    }
    if (wants_json()) {
        json_out(['error' => $errCode, 'message' => $message, 'retry_after' => $retryAfter], $code, $headers);
    }
    http_response_code($code);
    foreach ($headers as $k => $v) {
        header("$k: $v");
    }
    header('Content-Type: text/html; charset=utf-8');
    echo '<!doctype html><meta charset="utf-8"><title>' . $code . '</title>'
       . '<body style="font-family:sans-serif;background:#0a0e1a;color:#e5e7eb;display:grid;place-items:center;height:100vh">'
       . '<div><h1>' . $code . '</h1><p>' . htmlspecialchars($message, ENT_QUOTES) . '</p></div></body>';
    exit;
}

function send_security_headers(): void
{
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
    header('Cache-Control: no-store');
}

function handle_cors(): void
{
    $origin  = $_SERVER['HTTP_ORIGIN'] ?? '';
    $allowed = cfg('allowed_origins');

    if ($origin !== '' && in_array($origin, $allowed, true)) {
        header("Access-Control-Allow-Origin: $origin");
        header('Access-Control-Allow-Credentials: true');
        header('Access-Control-Allow-Headers: Content-Type');
        header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
        header('Vary: Origin');
    }
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'OPTIONS') {
        http_response_code(204);
        exit;
    }
    // Perlindungan CSRF: request browser dari origin asing ditolak untuk method yang mengubah data.
    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'GET' && $origin !== '' && !in_array($origin, $allowed, true)) {
        deny(403, 'ORIGIN_NOT_ALLOWED', 'Origin tidak diizinkan.');
    }
}

function require_method(string $method): void
{
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== $method) {
        json_out(['error' => 'METHOD_NOT_ALLOWED', 'message' => "Gunakan method $method."], 405, ['Allow' => $method]);
    }
}

function json_body(): array
{
    $ctype = $_SERVER['CONTENT_TYPE'] ?? '';
    if (!str_contains($ctype, 'application/json')) {
        json_out(['error' => 'UNSUPPORTED_MEDIA_TYPE', 'message' => 'Content-Type harus application/json.'], 415);
    }
    $data = json_decode((string) file_get_contents('php://input'), true);
    if (!is_array($data)) {
        json_out(['error' => 'BAD_REQUEST', 'message' => 'Body JSON tidak valid.'], 400);
    }
    return $data;
}

// ---------- Sesi ----------

function start_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }
    ini_set('session.use_strict_mode', '1');
    session_name('idps_sid');
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'httponly' => true,
        'samesite' => 'Lax',
        'secure'   => is_https(),
    ]);
    session_start();
}

/** Mengembalikan data sesi bila sesi valid & belum kedaluwarsa (idle), selain itu null. */
function session_user(): ?array
{
    if (!isset($_COOKIE['idps_sid'])) {
        return null;
    }
    start_session();
    if (empty($_SESSION['uid'])) {
        return null;
    }
    if (time() - (int) ($_SESSION['last_seen'] ?? 0) > cfg('session_idle')) {
        $_SESSION = [];
        session_destroy();
        return null;
    }
    $_SESSION['last_seen'] = time();
    return [
        'id'        => (int) $_SESSION['uid'],
        'username'  => (string) $_SESSION['username'],
        'full_name' => (string) $_SESSION['full_name'],
        'role'      => (string) $_SESSION['role'],
    ];
}

function require_auth(): array
{
    $u = session_user();
    if ($u === null) {
        json_out(['error' => 'UNAUTHENTICATED', 'message' => 'Silakan login terlebih dahulu.'], 401);
    }
    return $u;
}

function require_role(string $role): array
{
    $u = require_auth();
    if ($u['role'] !== $role) {
        json_out(['error' => 'FORBIDDEN', 'message' => 'Hak akses tidak mencukupi.'], 403);
    }
    return $u;
}
