<?php
declare(strict_types=1);

/**
 * Mesin IDPS level aplikasi.
 *
 * Alur setiap request (idps_guard):
 *   1. IP sedang diblokir?            -> 403
 *   2. Melebihi rate limit?           -> 429 (+ dicatat)
 *   3. Input mengandung pola SQLi?    -> 403 (+ dicatat, IP diblokir bila berulang)
 * Semua terjadi SEBELUM kode aplikasi/query database dijalankan.
 */

// ============================================================ Util dasar

function client_ip(): string
{
    $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    $trusted = cfg('trusted_proxies');
    if ($trusted && in_array($ip, $trusted, true) && !empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        $first = trim(explode(',', $_SERVER['HTTP_X_FORWARDED_FOR'])[0]);
        if (filter_var($first, FILTER_VALIDATE_IP)) {
            return $first;
        }
    }
    return $ip;
}

// ============================================================ Deteksi SQL Injection

/**
 * Normalisasi sebelum dicocokkan, supaya trik penyamaran umum tidak lolos:
 * URL-encode berlapis (%2527), HTML entity, komentar inline (UN/**\/ION tidak dianggap union
 * oleh MySQL, tapi `/**\/` dipakai sebagai spasi), spasi ganda, huruf besar-kecil.
 */
function normalize_input(string $s): string
{
    $s = str_replace("\0", '', $s);
    for ($i = 0; $i < 3; $i++) {
        $d = urldecode($s);
        if ($d === $s) {
            break;
        }
        $s = $d;
    }
    $s = html_entity_decode($s, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    $s = preg_replace('#/\*(?!!).*?\*/#s', ' ', $s) ?? $s;     // komentar biasa => spasi
    $s = preg_replace('#/\*!\d*|\*/#', ' ', $s) ?? $s;          // komentar versi MySQL /*!50000 ... */
    $s = preg_replace('/\s+/u', ' ', $s) ?? $s;
    return strtolower(trim($s));
}

function sqli_rules(): array
{
    return [
        'quote_boolean'      => '/[\'"`]\s*(?:(?:or|and|xor)\b|\|\||&&)/',
        'boolean_numeric'    => '/\b(?:or|and|xor)\s+\(?\s*(?:\d+|\'[^\']*\'|"[^"]*")\s*\)?\s*(?:=|<>|!=|<|>|\blike\b)/',
        'tautology_const'    => '/[\'"]\s*=\s*[\'"]/',
        'comment_terminator' => '/[\'"`]\s*(?:--|#|\/\*|;)/',
        'union_select'       => '/\bunion\b(?:\s+(?:all|distinct))?\s+select\b/',
        'stacked_query'      => '/;\s*(?:drop|delete|insert|update|alter|create|truncate|exec|declare|shutdown)\b/',
        'subselect'          => '/\(\s*select\b/',
        'time_based'         => '/\b(?:sleep|benchmark|pg_sleep)\s*\(|\bwaitfor\s+delay\b/',
        'schema_probe'       => '/\binformation_schema\b|\bmysql\.user\b|\bsqlite_master\b|\bpg_catalog\b/',
        'file_or_error_fn'   => '/\b(?:load_file|extractvalue|updatexml|xp_cmdshell)\b|\binto\s+(?:out|dump)file\b/',
        'scanner_signature'  => '/\b(?:sqlmap|havij|sqlninja|acunetix|nikto)\b/',
    ];
}

function detect_sqli(string $value): ?string
{
    if ($value === '') {
        return null;
    }
    $n = normalize_input(substr($value, 0, 20000));
    foreach (sqli_rules() as $name => $re) {
        if (preg_match($re, $n)) {
            return $name;
        }
    }
    return null;
}

/** Kumpulkan semua input yang dikirim klien: GET, POST, body JSON, URI, User-Agent, Referer. */
function collect_inputs(): array
{
    $skip = array_map('strtolower', cfg('skip_fields'));
    $out  = [];

    $walk = function ($v, string $path) use (&$walk, &$out, $skip): void {
        if (is_array($v)) {
            foreach ($v as $k => $vv) {
                $key = (string) $k;
                if (in_array(strtolower($key), $skip, true)) {
                    continue;
                }
                $out[$path . '.' . $key . '@key'] = $key;   // nama parameter juga bisa dipakai menyuntik
                $walk($vv, $path . '.' . $key);
            }
            return;
        }
        if (is_string($v) || is_int($v) || is_float($v)) {
            $out[$path] = (string) $v;
        }
    };

    $walk($_GET, 'GET');
    $walk($_POST, 'POST');

    $raw = file_get_contents('php://input');
    if (is_string($raw) && $raw !== '') {
        $json = json_decode($raw, true);
        if (is_array($json)) {
            $walk($json, 'BODY');
        } elseif (!$_POST) {
            $out['BODY'] = substr($raw, 0, 20000);
        }
    }

    $out['URI']     = $_SERVER['REQUEST_URI'] ?? '';
    $out['UA']      = $_SERVER['HTTP_USER_AGENT'] ?? '';
    $out['REFERER'] = $_SERVER['HTTP_REFERER'] ?? '';
    return $out;
}

// ============================================================ Blokir & log

function active_block(string $kind, string $target, ?string $scope = null): ?array
{
    $sql = 'SELECT * FROM blocks WHERE kind = ? AND target = ? AND released_at IS NULL AND expires_at > ?';
    $args = [$kind, $target, time()];
    if ($scope !== null) {
        $sql .= ' AND scope = ?';
        $args[] = $scope;
    }
    $st = db()->prepare($sql . ' ORDER BY id DESC LIMIT 1');
    $st->execute($args);
    $row = $st->fetch();
    return $row ?: null;
}

function create_block(string $kind, string $target, string $reason, string $scope, int $duration): int
{
    $now = time();
    $st = db()->prepare('INSERT INTO blocks (kind, target, scope, reason, created_at, expires_at) VALUES (?,?,?,?,?,?)');
    $st->execute([$kind, $target, $scope, $reason, $now, $now + $duration]);
    return (int) db()->lastInsertId();
}

function log_threat(string $category, string $rule, string $action, string $engine,
                    string $payload, ?string $target = null, ?int $blockId = null): int
{
    $path = (string) parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
    $st = db()->prepare(
        'INSERT INTO security_logs (created_at, ip, category, rule, endpoint, method, payload, target, action, engine, block_id)
         VALUES (?,?,?,?,?,?,?,?,?,?,?)'
    );
    $st->execute([
        time(), client_ip(), $category, $rule, mb_substr($path, 0, 255),
        $_SERVER['REQUEST_METHOD'] ?? 'GET', mb_substr($payload, 0, 500),
        $target, $action, $engine, $blockId,
    ]);
    return (int) db()->lastInsertId();
}

function audit_log(string $actor, string $message): void
{
    $st = db()->prepare('INSERT INTO audit_logs (created_at, actor, message) VALUES (?,?,?)');
    $st->execute([time(), mb_substr($actor, 0, 100), mb_substr($message, 0, 500)]);
}

// ============================================================ Rate limit

function rate_limited(string $ip): bool
{
    $now = time();
    $db  = db();
    $db->prepare('INSERT INTO request_hits (ip, created_at) VALUES (?,?)')->execute([$ip, $now]);

    if (random_int(1, 200) === 1) {   // bersih-bersih berkala
        $db->prepare('DELETE FROM request_hits WHERE created_at < ?')->execute([$now - 3600]);
    }
    $st = $db->prepare('SELECT COUNT(*) FROM request_hits WHERE ip = ? AND created_at > ?');
    $st->execute([$ip, $now - cfg('rate_window')]);
    return (int) $st->fetchColumn() > cfg('rate_max');
}

// ============================================================ Guard utama

function has_valid_session(): bool
{
    return session_user() !== null;
}

function handle_sqli_violation(string $ip, string $rule, string $field, string $value): void
{
    $logId = log_threat('SQL Injection', $rule, 'TERBLOKIR', 'signature', "$field = $value");

    $st = db()->prepare("SELECT COUNT(*) FROM security_logs WHERE ip = ? AND category = 'SQL Injection' AND created_at > ?");
    $st->execute([$ip, time() - cfg('violation_window')]);
    $recent = (int) $st->fetchColumn();

    if ($recent >= cfg('violation_threshold') && active_block('ip', $ip, 'all') === null) {
        $bid = create_block('ip', $ip, 'Payload SQL Injection berulang', 'all', cfg('block_duration'));
        db()->prepare("UPDATE security_logs SET action = 'IP DIBLOKIR', block_id = ? WHERE id = ?")->execute([$bid, $logId]);
    }
}

function handle_rate_limit(string $ip): void
{
    // Catat paling banyak 1x per menit per IP supaya log tidak banjir.
    $st = db()->prepare("SELECT COUNT(*) FROM security_logs WHERE ip = ? AND category = 'Rate Limit' AND created_at > ?");
    $st->execute([$ip, time() - 60]);
    if ((int) $st->fetchColumn() === 0) {
        log_threat('Rate Limit', 'request_flood', 'DIBATASI', 'rate_limiter',
                   'Melebihi ' . cfg('rate_max') . ' request/' . cfg('rate_window') . ' detik');
    }
}

function idps_guard(): void
{
    $ip = client_ip();
    if (in_array($ip, cfg('whitelist_ips'), true)) {
        return;
    }

    // 1) IP diblokir? (sesi login yang sah tidak ikut terkunci supaya admin tetap bisa memulihkan)
    $block = active_block('ip', $ip, 'all');
    if ($block !== null && !has_valid_session()) {
        deny(403, 'IP_BLOCKED', 'IP Anda diblokir sementara oleh sistem IDPS.', (int) $block['expires_at'] - time());
    }

    // 2) Rate limit
    if (rate_limited($ip)) {
        handle_rate_limit($ip);
        deny(429, 'RATE_LIMITED', 'Terlalu banyak request. Coba lagi sebentar.', cfg('rate_window'));
    }

    // 3) Signature SQL Injection
    foreach (collect_inputs() as $field => $value) {
        $rule = detect_sqli($value);
        if ($rule !== null) {
            handle_sqli_violation($ip, $rule, $field, $value);
            deny(403, 'THREAT_BLOCKED', 'Aktivitas Berbahaya Terdeteksi! Sistem IDPS memblokir request Anda.');
        }
    }
}

// ============================================================ Brute force

function record_attempt(string $ip, string $username, bool $ok): void
{
    $st = db()->prepare('INSERT INTO login_attempts (created_at, ip, username, success) VALUES (?,?,?,?)');
    $st->execute([time(), $ip, mb_substr($username, 0, 100), $ok ? 1 : 0]);
}

/** @return array{0:int,1:int} [jumlah gagal, waktu gagal terakhir] untuk IP dalam jendela waktu */
function failures_by_ip(string $ip): array
{
    $st = db()->prepare('SELECT COUNT(*) AS n, COALESCE(MAX(created_at),0) AS last FROM login_attempts WHERE ip = ? AND success = 0 AND created_at > ?');
    $st->execute([$ip, time() - cfg('login_window')]);
    $r = $st->fetch();
    return [(int) $r['n'], (int) $r['last']];
}

function failures_by_user(string $username): int
{
    $st = db()->prepare('SELECT COUNT(*) FROM login_attempts WHERE username = ? AND success = 0 AND created_at > ?');
    $st->execute([$username, time() - cfg('login_window')]);
    return (int) $st->fetchColumn();
}

function clear_failures(string $ip, string $username): void
{
    db()->prepare('DELETE FROM login_attempts WHERE ip = ? AND username = ? AND success = 0')->execute([$ip, $username]);
}

/**
 * Dipanggil setelah login GAGAL. Mengunci akun / IP bila ambang terlampaui.
 * @return int|null detik sisa kunci jika baru saja terkunci, selain itu null
 */
function evaluate_lockout(string $ip, string $username): ?int
{
    $max = cfg('login_max_fail');
    [$ipFails] = failures_by_ip($ip);
    $userFails = failures_by_user($username);
    $blockId = null;

    if ($userFails >= $max && active_block('account', $username) === null) {
        $blockId = create_block('account', $username, 'Brute force: percobaan login gagal berulang', 'login', cfg('lockout_duration'));
    }
    if ($ipFails >= $max && active_block('ip', $ip, 'login') === null) {
        $bid = create_block('ip', $ip, 'Brute force: percobaan login gagal berulang', 'login', cfg('lockout_duration'));
        $blockId = $blockId ?? $bid;
    }
    if ($blockId !== null) {
        log_threat('Brute Force', 'login_failures_exceeded', 'ACCOUNT LOCKOUT', 'rate_limiter',
                   "username=$username, gagal=" . max($ipFails, $userFails) . " dalam " . (cfg('login_window') / 60) . " menit",
                   $username, $blockId);
        return cfg('lockout_duration');
    }
    return null;
}
