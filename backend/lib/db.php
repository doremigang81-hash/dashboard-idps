<?php
declare(strict_types=1);

require_once __DIR__ . '/config.php';

function db(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }
    $c = config()['db'];

    if ($c['driver'] === 'sqlite') {
        $pdo = new PDO('sqlite:' . $c['sqlite_path']);
        $pdo->exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;');
    } else {
        $dsn = sprintf('mysql:host=%s;dbname=%s;charset=utf8mb4', $c['host'], $c['name']);
        $pdo = new PDO($dsn, $c['user'], $c['pass']);
    }
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
    $pdo->setAttribute(PDO::ATTR_EMULATE_PREPARES, false);
    return $pdo;
}

/**
 * Daftar statement DDL. Waktu disimpan sebagai unix timestamp (INT) supaya
 * perhitungan jendela waktu identik di MySQL maupun SQLite.
 */
function schema_sql(string $driver): array
{
    $pk = $driver === 'mysql' ? 'INT AUTO_INCREMENT PRIMARY KEY' : 'INTEGER PRIMARY KEY AUTOINCREMENT';

    $tables = [
        'users' => [[
            "id $pk",
            "nip VARCHAR(32) NOT NULL DEFAULT '-'",
            "full_name VARCHAR(100) NOT NULL",
            "username VARCHAR(50) NOT NULL UNIQUE",
            "password_hash VARCHAR(255) NOT NULL",
            "role VARCHAR(20) NOT NULL DEFAULT 'operator'",
            "status VARCHAR(20) NOT NULL DEFAULT 'aktif'",
            "created_at INT NOT NULL",
        ], []],

        'security_logs' => [[
            "id $pk",
            "created_at INT NOT NULL",
            "ip VARCHAR(45) NOT NULL",
            "category VARCHAR(30) NOT NULL",          // SQL Injection | Brute Force | Rate Limit
            "rule VARCHAR(60) NOT NULL",              // nama aturan yang cocok (bukti forensik)
            "endpoint VARCHAR(255) NOT NULL",
            "method VARCHAR(10) NOT NULL",
            "payload TEXT",
            "target VARCHAR(100) DEFAULT NULL",       // username yang diserang (brute force)
            "action VARCHAR(30) NOT NULL",            // TERBLOKIR | IP DIBLOKIR | ACCOUNT LOCKOUT | DIBATASI
            "engine VARCHAR(30) NOT NULL",            // signature | rate_limiter
            "block_id INT DEFAULT NULL",
            "status VARCHAR(20) NOT NULL DEFAULT 'aktif'", // aktif | dipulihkan
        ], ['idx_logs_time' => 'created_at', 'idx_logs_ip' => 'ip, created_at']],

        'login_attempts' => [[
            "id $pk",
            "created_at INT NOT NULL",
            "ip VARCHAR(45) NOT NULL",
            "username VARCHAR(100) NOT NULL",
            "success TINYINT NOT NULL DEFAULT 0",
        ], ['idx_att_ip' => 'ip, success, created_at', 'idx_att_user' => 'username, success, created_at']],

        'blocks' => [[
            "id $pk",
            "kind VARCHAR(10) NOT NULL",              // ip | account
            "target VARCHAR(100) NOT NULL",
            "scope VARCHAR(10) NOT NULL DEFAULT 'all'", // all (semua endpoint) | login
            "reason VARCHAR(120) NOT NULL",
            "created_at INT NOT NULL",
            "expires_at INT NOT NULL",
            "released_at INT DEFAULT NULL",
            "released_by VARCHAR(100) DEFAULT NULL",
            "release_reason VARCHAR(255) DEFAULT NULL",
        ], ['idx_blocks_target' => 'kind, target, expires_at']],

        'request_hits' => [[
            "id $pk",
            "ip VARCHAR(45) NOT NULL",
            "created_at INT NOT NULL",
        ], ['idx_hits_ip' => 'ip, created_at']],

        'audit_logs' => [[
            "id $pk",
            "created_at INT NOT NULL",
            "actor VARCHAR(100) NOT NULL",
            "message VARCHAR(500) NOT NULL",
        ], ['idx_audit_time' => 'created_at']],

        'firewall_rules' => [[
            "id $pk",
            "name VARCHAR(100) NOT NULL",
            "port VARCHAR(30) NOT NULL",
            "protocol VARCHAR(10) NOT NULL",
            "action VARCHAR(30) NOT NULL",
            "status VARCHAR(20) NOT NULL DEFAULT 'aktif'",
        ], []],
    ];

    $out = [];
    foreach ($tables as $name => [$cols, $indexes]) {
        $defs = $cols;
        if ($driver === 'mysql') {
            foreach ($indexes as $iname => $icols) {
                $defs[] = "INDEX $iname ($icols)";
            }
            $out[] = "CREATE TABLE IF NOT EXISTS $name (\n  " . implode(",\n  ", $defs)
                   . "\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4";
        } else {
            $out[] = "CREATE TABLE IF NOT EXISTS $name (\n  " . implode(",\n  ", $defs) . "\n)";
            foreach ($indexes as $iname => $icols) {
                $out[] = "CREATE INDEX IF NOT EXISTS $iname ON $name ($icols)";
            }
        }
    }
    return $out;
}

function migrate(): void
{
    $driver = config()['db']['driver'];
    foreach (schema_sql($driver) as $sql) {
        db()->exec($sql);
    }
}
