<?php
declare(strict_types=1);

/**
 * Di-include di paling atas SETIAP endpoint API.
 * Guard dijalankan otomatis di sini, jadi endpoint tidak bisa lupa memasangnya.
 */
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/http.php';
require_once __DIR__ . '/idps.php';

date_default_timezone_set(cfg('timezone'));

set_exception_handler(function (Throwable $e): void {
    error_log('[idps] ' . $e);
    json_out(['error' => 'SERVER_ERROR', 'message' => 'Terjadi kesalahan pada server.'], 500);
});

send_security_headers();
handle_cors();   // OPTIONS berhenti di sini
idps_guard();    // <-- inti pertahanan
