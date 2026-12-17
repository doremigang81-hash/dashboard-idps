<?php
declare(strict_types=1);

/**
 * Pasang guard ke APLIKASI PHP LAIN (misalnya sistem absensi) tanpa mengubah kodenya.
 *
 * Apache (.htaccess):   php_value auto_prepend_file "/path/ke/idps-backend/lib/guard_prepend.php"
 * Nginx + PHP-FPM:      fastcgi_param PHP_VALUE "auto_prepend_file=/path/ke/idps-backend/lib/guard_prepend.php";
 *
 * Setelah itu setiap request ke aplikasi itu diperiksa dulu oleh IDPS sebelum file PHP-nya jalan.
 */
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/http.php';
require_once __DIR__ . '/idps.php';

date_default_timezone_set(cfg('timezone'));
idps_guard();
