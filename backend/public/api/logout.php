<?php
declare(strict_types=1);
require __DIR__ . '/../../lib/bootstrap.php';

require_method('POST');
$u = session_user();
if ($u !== null) {
    audit_log($u['full_name'], 'Keluar dari konsol (sesi diakhiri).');
}
start_session();
$_SESSION = [];
session_destroy();
setcookie('idps_sid', '', ['expires' => time() - 3600, 'path' => '/', 'httponly' => true, 'samesite' => 'Lax']);
json_out(['ok' => true]);
