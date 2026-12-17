<?php
declare(strict_types=1);
require __DIR__ . '/../../lib/bootstrap.php';

require_auth();

$counts = ['SQL Injection' => 0, 'Brute Force' => 0, 'Rate Limit' => 0];
foreach (db()->query('SELECT category, COUNT(*) AS n FROM security_logs GROUP BY category') as $r) {
    $counts[$r['category']] = (int) $r['n'];
}
$activeBlocks = (int) db()->query(
    'SELECT COUNT(*) FROM blocks WHERE released_at IS NULL AND expires_at > ' . time()
)->fetchColumn();

json_out([
    'total_dicegah' => $counts['SQL Injection'] + $counts['Brute Force'],
    'sql_injection' => $counts['SQL Injection'],
    'brute_force'   => $counts['Brute Force'],
    'rate_limit'    => $counts['Rate Limit'],
    'blokir_aktif'  => $activeBlocks,
    'server_time'   => date('c'),
]);
