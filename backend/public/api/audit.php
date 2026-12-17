<?php
declare(strict_types=1);
require __DIR__ . '/../../lib/bootstrap.php';

require_auth();

$rows = db()->query('SELECT created_at, actor, message FROM audit_logs ORDER BY id DESC LIMIT 30')->fetchAll();
json_out(['audit' => array_map(static fn(array $r): array => [
    'waktu'  => date('H:i:s', (int) $r['created_at']),
    'aktor'  => $r['actor'],
    'pesan'  => $r['message'],
], $rows)]);
