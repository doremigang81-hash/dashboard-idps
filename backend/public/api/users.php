<?php
declare(strict_types=1);
require __DIR__ . '/../../lib/bootstrap.php';

require_role('admin');

$rows = db()->query('SELECT nip, full_name, username, role, status FROM users ORDER BY id')->fetchAll();
json_out(['users' => array_map(static fn(array $r): array => [
    'nip'      => $r['nip'],
    'nama'     => $r['full_name'],
    'username' => $r['username'],
    'peran'    => $r['role'] === 'admin' ? 'Admin' : 'Operator',
    'status'   => ucfirst($r['status']),
], $rows)]);
