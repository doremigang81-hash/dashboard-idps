<?php
declare(strict_types=1);
require __DIR__ . '/../../lib/bootstrap.php';

require_auth();

$limit = min(200, max(1, (int) ($_GET['limit'] ?? 50)));
$st = db()->prepare(
    'SELECT id, created_at, ip, category, rule, endpoint, method, payload, target, action, engine, status
     FROM security_logs ORDER BY id DESC LIMIT ?'
);
$st->bindValue(1, $limit, PDO::PARAM_INT);
$st->execute();

$engineLabel = ['signature' => 'Signature Engine', 'rate_limiter' => 'Rate Limiter'];
$logs = array_map(static fn(array $r): array => [
    'id'          => (int) $r['id'],
    'waktu'       => date('H:i:s', (int) $r['created_at']),
    'tanggal'     => date('Y-m-d', (int) $r['created_at']),
    'ip'          => $r['ip'],
    'klasifikasi' => $r['category'],
    'aturan'      => $r['rule'],
    'endpoint'    => $r['endpoint'],
    'method'      => $r['method'],
    'payload'     => $r['payload'],
    'target'      => $r['target'],
    'tindakan'    => $r['action'],
    'mesin'       => $engineLabel[$r['engine']] ?? $r['engine'],
    'status'      => $r['status'],
], $st->fetchAll());

json_out(['logs' => $logs]);
