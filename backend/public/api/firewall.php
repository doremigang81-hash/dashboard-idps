<?php
declare(strict_types=1);
require __DIR__ . '/../../lib/bootstrap.php';

require_auth();

// Daftar kebijakan port. CATATAN: ini catatan kebijakan; penegakannya di level port dilakukan
// oleh firewall sistem operasi (ufw/iptables), bukan oleh PHP. Blokir IP dinamis ada di tabel `blocks`.
$rules = db()->query('SELECT name, port, protocol, action, status FROM firewall_rules ORDER BY id')->fetchAll();

$blocks = db()->query(
    'SELECT kind, target, scope, reason, expires_at FROM blocks
     WHERE released_at IS NULL AND expires_at > ' . time() . ' ORDER BY id DESC LIMIT 50'
)->fetchAll();

json_out([
    'rules'        => $rules,
    'blokir_aktif' => array_map(static fn(array $b): array => $b + ['sisa_detik' => (int) $b['expires_at'] - time()], $blocks),
]);
