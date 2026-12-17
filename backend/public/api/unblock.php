<?php
declare(strict_types=1);
require __DIR__ . '/../../lib/bootstrap.php';

$admin = require_role('admin');   // hanya Administrator yang boleh memulihkan
require_method('POST');
$in = json_body();

$logId  = (int) ($in['log_id'] ?? 0);
$reason = trim((string) ($in['reason'] ?? ''));
if ($logId <= 0 || mb_strlen($reason) < 5) {
    json_out(['error' => 'INVALID_INPUT', 'message' => 'log_id dan alasan pemulihan (min. 5 karakter) wajib diisi.'], 422);
}

$db = db();
$st = $db->prepare('SELECT * FROM security_logs WHERE id = ?');
$st->execute([$logId]);
$log = $st->fetch();
if (!$log) {
    json_out(['error' => 'NOT_FOUND', 'message' => 'Log tidak ditemukan.'], 404);
}

$db->beginTransaction();
$rel = $db->prepare(
    "UPDATE blocks SET released_at = ?, released_by = ?, release_reason = ?
     WHERE released_at IS NULL AND ((kind = 'ip' AND target = ?) OR (kind = 'account' AND target = ?))"
);
$rel->execute([time(), $admin['username'], $reason, $log['ip'], (string) ($log['target'] ?? '')]);
$released = $rel->rowCount();

$db->prepare("UPDATE security_logs SET status = 'dipulihkan' WHERE id = ? OR (block_id IS NOT NULL AND block_id = ?)")
   ->execute([$logId, $log['block_id']]);

audit_log($admin['full_name'], "Memulihkan blokir host {$log['ip']}" .
          ($log['target'] ? " / akun {$log['target']}" : '') . ". Alasan: $reason");
$db->commit();

json_out(['ok' => true, 'blokir_dibuka' => $released]);
