<?php
declare(strict_types=1);
// Pemulihan darurat via CLI: php bin/unblock.php --all | <ip-atau-username>
require __DIR__ . '/../lib/config.php';
require __DIR__ . '/../lib/db.php';
$t = $argv[1] ?? '';
if ($t === '') { fwrite(STDERR, "Pemakaian: php bin/unblock.php --all | <ip|username>\n"); exit(1); }
$db = db();
if ($t === '--all') $st = $db->prepare("UPDATE blocks SET released_at=?, released_by='cli', release_reason='unblock CLI' WHERE released_at IS NULL");
else { $st = $db->prepare("UPDATE blocks SET released_at=?, released_by='cli', release_reason='unblock CLI' WHERE released_at IS NULL AND target=?"); }
$t === '--all' ? $st->execute([time()]) : $st->execute([time(), strtolower($t)]);
echo $st->rowCount() . " blokir dibuka.\n";
