<?php
declare(strict_types=1);
require __DIR__ . '/../lib/config.php';
require __DIR__ . '/../lib/db.php';
migrate();
$db = db();
if ((int) $db->query('SELECT COUNT(*) FROM users')->fetchColumn() > 0) { echo "Pengguna sudah ada, seed dilewati.\n"; exit; }
$accounts = [
    ['kepalasoc',   'Latifah',                 'admin'],
    ['stafbeacukai','Tim Analis Operator SOC', 'operator'],
];
$ins = $db->prepare('INSERT INTO users (nip, full_name, username, password_hash, role, status, created_at) VALUES (?,?,?,?,?,?,?)');
foreach ($accounts as [$u, $n, $r]) {
    $pw = $argv[1 + ($r === 'admin' ? 0 : 1)] ?? rtrim(strtr(base64_encode(random_bytes(9)), '+/', 'AB'), '=');
    $ins->execute(['-', $n, $u, password_hash($pw, PASSWORD_BCRYPT, ['cost' => 12]), $r, 'aktif', time()]);
    echo "Akun $u / $pw   (catat sekarang, tidak ditampilkan lagi)\n";
}
$fw = $db->prepare('INSERT INTO firewall_rules (name, port, protocol, action, status) VALUES (?,?,?,?,?)');
foreach ([['HTTP Web Server', '80', 'TCP', 'ALLOW', 'Aktif'], ['HTTPS Web Server', '443', 'TCP', 'ALLOW', 'Aktif'], ['Telnet Legacy', '23', 'TCP', 'BLOCK', 'Aktif']] as $r) $fw->execute($r);
$db->prepare('INSERT INTO audit_logs (created_at, actor, message) VALUES (?,?,?)')
   ->execute([time(), 'Sistem', 'Inisialisasi: kata sandi disimpan dengan hashing bcrypt.']);
echo "Seed selesai.\n";
