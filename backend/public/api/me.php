<?php
declare(strict_types=1);
require __DIR__ . '/../../lib/bootstrap.php';

$u = require_auth();
json_out(['user' => ['username' => $u['username'], 'full_name' => $u['full_name'], 'role' => $u['role']]]);
