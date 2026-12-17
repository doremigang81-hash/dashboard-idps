<?php
declare(strict_types=1);
require __DIR__ . '/../lib/config.php';
require __DIR__ . '/../lib/db.php';
migrate();
echo "Migrasi selesai (driver: " . cfg('db')['driver'] . ")\n";
