CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  nip VARCHAR(32) NOT NULL DEFAULT '-',
  full_name VARCHAR(100) NOT NULL,
  username VARCHAR(50) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  role VARCHAR(20) NOT NULL DEFAULT 'operator',
  status VARCHAR(20) NOT NULL DEFAULT 'aktif',
  created_at INT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS security_logs (
  id INT AUTO_INCREMENT PRIMARY KEY,
  created_at INT NOT NULL,
  ip VARCHAR(45) NOT NULL,
  category VARCHAR(30) NOT NULL,
  rule VARCHAR(60) NOT NULL,
  endpoint VARCHAR(255) NOT NULL,
  method VARCHAR(10) NOT NULL,
  payload TEXT,
  target VARCHAR(100) DEFAULT NULL,
  action VARCHAR(30) NOT NULL,
  engine VARCHAR(30) NOT NULL,
  block_id INT DEFAULT NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'aktif',
  INDEX idx_logs_time (created_at),
  INDEX idx_logs_ip (ip, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS login_attempts (
  id INT AUTO_INCREMENT PRIMARY KEY,
  created_at INT NOT NULL,
  ip VARCHAR(45) NOT NULL,
  username VARCHAR(100) NOT NULL,
  success TINYINT NOT NULL DEFAULT 0,
  INDEX idx_att_ip (ip, success, created_at),
  INDEX idx_att_user (username, success, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS blocks (
  id INT AUTO_INCREMENT PRIMARY KEY,
  kind VARCHAR(10) NOT NULL,
  target VARCHAR(100) NOT NULL,
  scope VARCHAR(10) NOT NULL DEFAULT 'all',
  reason VARCHAR(120) NOT NULL,
  created_at INT NOT NULL,
  expires_at INT NOT NULL,
  released_at INT DEFAULT NULL,
  released_by VARCHAR(100) DEFAULT NULL,
  release_reason VARCHAR(255) DEFAULT NULL,
  INDEX idx_blocks_target (kind, target, expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS request_hits (
  id INT AUTO_INCREMENT PRIMARY KEY,
  ip VARCHAR(45) NOT NULL,
  created_at INT NOT NULL,
  INDEX idx_hits_ip (ip, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS audit_logs (
  id INT AUTO_INCREMENT PRIMARY KEY,
  created_at INT NOT NULL,
  actor VARCHAR(100) NOT NULL,
  message VARCHAR(500) NOT NULL,
  INDEX idx_audit_time (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS firewall_rules (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(100) NOT NULL,
  port VARCHAR(30) NOT NULL,
  protocol VARCHAR(10) NOT NULL,
  action VARCHAR(30) NOT NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'aktif'
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
