CREATE DATABASE IF NOT EXISTS cyberpy_audit_db
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE cyberpy_audit_db;

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(63) NOT NULL UNIQUE,
    email VARCHAR(127) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS scans (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    type VARCHAR(63) NOT NULL,
    target VARCHAR(127) NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scan_hosts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    scan_id INT NOT NULL,
    ip VARCHAR(63),
    hostname VARCHAR(255),
    status VARCHAR(31),
    mac VARCHAR(63),
    vendor VARCHAR(127),
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scan_ports (
    id INT AUTO_INCREMENT PRIMARY KEY,
    scan_id INT NOT NULL,
    host VARCHAR(63),
    port INT,
    proto VARCHAR(15),
    state VARCHAR(31),
    service VARCHAR(63),
    version VARCHAR(127),
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scan_vulns (
    id INT AUTO_INCREMENT PRIMARY KEY,
    scan_id INT NOT NULL,
    cve VARCHAR(127),
    host VARCHAR(127),
    details TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);