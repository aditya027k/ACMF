-- Run this once as MySQL root/admin before deploying the application with least privileges.
-- Replace 'your-strong-app-db-password' with a strong unique password and set it in .env as MYSQL_PASSWORD.

CREATE DATABASE IF NOT EXISTS adaptive_context_db
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

CREATE USER IF NOT EXISTS 'acmf_app'@'127.0.0.1'
    IDENTIFIED BY 'your-strong-app-db-password';

GRANT SELECT, INSERT, UPDATE, DELETE
    ON adaptive_context_db.*
    TO 'acmf_app'@'127.0.0.1';

FLUSH PRIVILEGES;
