-- ============================================================
-- DATABASE: auth_sha256
-- Implementasi Sistem Autentikasi SHA-256 + Salt
-- ============================================================

CREATE DATABASE IF NOT EXISTS auth_sha256
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE auth_sha256;

-- ============================================================
-- TABLE: users
-- ============================================================
CREATE TABLE IF NOT EXISTS users (
    id            INT UNSIGNED    NOT NULL AUTO_INCREMENT,
    username      VARCHAR(20)     NULL     DEFAULT NULL COMMENT 'Format: [YYYY][0001] — dibuat setelah OTP verified',
    full_name     VARCHAR(100)    NOT NULL,
    email         VARCHAR(150)    NOT NULL,
    phone         VARCHAR(20)     NOT NULL,
    address       TEXT            NOT NULL,
    password_hash VARCHAR(64)     NOT NULL COMMENT 'SHA-256 hex digest',
    salt          VARCHAR(64)     NOT NULL COMMENT 'Random salt (secrets.token_hex(32))',
    role          ENUM('owner','member')                      NOT NULL DEFAULT 'member',
    status        ENUM('pending','approved','rejected','revoked') NOT NULL DEFAULT 'pending',
    failed_attempts TINYINT UNSIGNED NOT NULL DEFAULT 0,
    lock_until    DATETIME        NULL     DEFAULT NULL,
    created_at    DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at    DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

    PRIMARY KEY (id),
    UNIQUE KEY uq_users_email    (email),
    UNIQUE KEY uq_users_username (username),
    INDEX  idx_users_status      (status),
    INDEX  idx_users_role        (role)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================================
-- TABLE: otp_akses
-- ============================================================
CREATE TABLE IF NOT EXISTS otp_akses (
    id         INT UNSIGNED NOT NULL AUTO_INCREMENT,
    user_id    INT UNSIGNED NOT NULL,
    otp_code   CHAR(6)      NOT NULL,
    is_used    TINYINT(1)   NOT NULL DEFAULT 0,
    created_at DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    used_at    DATETIME     NULL     DEFAULT NULL,

    PRIMARY KEY (id),
    CONSTRAINT fk_otp_user FOREIGN KEY (user_id)
        REFERENCES users (id)
        ON DELETE CASCADE
        ON UPDATE CASCADE,
    INDEX idx_otp_user_id   (user_id),
    INDEX idx_otp_is_used   (is_used),
    INDEX idx_otp_created   (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================================
-- TABLE: audit_log
-- ============================================================
CREATE TABLE IF NOT EXISTS audit_log (
    id          INT UNSIGNED NOT NULL AUTO_INCREMENT,
    user_id     INT UNSIGNED NULL     DEFAULT NULL COMMENT 'NULL = sistem/anonymous',
    action      VARCHAR(50)  NOT NULL,
    description TEXT         NULL,
    ip_address  VARCHAR(45)  NULL     DEFAULT NULL,
    user_agent  VARCHAR(255) NULL     DEFAULT NULL,
    created_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,

    PRIMARY KEY (id),
    CONSTRAINT fk_audit_user FOREIGN KEY (user_id)
        REFERENCES users (id)
        ON DELETE SET NULL
        ON UPDATE CASCADE,
    INDEX idx_audit_user_id  (user_id),
    INDEX idx_audit_action   (action),
    INDEX idx_audit_created  (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
