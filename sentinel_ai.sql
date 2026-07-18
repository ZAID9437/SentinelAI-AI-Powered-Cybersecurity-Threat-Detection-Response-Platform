-- SENTINEL AI - MySQL Database Schema
-- Compatible with phpMyAdmin and standard MySQL 5.7+ / 8.0+

CREATE DATABASE IF NOT EXISTS `sentinel_ai` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE `sentinel_ai`;

-- --------------------------------------------------------
-- Table: roles
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `roles` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `name` VARCHAR(50) NOT NULL UNIQUE,
  `description` VARCHAR(255) NULL,
  `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- Table: users
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `users` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `username` VARCHAR(50) NOT NULL UNIQUE,
  `email` VARCHAR(100) NOT NULL UNIQUE,
  `password_hash` VARCHAR(255) NOT NULL,
  `role_id` INT NOT NULL,
  `last_login_at` TIMESTAMP NULL DEFAULT NULL,
  `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  FOREIGN KEY (`role_id`) REFERENCES `roles` (`id`) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- Table: admins
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `admins` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `user_id` INT NOT NULL UNIQUE,
  `department` VARCHAR(100) NOT NULL,
  `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- Table: threat_categories
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `threat_categories` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `name` VARCHAR(100) NOT NULL UNIQUE,
  `description` TEXT NULL,
  `severity_level` ENUM('safe', 'low', 'medium', 'high', 'critical') DEFAULT 'low',
  `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- Table: threat_scans
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `threat_scans` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `user_id` INT NOT NULL,
  `scan_type` ENUM('url', 'email', 'file') NOT NULL,
  `scan_target` TEXT NOT NULL,
  `threat_score` INT NOT NULL DEFAULT 0,
  `risk_level` ENUM('safe', 'low', 'medium', 'high', 'critical') DEFAULT 'safe',
  `threat_category_id` INT NOT NULL,
  `details` TEXT NULL,
  `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE,
  FOREIGN KEY (`threat_category_id`) REFERENCES `threat_categories` (`id`) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- Table: threat_reports
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `threat_reports` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `scan_id` INT NOT NULL UNIQUE,
  `title` VARCHAR(255) NOT NULL,
  `description` TEXT NOT NULL,
  `ai_explanation` TEXT NOT NULL,
  `recommendations` TEXT NOT NULL,
  `status` ENUM('open', 'in_progress', 'resolved', 'ignored') DEFAULT 'open',
  `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  FOREIGN KEY (`scan_id`) REFERENCES `threat_scans` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- Table: scan_history
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `scan_history` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `user_id` INT NOT NULL,
  `scan_id` INT NOT NULL,
  `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE,
  FOREIGN KEY (`scan_id`) REFERENCES `threat_scans` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- Table: activity_logs
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `activity_logs` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `user_id` INT NULL,
  `action` VARCHAR(255) NOT NULL,
  `ip_address` VARCHAR(45) NULL,
  `details` TEXT NULL,
  `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- Table: notifications
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `notifications` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `user_id` INT NOT NULL,
  `title` VARCHAR(150) NOT NULL,
  `message` TEXT NOT NULL,
  `is_read` BOOLEAN DEFAULT FALSE,
  `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- Table: ai_models
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `ai_models` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `name` VARCHAR(100) NOT NULL,
  `version` VARCHAR(20) NOT NULL,
  `accuracy` FLOAT NOT NULL,
  `status` ENUM('active', 'inactive') DEFAULT 'inactive',
  `trained_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- Table: settings
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `settings` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `name` VARCHAR(100) NOT NULL UNIQUE,
  `value` TEXT NOT NULL,
  `description` VARCHAR(255) NULL,
  `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- Table: login_history
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `login_history` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `user_id` INT NOT NULL,
  `ip_address` VARCHAR(45) NULL,
  `browser` VARCHAR(150) NULL,
  `login_status` BOOLEAN DEFAULT TRUE,
  `login_time` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- INDEXES FOR PERFORMANCE OPTIMIZATION
-- --------------------------------------------------------
CREATE INDEX idx_users_role ON `users`(`role_id`);
CREATE INDEX idx_threat_scans_user ON `threat_scans`(`user_id`);
CREATE INDEX idx_threat_scans_category ON `threat_scans`(`threat_category_id`);
CREATE INDEX idx_threat_scans_type ON `threat_scans`(`scan_type`);
CREATE INDEX idx_threat_reports_scan ON `threat_reports`(`scan_id`);
CREATE INDEX idx_activity_logs_user ON `activity_logs`(`user_id`);
CREATE INDEX idx_notifications_user ON `notifications`(`user_id`, `is_read`);

-- --------------------------------------------------------
-- SEED DATA
-- --------------------------------------------------------

-- Insert Roles
INSERT INTO `roles` (`id`, `name`, `description`) VALUES
(1, 'Super Admin', 'Full control over the platform and system settings.'),
(2, 'Admin', 'Manage security scans, users, view analytics, reports, and AI model health.'),
(3, 'User', 'Standard client account. Access to scanners, scan history, reports, and notifications.');

-- Insert Users
-- Passwords:
-- superadmin: SuperAdmin@123 -> $2b$12$k./VRF7uOFQ.z/0raR9cZO45OUZM0VeM.z76FcLrwhRamsvissnUS
-- admin: Admin@123 -> $2b$12$YQuquZtPywgSsX6L.QsZTeNf2isRTMo6wOUy6potkOKSRFy743L96
-- user: User@123 -> $2b$12$BsSmv.s2ehrZEL52nr0Z1Oy0zZsW9FW5afEPxdNE0IvEivhYsfKzm
INSERT INTO `users` (`id`, `username`, `email`, `password_hash`, `role_id`) VALUES
(1, 'superadmin', 'superadmin@sentinelai.com', '$2b$12$k./VRF7uOFQ.z/0raR9cZO45OUZM0VeM.z76FcLrwhRamsvissnUS', 1),
(2, 'admin', 'admin@sentinelai.com', '$2b$12$YQuquZtPywgSsX6L.QsZTeNf2isRTMo6wOUy6potkOKSRFy743L96', 2),
(3, 'user', 'user@sentinelai.com', '$2b$12$BsSmv.s2ehrZEL52nr0Z1Oy0zZsW9FW5afEPxdNE0IvEivhYsfKzm', 3);

-- Insert Admins Mapping
INSERT INTO `admins` (`user_id`, `department`) VALUES
(1, 'Cyber Operations Center'),
(2, 'Threat Intelligence Unit');

-- Insert Threat Categories
INSERT INTO `threat_categories` (`id`, `name`, `description`, `severity_level`) VALUES
(1, 'Safe', 'No indicators of compromise or threats detected.', 'safe'),
(2, 'Phishing Website', 'Fake website mimicking standard login pages, banking sites, or services to steal credentials.', 'high'),
(3, 'Phishing Email', 'Deceptive emails requesting user actions, logins, payments, or revealing sensitive data.', 'medium'),
(4, 'Malicious Executable / Malware', 'Executables or script files containing patterns representing malware, trojans, ransomware, or spyware.', 'critical'),
(5, 'Brute Force Attack', 'High-frequency invalid authentication attempts simulating security logs indicators.', 'medium'),
(6, 'Data Exfiltration Anomaly', 'Unusual high volume egress network traffic representing suspicious data exfiltration.', 'critical');

-- Insert AI Models
INSERT INTO `ai_models` (`name`, `version`, `accuracy`, `status`) VALUES
('Phishing URL Classifier (Logistic Regression)', 'v1.0.0', 0.942, 'active'),
('Email Phishing Classifier (Naive Bayes)', 'v1.0.0', 0.965, 'active'),
('File Malware Detector (Random Forest Simulator)', 'v1.0.0', 0.910, 'active');

-- Insert Settings
INSERT INTO `settings` (`name`, `value`, `description`) VALUES
('mfa_enabled', 'false', 'Enforce multi-factor authentication for admin accounts.'),
('threat_score_threshold', '70', 'Score threshold above which automatic containment playbooks are executed.'),
('scan_rate_limit_per_min', '60', 'Maximum scans permitted per user session per minute.'),
('notification_email_alerts', 'true', 'Send real-time threat notifications to security administrator emails.'),
('auto_quarantine_files', 'true', 'Automatically quarantine critical threat files upon detection.');

-- Insert Activity Logs
INSERT INTO `activity_logs` (`user_id`, `action`, `ip_address`, `details`) VALUES
(1, 'User Login', '127.0.0.1', 'Logged into Super Admin console.'),
(2, 'Model Retraining', '127.0.0.1', 'Retrained Email Phishing Classifier (Naive Bayes) v1.0.0.'),
(3, 'File Scan', '192.168.1.15', 'Scanned invoice_attachment.exe. Threat detected.');

-- Insert Notifications
INSERT INTO `notifications` (`user_id`, `title`, `message`, `is_read`) VALUES
(1, 'Critical Threat Blocked', 'Data Exfiltration Anomaly detected on Server IP: 10.0.0.15. Automatic containment block applied.', FALSE),
(2, 'New Scan Activity', 'User "user" scanned URL: http://paypal-verify-account.com. Classified as high risk.', FALSE),
(3, 'Scan Result Available', 'Your URL scan for "http://my-safe-google.com" is complete. Risk level: SAFE.', TRUE);
