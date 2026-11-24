CREATE TABLE `activity_log` (
  `log_id` int NOT NULL AUTO_INCREMENT,
  `category` varchar(20) NOT NULL,
  `action` varchar(40) NOT NULL,
  `actor_type` varchar(10) DEFAULT NULL,
  `actor_id` int DEFAULT NULL,
  `actor_name` varchar(150) DEFAULT NULL,
  `pharmacy_id` int DEFAULT NULL,
  `target_type` varchar(20) DEFAULT NULL,
  `target_id` int DEFAULT NULL,
  `detail` varchar(500) DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`log_id`),
  KEY `created` (`created_at`),
  KEY `category_created` (`category`,`created_at`),
  KEY `pharmacy_created` (`pharmacy_id`,`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `admins` (
  `admin_id` int NOT NULL AUTO_INCREMENT,
  `username` varchar(50) NOT NULL,
  `password_hash` varchar(255) NOT NULL,
  `created_at` timestamp NULL DEFAULT CURRENT_TIMESTAMP,
  `email` varchar(150) DEFAULT NULL,
  `session_version` int NOT NULL DEFAULT '0',
  `full_name` varchar(150) DEFAULT NULL,
  `phone_number` varchar(30) DEFAULT NULL,
  PRIMARY KEY (`admin_id`),
  UNIQUE KEY `username` (`username`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `customers` (
  `customer_id` int NOT NULL AUTO_INCREMENT,
  `email` varchar(150) NOT NULL,
  `password_hash` varchar(255) NOT NULL,
  `full_name` varchar(150) DEFAULT NULL,
  `phone_number` varchar(30) DEFAULT NULL,
  `email_opt_in` tinyint(1) NOT NULL DEFAULT '0',
  `sms_opt_in` tinyint(1) NOT NULL DEFAULT '0',
  `created_at` timestamp NULL DEFAULT CURRENT_TIMESTAMP,
  `privacy_consent_at` datetime DEFAULT NULL,
  `session_version` int NOT NULL DEFAULT '0',
  `email_verified_at` datetime DEFAULT NULL,
  PRIMARY KEY (`customer_id`),
  UNIQUE KEY `email` (`email`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `email_verifications` (
  `verification_id` int NOT NULL AUTO_INCREMENT,
  `account_type` enum('customer','staff') NOT NULL,
  `account_id` int NOT NULL,
  `purpose` varchar(20) NOT NULL DEFAULT 'signup',
  `new_email` varchar(150) DEFAULT NULL,
  `token_hash` char(64) NOT NULL,
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `expires_at` datetime NOT NULL,
  `used_at` datetime DEFAULT NULL,
  PRIMARY KEY (`verification_id`),
  UNIQUE KEY `idx_token_hash` (`token_hash`),
  KEY `idx_account` (`account_type`,`account_id`,`purpose`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `favorites` (
  `customer_id` int NOT NULL,
  `pharmacy_id` int NOT NULL,
  `created_at` timestamp NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`customer_id`,`pharmacy_id`),
  KEY `pharmacy_id` (`pharmacy_id`),
  CONSTRAINT `favorites_ibfk_1` FOREIGN KEY (`customer_id`) REFERENCES `customers` (`customer_id`) ON DELETE CASCADE,
  CONSTRAINT `favorites_ibfk_2` FOREIGN KEY (`pharmacy_id`) REFERENCES `pharmacies` (`pharmacy_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `medicines` (
  `medicine_id` int NOT NULL AUTO_INCREMENT,
  `name` varchar(150) NOT NULL,
  `generic_name` varchar(150) DEFAULT NULL,
  `strength` varchar(50) DEFAULT NULL,
  `dosage_form` varchar(50) DEFAULT NULL,
  `description` text,
  `is_prescription` tinyint(1) NOT NULL DEFAULT '0',
  PRIMARY KEY (`medicine_id`),
  UNIQUE KEY `unique_medicine_name` (`name`),
  UNIQUE KEY `unique_medicine` (`name`,`generic_name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `notification_log` (
  `notification_id` int NOT NULL AUTO_INCREMENT,
  `customer_id` int NOT NULL,
  `pharmacy_id` int NOT NULL,
  `medicine_id` int NOT NULL,
  `channel` varchar(10) NOT NULL DEFAULT 'email',
  `sent_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`notification_id`),
  KEY `customer_id` (`customer_id`),
  KEY `pharmacy_id` (`pharmacy_id`),
  KEY `medicine_id` (`medicine_id`),
  CONSTRAINT `notification_log_ibfk_1` FOREIGN KEY (`customer_id`) REFERENCES `customers` (`customer_id`),
  CONSTRAINT `notification_log_ibfk_2` FOREIGN KEY (`pharmacy_id`) REFERENCES `pharmacies` (`pharmacy_id`),
  CONSTRAINT `notification_log_ibfk_3` FOREIGN KEY (`medicine_id`) REFERENCES `medicines` (`medicine_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `notification_subscriptions` (
  `customer_id` int NOT NULL,
  `pharmacy_id` int NOT NULL,
  `medicine_id` int NOT NULL,
  `created_at` timestamp NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`customer_id`,`pharmacy_id`,`medicine_id`),
  KEY `pharmacy_medicine` (`pharmacy_id`,`medicine_id`),
  KEY `sub_medicine` (`medicine_id`),
  CONSTRAINT `sub_customer` FOREIGN KEY (`customer_id`) REFERENCES `customers` (`customer_id`) ON DELETE CASCADE,
  CONSTRAINT `sub_medicine` FOREIGN KEY (`medicine_id`) REFERENCES `medicines` (`medicine_id`) ON DELETE CASCADE,
  CONSTRAINT `sub_pharmacy` FOREIGN KEY (`pharmacy_id`) REFERENCES `pharmacies` (`pharmacy_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `password_resets` (
  `reset_id` int NOT NULL AUTO_INCREMENT,
  `account_type` enum('customer','staff','admin') NOT NULL,
  `account_id` int NOT NULL,
  `token_hash` char(64) NOT NULL,
  `expires_at` datetime NOT NULL,
  `used_at` datetime DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`reset_id`),
  UNIQUE KEY `token_hash` (`token_hash`),
  KEY `account` (`account_type`,`account_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `pharmacies` (
  `pharmacy_id` int NOT NULL AUTO_INCREMENT,
  `name` varchar(150) NOT NULL,
  `address` varchar(255) NOT NULL,
  `latitude` decimal(9,6) DEFAULT NULL,
  `longitude` decimal(10,7) DEFAULT NULL,
  `opening_time` time DEFAULT NULL,
  `closing_time` time DEFAULT NULL,
  `contact_number` varchar(30) DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT CURRENT_TIMESTAMP,
  `is_verified` tinyint(1) NOT NULL DEFAULT '0',
  `is_deleted` tinyint(1) NOT NULL DEFAULT '0',
  `fda_license_number` varchar(100) DEFAULT NULL,
  `permit_photo` varchar(255) DEFAULT NULL,
  `description` text,
  `logo` varchar(255) DEFAULT NULL,
  `cover` varchar(255) DEFAULT NULL,
  `is_24h` tinyint(1) NOT NULL DEFAULT '0',
  `has_delivery` tinyint(1) NOT NULL DEFAULT '0',
  `senior_discount` tinyint(1) NOT NULL DEFAULT '0',
  `pwd_discount` tinyint(1) NOT NULL DEFAULT '0',
  `payment_methods` varchar(200) DEFAULT NULL,
  `rejection_reason` varchar(500) DEFAULT NULL,
  `email` varchar(255) DEFAULT NULL,
  `days_open` varchar(27) NOT NULL DEFAULT 'Mon,Tue,Wed,Thu,Fri,Sat,Sun',
  PRIMARY KEY (`pharmacy_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `pharmacy_medicines` (
  `pharmacy_id` int NOT NULL,
  `medicine_id` int NOT NULL,
  `stock_qty` int NOT NULL DEFAULT '0',
  `last_updated` timestamp NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`pharmacy_id`,`medicine_id`),
  KEY `medicine_id` (`medicine_id`),
  CONSTRAINT `pharmacy_medicines_ibfk_1` FOREIGN KEY (`pharmacy_id`) REFERENCES `pharmacies` (`pharmacy_id`),
  CONSTRAINT `pharmacy_medicines_ibfk_2` FOREIGN KEY (`medicine_id`) REFERENCES `medicines` (`medicine_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `pharmacy_photos` (
  `photo_id` int NOT NULL AUTO_INCREMENT,
  `pharmacy_id` int NOT NULL,
  `filename` varchar(255) NOT NULL,
  `created_at` timestamp NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`photo_id`),
  KEY `pharmacy_id` (`pharmacy_id`),
  CONSTRAINT `pharmacy_photos_ibfk_1` FOREIGN KEY (`pharmacy_id`) REFERENCES `pharmacies` (`pharmacy_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `pharmacy_users` (
  `user_id` int NOT NULL AUTO_INCREMENT,
  `pharmacy_id` int NOT NULL,
  `username` varchar(50) NOT NULL,
  `password_hash` varchar(255) NOT NULL,
  `role` enum('owner','staff') NOT NULL DEFAULT 'staff',
  `email` varchar(150) NOT NULL,
  `status` enum('pending','approved','rejected') NOT NULL DEFAULT 'pending',
  `privacy_consent_at` datetime DEFAULT NULL,
  `session_version` int NOT NULL DEFAULT '0',
  `email_verified_at` datetime DEFAULT NULL,
  `prc_full_name` varchar(150) DEFAULT NULL,
  `prc_license_number` varchar(20) DEFAULT NULL,
  `prc_license_photo` varchar(255) DEFAULT NULL,
  `prc_verified_at` datetime DEFAULT NULL,
  `phone_number` varchar(30) DEFAULT NULL,
  `requested_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `decided_at` datetime DEFAULT NULL,
  `revoked_at` datetime DEFAULT NULL,
  `decision_reason` varchar(500) DEFAULT NULL,
  PRIMARY KEY (`user_id`),
  UNIQUE KEY `unique_staff_email` (`email`),
  KEY `pharmacy_id` (`pharmacy_id`),
  CONSTRAINT `pharmacy_users_ibfk_1` FOREIGN KEY (`pharmacy_id`) REFERENCES `pharmacies` (`pharmacy_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `reports` (
  `report_id` int NOT NULL AUTO_INCREMENT,
  `customer_id` int DEFAULT NULL,
  `staff_user_id` int DEFAULT NULL,
  `target_type` enum('pharmacy','review') NOT NULL,
  `target_id` int NOT NULL,
  `reason` varchar(50) NOT NULL,
  `comment` text,
  `status` enum('pending','in_review','resolved','dismissed') NOT NULL DEFAULT 'pending',
  `created_at` timestamp NULL DEFAULT CURRENT_TIMESTAMP,
  `moderation_note` varchar(500) DEFAULT NULL,
  PRIMARY KEY (`report_id`),
  UNIQUE KEY `one_report_per_target` (`customer_id`,`target_type`,`target_id`),
  UNIQUE KEY `one_report_per_staff_target` (`staff_user_id`,`target_type`,`target_id`),
  CONSTRAINT `reports_ibfk_1` FOREIGN KEY (`customer_id`) REFERENCES `customers` (`customer_id`) ON DELETE CASCADE,
  CONSTRAINT `reports_staff_fk` FOREIGN KEY (`staff_user_id`) REFERENCES `pharmacy_users` (`user_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `reviews` (
  `review_id` int NOT NULL AUTO_INCREMENT,
  `customer_id` int NOT NULL,
  `pharmacy_id` int NOT NULL,
  `rating` tinyint NOT NULL,
  `comment` text,
  `created_at` timestamp NULL DEFAULT CURRENT_TIMESTAMP,
  `is_deleted` tinyint(1) NOT NULL DEFAULT '0',
  `reply_text` text,
  `replied_at` timestamp NULL DEFAULT NULL,
  `replied_by` int DEFAULT NULL,
  PRIMARY KEY (`review_id`),
  UNIQUE KEY `one_review_per_pharmacy` (`customer_id`,`pharmacy_id`),
  KEY `pharmacy_id` (`pharmacy_id`),
  CONSTRAINT `reviews_ibfk_1` FOREIGN KEY (`customer_id`) REFERENCES `customers` (`customer_id`) ON DELETE CASCADE,
  CONSTRAINT `reviews_ibfk_2` FOREIGN KEY (`pharmacy_id`) REFERENCES `pharmacies` (`pharmacy_id`) ON DELETE CASCADE,
  CONSTRAINT `reviews_chk_1` CHECK ((`rating` between 1 and 5))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `stock_confirmations` (
  `confirmation_id` int NOT NULL AUTO_INCREMENT,
  `customer_id` int NOT NULL,
  `pharmacy_id` int NOT NULL,
  `medicine_id` int NOT NULL,
  `was_in_stock` tinyint(1) NOT NULL,
  `listed_in_stock` tinyint(1) NOT NULL,
  `confirmed_on` date NOT NULL,
  `created_at` timestamp NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`confirmation_id`),
  UNIQUE KEY `one_per_day` (`customer_id`,`pharmacy_id`,`medicine_id`,`confirmed_on`),
  KEY `listing` (`pharmacy_id`,`medicine_id`,`created_at`),
  KEY `sc_medicine` (`medicine_id`),
  CONSTRAINT `sc_customer` FOREIGN KEY (`customer_id`) REFERENCES `customers` (`customer_id`) ON DELETE CASCADE,
  CONSTRAINT `sc_medicine` FOREIGN KEY (`medicine_id`) REFERENCES `medicines` (`medicine_id`) ON DELETE CASCADE,
  CONSTRAINT `sc_pharmacy` FOREIGN KEY (`pharmacy_id`) REFERENCES `pharmacies` (`pharmacy_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
