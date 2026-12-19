-- MySQL 8 schema. Mirrors app/models.py (use either this file or db.create_all()).
CREATE DATABASE IF NOT EXISTS bugtriage CHARACTER SET utf8mb4;
USE bugtriage;

CREATE TABLE users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(100) NOT NULL,
  email VARCHAR(150) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  role VARCHAR(20) NOT NULL DEFAULT 'tester',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT ck_users_role CHECK (role IN ('admin','manager','developer','tester'))
) ENGINE=InnoDB;

CREATE TABLE projects (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(120) NOT NULL UNIQUE,
  description TEXT,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE bugs (
  id INT AUTO_INCREMENT PRIMARY KEY,
  project_id INT NOT NULL,
  title VARCHAR(200) NOT NULL,
  description TEXT NOT NULL,
  steps TEXT, expected TEXT, actual TEXT,
  category VARCHAR(20) NOT NULL DEFAULT 'functional',
  environment VARCHAR(20) NOT NULL DEFAULT 'production',
  severity SMALLINT NOT NULL, impact SMALLINT NOT NULL,
  urgency SMALLINT NOT NULL, reproducibility SMALLINT NOT NULL,
  affected_users INT NOT NULL DEFAULT 0,
  priority_score FLOAT NOT NULL DEFAULT 0,
  recommended_priority VARCHAR(10) NOT NULL DEFAULT 'Low',
  override_priority VARCHAR(10) NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'Open',
  reporter_id INT NOT NULL,
  assignee_id INT NULL,
  duplicate_of_id INT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  resolved_at DATETIME NULL,
  CONSTRAINT ck_bugs_severity CHECK (severity BETWEEN 1 AND 5),
  CONSTRAINT ck_bugs_impact CHECK (impact BETWEEN 1 AND 5),
  CONSTRAINT ck_bugs_urgency CHECK (urgency BETWEEN 1 AND 5),
  CONSTRAINT ck_bugs_reproducibility CHECK (reproducibility BETWEEN 1 AND 5),
  CONSTRAINT ck_bugs_status CHECK (status IN ('Open','Triaged','In Progress','Resolved','Closed','Reopened')),
  FOREIGN KEY (project_id) REFERENCES projects(id),
  FOREIGN KEY (reporter_id) REFERENCES users(id),
  FOREIGN KEY (assignee_id) REFERENCES users(id) ON DELETE SET NULL,
  FOREIGN KEY (duplicate_of_id) REFERENCES bugs(id) ON DELETE SET NULL,
  INDEX ix_bugs_project (project_id), INDEX ix_bugs_status (status), INDEX ix_bugs_assignee (assignee_id),
  INDEX ix_bugs_rank (status, priority_score)
) ENGINE=InnoDB;

CREATE TABLE bug_comments (
  id INT AUTO_INCREMENT PRIMARY KEY,
  bug_id INT NOT NULL, user_id INT NOT NULL, body TEXT NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (bug_id) REFERENCES bugs(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users(id),
  INDEX ix_comments_bug (bug_id)
) ENGINE=InnoDB;

CREATE TABLE bug_history (
  id INT AUTO_INCREMENT PRIMARY KEY,
  bug_id INT NOT NULL, user_id INT NULL, field VARCHAR(50) NOT NULL,
  old_value TEXT, new_value TEXT,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (bug_id) REFERENCES bugs(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users(id),
  INDEX ix_history_bug (bug_id)
) ENGINE=InnoDB;

CREATE TABLE priority_overrides (
  id INT AUTO_INCREMENT PRIMARY KEY,
  bug_id INT NOT NULL, user_id INT NOT NULL,
  recommended VARCHAR(10) NOT NULL, chosen VARCHAR(10) NULL, reason TEXT NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (bug_id) REFERENCES bugs(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users(id),
  INDEX ix_overrides_bug (bug_id)
) ENGINE=InnoDB;

CREATE TABLE test_failures (
  id INT AUTO_INCREMENT PRIMARY KEY,
  test_name VARCHAR(255) NOT NULL, suite VARCHAR(150) NOT NULL,
  error_message TEXT NOT NULL, stack_trace TEXT,
  environment VARCHAR(50) NOT NULL, build_id VARCHAR(80),
  occurred_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  status VARCHAR(20) NOT NULL DEFAULT 'pending',
  recommended_priority VARCHAR(10),
  similar_bug_id INT NULL, related_bug_id INT NULL,
  FOREIGN KEY (similar_bug_id) REFERENCES bugs(id) ON DELETE SET NULL,
  FOREIGN KEY (related_bug_id) REFERENCES bugs(id) ON DELETE SET NULL,
  INDEX ix_failures_related (related_bug_id)
) ENGINE=InnoDB;

INSERT INTO projects (name, description) VALUES ('Web Store', 'Customer-facing shop'), ('Payments API', 'Backend payment services');
-- Users need hashed passwords: create them with `python seed.py` instead of raw SQL.
